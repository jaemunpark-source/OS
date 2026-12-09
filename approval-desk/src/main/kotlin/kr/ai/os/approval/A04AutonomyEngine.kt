package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.ModuleTxExecutor
import kr.ai.os.core.PeriodId
import kr.ai.os.core.WriteGate
import java.math.BigInteger
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.temporal.ChronoUnit
import java.util.UUID

/**
 * A-04 21-Module 15/6 Split Autonomy Engine (Spec 4C v1 §4 + C3):
 * - 15 permanently locked modules (`5` RUNG_1_READ + `10` RUNG_2_DRAFT `LAW_PHYSICS_PERMANENT`).
 * - 6 outcome-gated crutch modules (`CRM-01`, `TX-04`, `SV-01`, `MF-01`, `MF-03`, `RT-02`) graduating
 *   strictly per-ActionSpec at C3 (>=200 / >=300 stratified settled outcomes over >=60d + signed CFO 5D 결재).
 * - Instant deterministic auto-fallback closing BOTH COMMIT_5A & COMMIT_5B at DB row level via typed
 *   `:core-layer0` WriteGate temporal append APIs (zero direct `public.*` writes).
 */
class A04AutonomyEngine(
    private val writerPool: HikariDataSource,
    private val authService: T1AuthAndRecoveryService,
    private val writeGate: WriteGate = WriteGate(writerPool),
) {
    companion object {
        const val MATERIAL_REVERSAL_FLOOR_KRW = 1_000_000L
        const val CUMULATIVE_30D_REVERSAL_CAP_KRW = 3_000_000L
        const val GRADUATION_MAX_MINOR_REVERSAL_BPS = 50L
        const val FALLBACK_REVERSAL_RATE_BPS = 100L
        const val BLIND_CHECK_MIN_SAMPLE = 15
        const val BLIND_CHECK_MAX_AGE_DAYS = 90L
        const val MONTHLY_C08_MAX_AGE_DAYS = 31L
        const val TRAP_SUITE_MIN_SIZE = 50
        private val SHA256_TAGGED_REGEX = Regex("^sha256:[0-9a-f]{64}$")
        private val KST = ZoneId.of("Asia/Seoul")

        data class GraduatedMandateBinding(
            val mandateId: String,
            val mandateValidFromSeq: Long,
            val packId: String,
        )

        /**
         * Parses the graduated `(mandate_id, mandate_valid_from_seq, pack_id)` binding for [actionSpec]
         * from `public.entitlement_module.graduation_evidence_json` (G3-B09).
         */
        fun parseGraduatedMandateBinding(graduationEvidenceJson: String?, actionSpec: String): GraduatedMandateBinding? {
            if (graduationEvidenceJson.isNullOrBlank()) return null
            val root = runCatching { CanonicalJson.mapper.readTree(graduationEvidenceJson) }.getOrNull() ?: return null
            val bindingsNode = root.get("graduated_mandate_bindings")
            val entry = if (bindingsNode != null && bindingsNode.isObject) {
                bindingsNode.get(actionSpec)
            } else if (root.get("action_spec")?.asText() == actionSpec) {
                root
            } else {
                null
            } ?: return null
            val mId = entry.get("mandate_id")?.takeIf { it.isTextual }?.asText()?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            val seqNode = entry.get("mandate_valid_from_seq") ?: return null
            if (!seqNode.isIntegralNumber || !seqNode.canConvertToLong()) return null
            val pId = entry.get("mandate_pack_id")?.takeIf { it.isTextual }?.asText()?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            return GraduatedMandateBinding(mId, seqNode.longValue(), pId)
        }
    }

    fun listCatalog(): List<A04ModuleSpec> {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            return conn.prepareStatement("SELECT * FROM approval_desk.a04_module_catalog ORDER BY module_id").use { ps ->
                ps.executeQuery().use { rs ->
                    val out = mutableListOf<A04ModuleSpec>()
                    while (rs.next()) {
                        @Suppress("UNCHECKED_CAST")
                        val specs = (rs.getArray("eligible_action_specs").array as Array<String>).toSet()
                        out.add(
                            A04ModuleSpec(
                                moduleId = rs.getString("module_id"),
                                bucketClass = A04BucketClass.valueOf(rs.getString("bucket_class")),
                                packId = rs.getString("pack_id"),
                                defaultOwnerSeatId = rs.getString("default_owner_seat_id"),
                                maxEvalRung = rs.getString("max_eval_rung"),
                                autonomyPolicyClass = rs.getString("autonomy_policy_class"),
                                minSettledOutcomes = (rs.getObject("min_settled_outcomes") as? Number)?.toInt(),
                                minWindowDays = (rs.getObject("min_window_days") as? Number)?.toInt(),
                                minDistinctDiversity = (rs.getObject("min_distinct_diversity") as? Number)?.toInt(),
                                requiresPreDispatchCutoff = rs.getBoolean("requires_pre_dispatch_cutoff"),
                                eligibleActionSpecs = specs,
                            ),
                        )
                    }
                    out
                }
            }
        }
    }

    fun recordSettledOutcome(
        entityId: EntityId,
        moduleId: String,
        actionSpec: String,
        diversityKey: String,
        exposureMinor: Long,
        settledOn: LocalDate,
        hadReversal: Boolean = false,
        reversalWonMinor: Long = 0L,
        isStatutoryOrSafetyBreach: Boolean = false,
        eventId: UUID = UUID.randomUUID(),
        currencyCode: String = "KRW",
    ): UUID {
        if (exposureMinor <= 0L) {
            throw Layer0Error("ERR_A04_TRIVIAL_NOOP_EXCLUDED", "Trivial 0-won no-op pings are excluded from A-04 settled outcomes")
        }
        if (reversalWonMinor < 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "reversalWonMinor must be >= 0")
        }
        val normCcy = CanonicalJson.normalizeNfc(currencyCode).trim().uppercase()
        if (normCcy.isBlank()) {
            throw Layer0Error("ERR_INVALID_CURRENCY", "currencyCode must be non-blank")
        }
        val isMaterial = hadReversal && (reversalWonMinor >= MATERIAL_REVERSAL_FLOOR_KRW || isStatutoryOrSafetyBreach)
        val outcomeId = UUID.randomUUID()
        val normDiversityKey = CanonicalJson.normalizeNfc(diversityKey).trim()
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                // PR30-M03: Serialize against concurrent entity freeze transitions by locking entity_chain_head!
                conn.prepareStatement(
                    "SELECT 1 FROM t3.entity_chain_head WHERE entity_id = ? AND chain_id = 'default' FOR UPDATE",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().close()
                }
                EntityFreezeGuard.assertNotFrozen(conn, entityId)
                val insertedId = conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.crutch_settled_outcome
                        (outcome_id, entity_id, module_id, action_spec, event_id, diversity_key,
                         exposure_minor, currency_code, settled_on, had_reversal, reversal_won_minor,
                         is_statutory_or_safety_breach, is_material_reversal)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT (entity_id, module_id, action_spec, event_id) DO NOTHING
                    RETURNING outcome_id
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, outcomeId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, moduleId)
                    ps.setString(4, actionSpec)
                    ps.setObject(5, eventId)
                    ps.setString(6, normDiversityKey)
                    ps.setLong(7, exposureMinor)
                    ps.setString(8, normCcy)
                    ps.setObject(9, settledOn)
                    ps.setBoolean(10, hadReversal)
                    ps.setLong(11, reversalWonMinor)
                    ps.setBoolean(12, isStatutoryOrSafetyBreach)
                    ps.setBoolean(13, isMaterial)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getObject(1) as UUID else null }
                }
                val resolvedId = insertedId ?: conn.prepareStatement(
                    """
                    SELECT c.outcome_id, c.diversity_key, c.exposure_minor, c.currency_code, c.settled_on,
                           c.had_reversal, c.reversal_won_minor, c.is_statutory_or_safety_breach, c.is_material_reversal,
                           (COUNT(o.obs_id) > 0) AS has_obs,
                           COALESCE(MAX(o.reversal_won_minor), 0) AS obs_rev_won,
                           COALESCE(BOOL_OR(o.is_statutory_or_safety_breach), FALSE) AS obs_breach,
                           COALESCE(BOOL_OR(o.is_material_reversal), FALSE) AS obs_material
                    FROM approval_desk.crutch_settled_outcome c
                    LEFT JOIN approval_desk.crutch_outcome_reversal_obs o
                      ON o.entity_id = c.entity_id
                     AND o.module_id = c.module_id
                     AND o.action_spec = c.action_spec
                     AND o.settled_event_ref = c.event_id
                    WHERE c.entity_id = ? AND c.module_id = ? AND c.action_spec = ? AND c.event_id = ?
                    GROUP BY c.outcome_id, c.diversity_key, c.exposure_minor, c.currency_code, c.settled_on,
                             c.had_reversal, c.reversal_won_minor, c.is_statutory_or_safety_breach, c.is_material_reversal
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, moduleId)
                    ps.setString(3, actionSpec)
                    ps.setObject(4, eventId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) {
                            throw Layer0Error("ERR_A04_OUTCOME_CONFLICT", "Conflicting settled outcome state for event '$eventId'")
                        }
                        val existingId = rs.getObject("outcome_id") as UUID
                        val exDiversityKey = rs.getString("diversity_key")
                        val exExposure = rs.getLong("exposure_minor")
                        val exCcy = rs.getString("currency_code")
                        val exSettledOn = rs.getObject("settled_on", LocalDate::class.java)
                        val exHadRev = rs.getBoolean("had_reversal")
                        val exRevWon = rs.getLong("reversal_won_minor")
                        val exBreach = rs.getBoolean("is_statutory_or_safety_breach")
                        val exMaterial = rs.getBoolean("is_material_reversal")
                        val hasObs = rs.getBoolean("has_obs")
                        val obsRevWon = rs.getLong("obs_rev_won")
                        val obsBreach = rs.getBoolean("obs_breach")
                        val obsMaterial = rs.getBoolean("obs_material")
                        val effHadRev = exHadRev || hasObs
                        val effRevWon = maxOf(exRevWon, obsRevWon)
                        val effBreach = exBreach || obsBreach
                        val effMaterial = exMaterial || obsMaterial
                        // G3-m03: Include diversity_key in immutable base-attribute conflict check!
                        if (exDiversityKey != normDiversityKey || exExposure != exposureMinor || exCcy != normCcy || exSettledOn != settledOn) {
                            throw Layer0Error(
                                "ERR_A04_OUTCOME_CONFLICT",
                                "Settled outcome for event '$eventId' already recorded with conflicting diversity_key/exposure/currency/date",
                            )
                        }
                        val exactReplay = effHadRev == hadReversal &&
                            effRevWon == reversalWonMinor &&
                            effBreach == isStatutoryOrSafetyBreach &&
                            effMaterial == isMaterial
                        val isMonotonicEscalation = hadReversal &&
                            reversalWonMinor >= effRevWon &&
                            (!effBreach || isStatutoryOrSafetyBreach) &&
                            (!effMaterial || isMaterial) &&
                            (!effHadRev || reversalWonMinor > effRevWon || (isStatutoryOrSafetyBreach && !effBreach) || (isMaterial && !effMaterial))
                        if (exactReplay) {
                            existingId
                        } else if (isMonotonicEscalation) {
                            // G2-M10 + G3-B03: Append-only post-settlement reversal & monotonic severity escalation!
                            // Allows clean -> minor -> material/breach without ever mutating prior rows or allowing downgrades.
                            conn.prepareStatement(
                                """
                                INSERT INTO approval_desk.crutch_outcome_reversal_obs
                                    (obs_id, entity_id, module_id, action_spec, settled_event_ref,
                                     reversal_won_minor, is_statutory_or_safety_breach, is_material_reversal)
                                VALUES (?,?,?,?,?,?,?,?)
                                """.trimIndent(),
                            ).use { ins ->
                                ins.setObject(1, UUID.randomUUID())
                                ins.setString(2, entityId.value)
                                ins.setString(3, moduleId)
                                ins.setString(4, actionSpec)
                                ins.setObject(5, eventId)
                                ins.setLong(6, reversalWonMinor)
                                ins.setBoolean(7, isStatutoryOrSafetyBreach)
                                ins.setBoolean(8, isMaterial)
                                ins.executeUpdate()
                            }
                            existingId
                        } else {
                            // Reject reversal-to-clean erasure or any reversal/breach downgrade!
                            throw Layer0Error(
                                "ERR_A04_OUTCOME_CONFLICT",
                                "Settled outcome for event '$eventId' already recorded with conflicting/higher reversal severity (existing hadReversal=$effHadRev/revWon=$effRevWon/breach=$effBreach vs incoming hadReversal=$hadReversal/revWon=$reversalWonMinor/breach=$isStatutoryOrSafetyBreach)",
                            )
                        }
                    }
                }
                conn.commit()
                return resolvedId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    fun recordBlindCheck(
        entityId: EntityId,
        moduleId: String,
        actionSpec: String,
        checkKind: String = "QUARTERLY_N15_EXPERT_DRIFT",
        sampleSize: Int,
        defectCount: Int,
        trapSuiteSize: Int = 50,
        trapSuitePassed: Boolean = true,
        passed: Boolean,
        checkedAtUtc: Instant,
        reviewerSeatId: String,
    ): UUID {
        val checkId = UUID.randomUUID()
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                // PR30-M03: Hold entity chain lock on freeze check so concurrent freeze cannot race blind-check inserts.
                conn.prepareStatement(
                    "SELECT 1 FROM t3.entity_chain_head WHERE entity_id = ? AND chain_id = 'default' FOR UPDATE",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().close()
                }
                EntityFreezeGuard.assertNotFrozen(conn, entityId)
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.crutch_blind_check
                        (check_id, entity_id, module_id, action_spec, check_kind, sample_size,
                         defect_count, trap_suite_size, trap_suite_passed, passed, checked_at_utc, reviewer_seat_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, checkId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, moduleId)
                    ps.setString(4, actionSpec)
                    ps.setString(5, checkKind)
                    ps.setInt(6, sampleSize)
                    ps.setInt(7, defectCount)
                    ps.setInt(8, trapSuiteSize)
                    ps.setBoolean(9, trapSuitePassed)
                    ps.setBoolean(10, passed)
                    ps.setTimestamp(11, Timestamp.from(checkedAtUtc))
                    ps.setString(12, reviewerSeatId)
                    ps.executeUpdate()
                }
                conn.commit()
                return checkId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    /**
     * Records an authoritative sealed C3 replay or pre-dispatch cutoff certificate (`CG4-AD-B14`)
     * inside `WriteGate.withEntityChainTx`, sealing an immutable `SYS:A04_REPLAY_CERTIFICATE` T3 act.
     */
    fun recordReplayCertificate(
        entityId: EntityId,
        moduleId: String,
        actionSpec: String,
        certKind: String,
        certificateSha256: String,
        mandateId: String? = null,
        certifier: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): A04ReplayCertificateRecord {
        if (certKind !in setOf("R2D_UNDO_REPLAY", "TWELVE_MONTH_REPLAY", "PRE_DISPATCH_CUTOFF")) {
            throw Layer0Error("ERR_A04_CERT_KIND_INVALID", "Unsupported A-04 replay certificate kind '$certKind'")
        }
        val normSha = CanonicalJson.normalizeNfc(certificateSha256).trim()
        if (!SHA256_TAGGED_REGEX.matches(normSha)) {
            throw Layer0Error(
                "ERR_A04_CERT_SHA_INVALID",
                "certificateSha256 must match canonical ^sha256:[0-9a-f]{64}$ format (G2-M10)",
            )
        }
        val normMandateId = mandateId?.let { CanonicalJson.normalizeNfc(it).trim() }?.takeIf { it.isNotBlank() }
        return writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            EntityFreezeGuard.assertNotFrozen(exec, entityId)
            val certifierInfo = tx.verifyActiveHumanSeatInfo(certifier)
            val ent = loadCurrentEntitlement(exec, entityId, moduleId)
            val catalogSpec = exec.queryReadOnly(
                sql = "SELECT autonomy_policy_class, eligible_action_specs FROM approval_desk.a04_module_catalog WHERE module_id = ?",
                binder = { ps -> ps.setString(1, moduleId) },
                mapper = { rs ->
                    if (!rs.next()) {
                        null
                    } else {
                        @Suppress("UNCHECKED_CAST")
                        val specs = (rs.getArray("eligible_action_specs").array as Array<String>).toSet()
                        rs.getString("autonomy_policy_class") to specs
                    }
                },
            )
            // PR30-B10: Permit TWELVE_MONTH_REPLAY certification for ORACLE_ELIGIBLE modules (e.g., standalone Tier-A 5D plans)
            // while strictly locking LAW_PHYSICS_PERMANENT modules and validating eligible action specs for OUTCOME_GATED_CRUTCH.
            if (catalogSpec?.first == "LAW_PHYSICS_PERMANENT" || ent.autonomyPolicyClass == "LAW_PHYSICS_PERMANENT") {
                throw Layer0Error("ERR_A04_LAW_PHYSICS_PERMANENT_LOCK", "Module '$moduleId' is LAW_PHYSICS_PERMANENT and ineligible for replay certification")
            }
            if (catalogSpec?.first == "OUTCOME_GATED_CRUTCH" && actionSpec !in catalogSpec.second) {
                throw Layer0Error("ERR_A04_LAW_PHYSICS_PERMANENT_LOCK", "ActionSpec '$actionSpec' in '$moduleId' is not eligible for C3 replay certification")
            }
            if (ent.autonomyPolicyClass != "OUTCOME_GATED_CRUTCH" && certKind !in setOf("TWELVE_MONTH_REPLAY", "R2D_UNDO_REPLAY")) {
                throw Layer0Error("ERR_A04_LAW_PHYSICS_PERMANENT_LOCK", "Only TWELVE_MONTH_REPLAY or R2D_UNDO_REPLAY certificates apply to non-crutch module '$moduleId'")
            }
            // G2-M10: OUTCOME_GATED_CRUTCH certificates MUST bind an active mandate_id + mandate_valid_from_seq + pack_id (no NULL wildcard).
            if (ent.autonomyPolicyClass == "OUTCOME_GATED_CRUTCH" && normMandateId == null) {
                throw Layer0Error(
                    "ERR_A04_MANDATE_REQUIRED",
                    "OUTCOME_GATED_CRUTCH replay certificate requires explicit active mandateId (G2-M10)",
                )
            }
            val (mandateValidFromSeq: Long?, certPackId: String) = if (normMandateId != null) {
                exec.queryReadOnly(
                    sql = """
                        SELECT valid_from_seq, pack_id, valid_to_utc
                        FROM public.b3a_blanket_mandate
                        WHERE entity_id = ? AND module_id = ? AND mandate_id = ? AND valid_to_seq IS NULL
                        ORDER BY valid_from_seq DESC LIMIT 1
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, moduleId)
                        ps.setString(3, normMandateId)
                    },
                    mapper = { rs ->
                        if (!rs.next()) {
                            throw Layer0Error(
                                "ERR_A04_GRADUATION_BAR_UNMET",
                                "Active b3a_blanket_mandate '$normMandateId' not found for module '$moduleId'",
                            )
                        }
                        // G3-M11(b): Reject time-expired mandates on replay certification!
                        val validTo = rs.getTimestamp("valid_to_utc")?.toInstant()
                        if (validTo != null && tx.effNow.isAfter(validTo)) {
                            throw Layer0Error(
                                "ERR_A04_GRADUATION_BAR_UNMET",
                                "Mandate '$normMandateId' expired at $validTo; cannot record replay certificate against expired mandate",
                            )
                        }
                        rs.getLong("valid_from_seq") to rs.getString("pack_id")
                    },
                )
            } else {
                null to ent.packId
            }
            val isAuthorized = certifier.seatId == ent.ownerSeatId ||
                certifier.seatId in setOf("SEAT_CFO", "SEAT_CEO", "SEAT_CISO") ||
                certifierInfo.seatCode.uppercase() in setOf("CFO", "CEO", "CISO") ||
                certifierInfo.roleTags.any { it.uppercase() in setOf("CFO", "CEO", "CISO") }
            if (!isAuthorized) {
                throw Layer0Error(
                    "ERR_A04_CERT_UNAUTHORIZED",
                    "Seat '${certifier.seatId}' is not authorized to record A-04 replay certificates for '$moduleId'",
                )
            }
            val certId = UUID.randomUUID()
            val payloadSha = CanonicalJson.sha256Tagged(
                CanonicalJson.serialize(
                    linkedMapOf<String, Any?>(
                        "cert_id" to certId.toString(),
                        "entity_id" to entityId.value,
                        "module_id" to moduleId,
                        "action_spec" to actionSpec,
                        "cert_kind" to certKind,
                        "certificate_sha256" to normSha,
                        "mandate_id" to normMandateId,
                        "mandate_valid_from_seq" to mandateValidFromSeq,
                        "pack_id" to certPackId,
                    ),
                ),
            )
            val sealedActId = tx.sealAct(
                bundleSha256 = payloadSha,
                actKind = "SYS:A04_REPLAY_CERTIFICATE",
                outcome = "SEALED",
                uiLaneLabel = "5D",
                committedIds = listOf(certId.toString()),
                authorityBasis = "A04_REPLAY_CERTIFICATE",
                actor = certifier.copy(principalKeyId = certifierInfo.principalKeyId),
                actPayloadSha256 = payloadSha,
                bumpRecordedSeq = false,
            ).actId
            exec.executeModuleOwnedWrite(
                allowedSchema = "approval_desk",
                sql = """
                    INSERT INTO approval_desk.a04_replay_certificate
                        (cert_id, entity_id, module_id, action_spec, cert_kind, certificate_sha256,
                         mandate_id, mandate_valid_from_seq, pack_id, certified_by_seat_id, sealed_cert_ref, certified_at_utc)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
                binder = { ps ->
                    ps.setObject(1, certId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, moduleId)
                    ps.setString(4, actionSpec)
                    ps.setString(5, certKind)
                    ps.setString(6, normSha)
                    if (normMandateId != null) ps.setString(7, normMandateId) else ps.setNull(7, java.sql.Types.VARCHAR)
                    if (mandateValidFromSeq != null) ps.setLong(8, mandateValidFromSeq) else ps.setNull(8, java.sql.Types.BIGINT)
                    ps.setString(9, certPackId)
                    ps.setString(10, certifier.seatId!!)
                    ps.setObject(11, sealedActId)
                    ps.setTimestamp(12, Timestamp.from(tx.effNow))
                },
            )
            A04ReplayCertificateRecord(
                certId = certId,
                entityId = entityId.value,
                moduleId = moduleId,
                actionSpec = actionSpec,
                certKind = certKind,
                certificateSha256 = normSha,
                mandateId = normMandateId,
                certifiedBySeatId = certifier.seatId!!,
                sealedActId = sealedActId,
                certifiedAtUtc = tx.effNow,
            )
        }
    }

    /**
     * Previews the exact canonical `SignerSawCanonicalDoc_V1` document and SHA-256 digest that the CFO
     * must cryptographically sign with their WebAuthn P-256 Passkey before calling [graduateActionSpec].
     */
    fun previewGraduationWysiwysDoc(req: A04GraduationRequest): Pair<String, String> {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, req.entityId)
                val exec = object : ModuleTxExecutor {
                    override val entityId: EntityId = req.entityId
                    override val effNow: Instant = req.nowUtc
                    override fun <T> queryReadOnly(sql: String, binder: (java.sql.PreparedStatement) -> Unit, mapper: (java.sql.ResultSet) -> T): T =
                        conn.prepareStatement(sql).use { ps -> binder(ps); ps.executeQuery().use(mapper) }
                    override fun executeModuleOwnedWrite(allowedSchema: String, sql: String, binder: (java.sql.PreparedStatement) -> Unit): Int =
                        throw Layer0Error("ERR_READ_ONLY", "previewGraduationWysiwysDoc is strictly read-only")
                    override fun <T> queryModuleOwnedWriteReturning(
                        allowedSchema: String,
                        sql: String,
                        binder: (java.sql.PreparedStatement) -> Unit,
                        mapper: (java.sql.ResultSet) -> T,
                    ): T = throw Layer0Error("ERR_READ_ONLY", "previewGraduationWysiwysDoc is strictly read-only")
                    override fun <T> queryModuleOwnedForUpdate(
                        allowedSchema: String,
                        sql: String,
                        binder: (java.sql.PreparedStatement) -> Unit,
                        mapper: (java.sql.ResultSet) -> T,
                    ): T = throw Layer0Error("ERR_READ_ONLY", "previewGraduationWysiwysDoc is strictly read-only")
                    override fun advisoryXactLock(namespace: String, key: String) = Unit
                    override fun createArrayOf(typeName: String, elements: Array<out Any?>): java.sql.Array =
                        conn.createArrayOf(typeName, elements)
                }
                val dbNow = conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
                    ps.executeQuery().use { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
                }
                // G2-m05: Enforce caller/role authorization on previewGraduationWysiwysDoc (active owner & CFO seats + maker-checker).
                val ent = loadCurrentEntitlement(exec, req.entityId, req.moduleId)
                val ownerInfo = WriteGate.verifyActiveHumanSeatInfo(conn, req.entityId, req.ownerActor, dbNow)
                val cfoInfo = WriteGate.verifyActiveHumanSeatInfo(conn, req.entityId, req.cfoActor, dbNow)
                if (req.ownerActor.seatId != ent.ownerSeatId) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Preview unauthorized: ownerActor seat '${req.ownerActor.seatId}' != module owner_seat_id '${ent.ownerSeatId}'",
                    )
                }
                val isCfo = req.cfoActor.seatId == "SEAT_CFO" ||
                    cfoInfo.seatCode.equals("CFO", ignoreCase = true) ||
                    cfoInfo.roleTags.any { it.equals("CFO", ignoreCase = true) }
                if (!isCfo) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Preview unauthorized: cfoActor seat '${req.cfoActor.seatId}' is not an active CFO seat",
                    )
                }
                if (req.ownerActor.personTokenId == req.cfoActor.personTokenId ||
                    ownerInfo.principalKeyId == cfoInfo.principalKeyId
                ) {
                    throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "A-04 graduation requires distinct owner and CFO signers")
                }

                val spec = loadCatalogSpec(exec, req.moduleId)
                val mandate = verifyActiveMandateWithinAuthority(exec, req.entityId, req.moduleId, req.mandateId, req.cfoActor.seatId!!, req.nowUtc)
                val upperBandFloor = (mandate.perTxCapMinor / 2L) + (mandate.perTxCapMinor % 2L)
                val asOfDateKst = req.nowUtc.atZone(KST).toLocalDate()
                val latestFallbackDate = loadLatestFallbackDateKst(exec, req.entityId, req.moduleId, req.actionSpec)
                val stats = loadSettledOutcomeStats(
                    exec, req.entityId, req.moduleId, req.actionSpec, mandate.currencyCode,
                    upperBandFloor, latestFallbackDate, asOfDateKst,
                )
                val certs = verifyRequiredReplayCertificates(
                    exec, req.entityId, req.moduleId, req.actionSpec, mandate, spec.requiresPreDispatchCutoff, latestFallbackDate,
                )
                val evidenceMap = buildGraduationEvidenceMap(req, mandate, stats, certs)
                val doc = buildGraduationWysiwysJson(req, mandate, evidenceMap)
                conn.rollback()
                return doc to CanonicalJson.sha256Tagged(doc)
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    private fun buildGraduationEvidenceMap(
        req: A04GraduationRequest,
        mandate: ActiveMandateInfo,
        stats: OutcomeStats,
        certs: Map<String, String>,
    ): Map<String, Any?> = linkedMapOf(
        "action_spec" to req.actionSpec,
        "mandate_id" to mandate.mandateId,
        "mandate_valid_from_seq" to mandate.validFromSeq,
        "mandate_pack_id" to mandate.packId,
        "mandate_currency_code" to mandate.currencyCode,
        "mandate_minor_unit_scale" to mandate.minorUnitScale,
        "mandate_per_tx_cap_minor" to mandate.perTxCapMinor,
        "mandate_rolling_cap_minor" to mandate.rollingCapMinor,
        "settled_n" to stats.totalCount,
        "span_days" to stats.spanDays,
        "distinct_diversity" to stats.distinctDiversity,
        "max_exposure_minor" to stats.maxExposureMinor,
        "upper_band_count" to stats.upperBandCount,
        "minor_reversals" to stats.minorReversals,
        "material_reversals" to stats.materialReversals,
        "pre_dispatch_cutoff" to req.preDispatchCutoffConfigured,
        "twelve_month_replay_cert_sha256" to certs["TWELVE_MONTH_REPLAY"],
        "r2d_undo_replay_cert_sha256" to certs["R2D_UNDO_REPLAY"],
        "pre_dispatch_cutoff_cert_sha256" to certs["PRE_DISPATCH_CUTOFF"],
    )

    private fun buildGraduationWysiwysJson(
        req: A04GraduationRequest,
        mandate: ActiveMandateInfo,
        evidenceMap: Map<String, Any?>,
    ): String =
        CanonicalJson.serialize(
            mapOf(
                "schema" to "SignerSawCanonicalDoc_V1",
                "kind" to "A04_SUBACTION_GRADUATION",
                "entity_id" to req.entityId.value,
                "module_id" to req.moduleId,
                "action_spec" to req.actionSpec,
                "mandate_id" to mandate.mandateId,
                "mandate_valid_from_seq" to mandate.validFromSeq,
                "mandate_pack_id" to mandate.packId,
                "mandate_currency_code" to mandate.currencyCode,
                "mandate_per_tx_cap_minor" to mandate.perTxCapMinor,
                "mandate_rolling_cap_minor" to mandate.rollingCapMinor,
                "attributed_period" to req.attributedPeriod.value,
                "owner_seat_id" to req.ownerActor.seatId,
                "cfo_seat_id" to req.cfoActor.seatId,
                "evidence" to evidenceMap,
            ),
        )

    private fun verifyRequiredReplayCertificates(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        moduleId: String,
        actionSpec: String,
        mandate: ActiveMandateInfo,
        requiresPreDispatchCutoff: Boolean,
        latestFallbackDateKst: LocalDate?,
    ): Map<String, String> {
        val requiredKinds = buildList {
            add("TWELVE_MONTH_REPLAY")
            add("R2D_UNDO_REPLAY")
            if (requiresPreDispatchCutoff) add("PRE_DISPATCH_CUTOFF")
        }
        val resolved = linkedMapOf<String, String>()
        for (kind in requiredKinds) {
            // G2-M10: Strictly bind mandate_id, mandate_valid_from_seq, and pack_id — NO mandate_id IS NULL wildcard!
            val certSha = exec.queryReadOnly(
                sql = """
                    SELECT certificate_sha256, certified_at_utc
                    FROM approval_desk.a04_replay_certificate
                    WHERE entity_id = ? AND module_id = ? AND action_spec = ? AND cert_kind = ?
                      AND mandate_id = ?
                      AND mandate_valid_from_seq = ?
                      AND pack_id = ?
                    ORDER BY certified_at_utc DESC LIMIT 1
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, moduleId)
                    ps.setString(3, actionSpec)
                    ps.setString(4, kind)
                    ps.setString(5, mandate.mandateId)
                    ps.setLong(6, mandate.validFromSeq)
                    ps.setString(7, mandate.packId)
                },
                mapper = { rs ->
                    if (!rs.next()) {
                        null
                    } else {
                        val certAtKst = rs.getTimestamp("certified_at_utc").toInstant().atZone(KST).toLocalDate()
                        val preFallback = latestFallbackDateKst != null && !certAtKst.isAfter(latestFallbackDateKst)
                        if (preFallback) null else rs.getString("certificate_sha256")
                    }
                },
            ) ?: throw Layer0Error(
                "ERR_A04_GRADUATION_BAR_UNMET",
                "Authoritative sealed DB certificate '$kind' bound to (mandate=${mandate.mandateId}@seq=${mandate.validFromSeq}, pack=${mandate.packId}) required for ($moduleId, $actionSpec) (G2-M10)",
            )
            resolved[kind] = certSha
        }
        return resolved
    }

    /**
     * Evaluates all 4 mandatory A-04 / C3 graduation gates (including authoritative DB-sealed replay certificates
     * and cryptographic CFO WebAuthn WYSIWYS 2FA) and temporally appends the graduated `entitlement_module` row
     * strictly via `WriteGateTx.appendEntitlementModuleVersion`.
     */
    fun graduateActionSpec(req: A04GraduationRequest): UUID =
        writeGate.withEntityChainTx(req.entityId, requestedNowUtc = req.nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            val effNow = tx.effNow
            EntityFreezeGuard.assertNotFrozen(exec, req.entityId)
            Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, req.entityId, "STATUTORY", req.attributedPeriod)
            tx.assertPeriodProvisioned(req.attributedPeriod)

            val spec = loadCatalogSpec(exec, req.moduleId)
            if (spec.autonomyPolicyClass == "LAW_PHYSICS_PERMANENT") {
                throw Layer0Error(
                    "ERR_A04_LAW_PHYSICS_PERMANENT_LOCK",
                    "Module '${req.moduleId}' (${spec.bucketClass}) is permanently locked at ${spec.maxEvalRung} by Korean statute/physics (A-04)",
                )
            }
            if (req.actionSpec !in spec.eligibleActionSpecs) {
                throw Layer0Error(
                    "ERR_A04_LAW_PHYSICS_PERMANENT_LOCK",
                    "ActionSpec '${req.actionSpec}' in '${req.moduleId}' stays permanently human-signed (allowed=${spec.eligibleActionSpecs})",
                )
            }

            val ent = loadCurrentEntitlement(exec, req.entityId, req.moduleId)
            if (ent.activationState != "LIVE" || !ent.evalPassed) {
                throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module '${req.moduleId}' must be LIVE with eval_passed=true")
            }
            if (ent.autonomyPolicyClass != "OUTCOME_GATED_CRUTCH") {
                throw Layer0Error("ERR_A04_LAW_PHYSICS_PERMANENT_LOCK", "Entitlement row '${req.moduleId}' is ${ent.autonomyPolicyClass}")
            }

            val ownerInfo = tx.verifyActiveHumanSeatInfo(req.ownerActor)
            val cfoInfo = tx.verifyActiveHumanSeatInfo(req.cfoActor)
            val ownerPrincipal = ownerInfo.principalKeyId
            val cfoPrincipal = cfoInfo.principalKeyId
            if (req.ownerActor.seatId != ent.ownerSeatId) {
                throw Layer0Error(
                    "ERR_A04_GRADUATION_BAR_UNMET",
                    "Gate 4 unmet: ownerActor seat '${req.ownerActor.seatId}' != module owner_seat_id '${ent.ownerSeatId}'",
                )
            }
            val isCfo = req.cfoActor.seatId == "SEAT_CFO" ||
                cfoInfo.seatCode.equals("CFO", ignoreCase = true) ||
                cfoInfo.roleTags.any { it.equals("CFO", ignoreCase = true) }
            if (!isCfo) {
                throw Layer0Error(
                    "ERR_A04_GRADUATION_BAR_UNMET",
                    "Gate 4 unmet: cfoActor seat '${req.cfoActor.seatId}' is not an active CFO seat",
                )
            }
            if (req.ownerActor.personTokenId == req.cfoActor.personTokenId || ownerPrincipal == cfoPrincipal) {
                throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "A-04 graduation requires distinct owner and CFO signers")
            }
            if (!req.twelveMonthReplayPassed) {
                throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "12-month AS OF replay proof required before graduation (F-03)")
            }

            val mandate = verifyActiveMandateWithinAuthority(exec, req.entityId, req.moduleId, req.mandateId, req.cfoActor.seatId!!, effNow)

            if (!req.r2dUndoReplayPassed) {
                throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Passing r2d pre-close undo replay certificate required (Gate 2)")
            }
            if (spec.requiresPreDispatchCutoff && !req.preDispatchCutoffConfigured) {
                throw Layer0Error(
                    "ERR_A04_GRADUATION_BAR_UNMET",
                    "Physical fulfillment crutch '${req.moduleId}' requires enforced pre-dispatch release cutoff window (Gate 2)",
                )
            }

            // Major #8: Overflow-safe ceiling division for upper-band floor; G2-M10 currency-normalized stratification.
            val upperBandFloor = (mandate.perTxCapMinor / 2L) + (mandate.perTxCapMinor % 2L)
            val asOfDateKst = effNow.atZone(KST).toLocalDate()
            val latestFallbackDate = loadLatestFallbackDateKst(exec, req.entityId, req.moduleId, req.actionSpec)
            val stats = loadSettledOutcomeStats(
                exec, req.entityId, req.moduleId, req.actionSpec, mandate.currencyCode,
                upperBandFloor, latestFallbackDate, asOfDateKst,
            )
            val minN = spec.minSettledOutcomes!!
            val minDays = spec.minWindowDays!!
            val minDiversity = spec.minDistinctDiversity!!
            if (stats.totalCount < minN) {
                throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Settled outcomes ${stats.totalCount} < required floor $minN (C3)")
            }
            if (stats.spanDays < minDays) {
                throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Settled window span ${stats.spanDays}d < required ${minDays}d (C3)")
            }
            if (stats.materialReversals > 0) {
                throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Material reversals ${stats.materialReversals} > 0 forbidden for graduation")
            }
            val minorRevScaled = BigInteger.valueOf(stats.minorReversals.toLong()).multiply(BigInteger.valueOf(10_000L))
            val minorRevThreshold = BigInteger.valueOf(stats.totalCount.toLong()).multiply(BigInteger.valueOf(GRADUATION_MAX_MINOR_REVERSAL_BPS))
            if (minorRevScaled >= minorRevThreshold) {
                throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Minor reversal rate >= 0.5% (${stats.minorReversals}/${stats.totalCount})")
            }
            if (stats.distinctDiversity < minDiversity) {
                throw Layer0Error(
                    "ERR_A04_GRADUATION_BAR_UNMET",
                    "Anti-gaming diversity ${stats.distinctDiversity} < required $minDiversity distinct counterparties/SKUs/stores",
                )
            }
            val minUpperBandCount = maxOf(10, minN / 20)
            if (stats.maxExposureMinor < upperBandFloor || stats.upperBandCount < minUpperBandCount) {
                throw Layer0Error(
                    "ERR_A04_GRADUATION_BAR_UNMET",
                    "Exposure-band stratification unmet: upper-band (>= $upperBandFloor ${mandate.currencyCode}) count=${stats.upperBandCount} < required $minUpperBandCount",
                )
            }
            verifyPassingBlindCheck(exec, req.entityId, req.moduleId, req.actionSpec, effNow, latestFallbackDate, graduatedAtUtc = null)

            // CG4-AD-B14 + G2-M10: Verify authoritative DB-sealed replay & cutoff certificates strictly bound to mandate version & pack.
            val verifiedCerts = verifyRequiredReplayCertificates(
                exec, req.entityId, req.moduleId, req.actionSpec, mandate, spec.requiresPreDispatchCutoff, latestFallbackDate,
            )

            val evidenceMap = buildGraduationEvidenceMap(req, mandate, stats, verifiedCerts)
            val wysiwysDoc = buildGraduationWysiwysJson(req, mandate, evidenceMap)
            val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
            // CG4-AD-B04 + G2-M10: Mandatory dual cryptographic WebAuthn Passkey WYSIWYS signatures from BOTH CFO AND module owner!
            val cfoAssertion = req.cfoPasskeyAssertion
                ?: throw Layer0Error(
                    "ERR_2FA_REQUIRED",
                    "A-04 C3 graduation requires cryptographic Lane 5D CFO WebAuthn Passkey WYSIWYS assertion (CG4-AD-B04)",
                )
            val ownerAssertion = req.ownerPasskeyAssertion
                ?: throw Layer0Error(
                    "ERR_2FA_REQUIRED",
                    "A-04 C3 graduation requires dual cryptographic module-owner WebAuthn Passkey WYSIWYS co-signature (G2-M10)",
                )
            authService.verifyWebAuthnWysiwysInTx(
                exec, req.entityId, req.cfoActor, cfoPrincipal, wysiwysSha, cfoAssertion,
                req.expectedRpId, req.expectedOrigin, req.tlsVersion,
            )
            authService.verifyWebAuthnWysiwysInTx(
                exec, req.entityId, req.ownerActor, ownerPrincipal, wysiwysSha, ownerAssertion,
                req.expectedRpId, req.expectedOrigin, req.tlsVersion,
            )

            // Store raw 64-char hex digests in event.payload_json (SW01 CHK-04 <=64-char structured payload cap)
            // and full sha256-tagged digests in t3.sealed_act.act_metadata_json.
            val cert12mRawHex = verifiedCerts["TWELVE_MONTH_REPLAY"]?.removePrefix("sha256:")
            val certR2dRawHex = verifiedCerts["R2D_UNDO_REPLAY"]?.removePrefix("sha256:")
            val payloadJson = CanonicalJson.serialize(
                mapOf(
                    "module_id" to req.moduleId,
                    "action_spec" to req.actionSpec,
                    "mandate_id" to mandate.mandateId,
                    "mandate_valid_from_seq" to mandate.validFromSeq,
                    "settled_n" to stats.totalCount,
                    "twelve_month_replay_cert_hex" to cert12mRawHex,
                    "r2d_undo_replay_cert_hex" to certR2dRawHex,
                ),
            )
            val recId = UUID.nameUUIDFromBytes("${req.entityId.value}:${req.moduleId}:${req.actionSpec}".toByteArray())
            val cfoSignedActor = req.cfoActor.copy(principalKeyId = cfoPrincipal, hw2faVerified = true)
            val policyMeta = PolicyEpochHelper.bumpPolicyEpochWithMetadata(
                tx,
                req.entityId,
                mapOf(
                    "action" to "A04_GRADUATE_ACTION",
                    "module_id" to req.moduleId,
                    "action_spec" to req.actionSpec,
                    "mandate_id" to mandate.mandateId,
                    "mandate_valid_from_seq" to mandate.validFromSeq,
                    "owner_seat_id" to req.ownerActor.seatId,
                    "owner_principal_key_id" to ownerPrincipal,
                    "owner_hw2fa_verified" to true,
                    "cfo_hw2fa_verified" to true,
                    "twelve_month_replay_cert_sha256" to verifiedCerts["TWELVE_MONTH_REPLAY"],
                    "r2d_undo_replay_cert_sha256" to verifiedCerts["R2D_UNDO_REPLAY"],
                ),
            )
            val receipt = tx.commitEventWithAct(
                actKind = "SIGN:A04_GRADUATE_ACTION",
                outcome = "COMMITTED",
                uiLaneLabel = "5D",
                signatureScope = "STANDING_RULE",
                authorityBasis = "A04_OUTCOME_GATED_GRADUATION",
                signerSawText = wysiwysDoc,
                signerSawSha256 = wysiwysSha,
                actMetadataJson = CanonicalJson.serialize(policyMeta),
                actor = cfoSignedActor,
                occurredOn = effNow.atZone(KST).toLocalDate(),
                attributedPeriod = req.attributedPeriod,
                bookId = "STATUTORY",
                packId = "sys.core",
                recordType = "sys.a04_graduation",
                recordId = recId,
                status = "GRADUATED",
                compartmentId = "GOV",
                payloadJson = payloadJson,
            )
            val actId = receipt.actId
            val seq = receipt.recordedSeq

            val updatedSpecs = (ent.graduatedActionSpecs + req.actionSpec).distinct().sorted()
            // G3-B09: Persist per-action graduated (mandate_id, mandate_valid_from_seq, mandate_pack_id) bindings
            // inside graduation_evidence_json so routeAction ONLY routes COMMIT_5A under the exact graduated mandate!
            val mergedBindings = linkedMapOf<String, Map<String, Any?>>()
            for (prevSpec in ent.graduatedActionSpecs) {
                if (prevSpec != req.actionSpec) {
                    parseGraduatedMandateBinding(ent.graduationEvidenceJson, prevSpec)?.let { prev ->
                        mergedBindings[prevSpec] = linkedMapOf(
                            "mandate_id" to prev.mandateId,
                            "mandate_valid_from_seq" to prev.mandateValidFromSeq,
                            "mandate_pack_id" to prev.packId,
                        )
                    }
                }
            }
            mergedBindings[req.actionSpec] = linkedMapOf(
                "mandate_id" to mandate.mandateId,
                "mandate_valid_from_seq" to mandate.validFromSeq,
                "mandate_pack_id" to mandate.packId,
                "mandate_currency_code" to mandate.currencyCode,
                "mandate_minor_unit_scale" to mandate.minorUnitScale,
                "graduation_act_id" to actId.toString(),
            )
            tx.appendEntitlementModuleVersion(
                previousRowId = ent.rowId,
                moduleId = req.moduleId,
                packId = ent.packId,
                subledgerDomain = ent.subledgerDomain,
                ownerSeatId = ent.ownerSeatId,
                activationState = ent.activationState,
                oracleClass = ent.oracleClass,
                evalRung = "RUNG_2_DRAFT",
                autonomyPolicyClass = "OUTCOME_GATED_CRUTCH",
                graduatedActionSpecs = updatedSpecs,
                graduationEvidenceJson = CanonicalJson.serialize(
                    evidenceMap + mapOf(
                        "graduation_act_id" to actId.toString(),
                        "graduated_mandate_bindings" to mergedBindings,
                    ),
                ),
                evalPassed = true,
                ledgerModeCompatibility = ent.ledgerModeCompatibility,
                effectiveSeq = seq,
            )

            actId
        }

    /**
     * Deterministic self-braking Auto-Fallback evaluator (Spec 4C §4.3, CG4-AD-B14, DEF-04):
     * Always executes safety demotion & blanket mandate closure EVEN while frozen or when `attributedPeriod`
     * is closed/filed (resolving next OPEN period or sealing a `bumpRecordedSeq = true` T3 governance act).
     */
    fun evaluateAndEnforceAutoFallback(
        entityId: EntityId,
        moduleId: String,
        actionSpec: String,
        attributedPeriod: PeriodId,
        unreplayedUpgradeDetected: Boolean = false,
        nowUtc: Instant = Instant.now(),
    ): A04FallbackOutcome = writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
        val exec = tx.moduleExecutor()
        val effNow = tx.effNow
        // CG4-AD-B14: Safety auto-fallback MUST NEVER be blocked by an active application freeze!
        val ent = loadCurrentEntitlement(exec, entityId, moduleId)
        if (actionSpec !in ent.graduatedActionSpecs) {
            return@withEntityChainTx A04FallbackOutcome(triggered = false)
        }

        val asOfDate = effNow.atZone(KST).toLocalDate()
        val windowStart = asOfDate.minusDays(29)
        // G3-B03: Decouple the rolling 30d settlement denominator (o.settled_on) from the rolling 30d
        // reversal observation window ((r.observed_at_utc AT TIME ZONE 'Asia/Seoul')::date), aggregating
        // append-only escalation rows per settled event via MAX/BOOL_OR so reversals observed today on >30d
        // settlements ALWAYS trigger auto-fallback without double-counting escalated observations!
        val rolling = exec.queryReadOnly(
            sql = """
                WITH settled_window AS (
                    SELECT o.event_id, o.had_reversal, o.reversal_won_minor,
                           o.is_material_reversal, o.is_statutory_or_safety_breach
                    FROM approval_desk.crutch_settled_outcome o
                    WHERE o.entity_id = ? AND o.module_id = ? AND o.action_spec = ?
                      AND o.settled_on BETWEEN ? AND ?
                ),
                obs_window AS (
                    SELECT r.settled_event_ref AS event_id,
                           MAX(r.reversal_won_minor) AS obs_rev_won,
                           BOOL_OR(r.is_material_reversal) AS obs_mat,
                           BOOL_OR(r.is_statutory_or_safety_breach) AS obs_breach
                    FROM approval_desk.crutch_outcome_reversal_obs r
                    WHERE r.entity_id = ? AND r.module_id = ? AND r.action_spec = ?
                      AND (r.observed_at_utc AT TIME ZONE 'Asia/Seoul')::date BETWEEN ? AND ?
                    GROUP BY r.settled_event_ref
                ),
                combined_rev AS (
                    SELECT COALESCE(s.event_id, ow.event_id) AS event_id,
                           GREATEST(COALESCE(s.reversal_won_minor, 0), COALESCE(ow.obs_rev_won, 0)) AS eff_rev_won,
                           (COALESCE(s.is_material_reversal, FALSE) OR COALESCE(ow.obs_mat, FALSE)) AS eff_mat,
                           (COALESCE(s.is_statutory_or_safety_breach, FALSE) OR COALESCE(ow.obs_breach, FALSE)) AS eff_breach
                    FROM settled_window s
                    FULL OUTER JOIN obs_window ow ON ow.event_id = s.event_id
                    WHERE COALESCE(s.had_reversal, FALSE) = TRUE OR ow.event_id IS NOT NULL
                )
                SELECT (SELECT COUNT(DISTINCT event_id)::INTEGER FROM settled_window) AS total_n,
                       (SELECT COUNT(DISTINCT event_id)::INTEGER FROM combined_rev) AS rev_n,
                       (SELECT COUNT(DISTINCT event_id)::INTEGER FROM combined_rev
                        WHERE eff_mat = TRUE OR eff_rev_won >= ? OR eff_breach = TRUE) AS mat_n,
                       (SELECT COALESCE(SUM(eff_rev_won::NUMERIC), 0)::TEXT FROM combined_rev) AS rev_won_text
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, moduleId)
                ps.setString(3, actionSpec)
                ps.setObject(4, windowStart)
                ps.setObject(5, asOfDate)
                ps.setString(6, entityId.value)
                ps.setString(7, moduleId)
                ps.setString(8, actionSpec)
                ps.setObject(9, windowStart)
                ps.setObject(10, asOfDate)
                ps.setLong(11, MATERIAL_REVERSAL_FLOOR_KRW)
            },
            mapper = { rs ->
                rs.next()
                listOf(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4))
            },
        )
        val total30d = rolling[0].toInt()
        val rev30d = rolling[1].toInt()
        val mat30d = rolling[2].toInt()
        val revWon30dBig = BigInteger(rolling[3].substringBefore('.'))
        val revWon30d = revWon30dBig.min(BigInteger.valueOf(Long.MAX_VALUE)).toLong()

        val graduatedAtUtc = exec.queryReadOnly(
            sql = """
                SELECT MAX(recorded_at)
                FROM public.event
                WHERE entity_id = ? AND record_type = 'sys.a04_graduation'
                  AND payload_json->>'module_id' = ?
                  AND payload_json->>'action_spec' = ?
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, moduleId)
                ps.setString(3, actionSpec)
            },
            mapper = { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null },
        ) ?: exec.queryReadOnly(
            sql = """
                SELECT recorded_at_utc
                FROM t3.sealed_act
                WHERE entity_id = ? AND recorded_seq = ?
                ORDER BY recorded_at_utc DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setLong(2, ent.validFromSeq)
            },
            mapper = { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null },
        )

        val blindCheckOk = try {
            verifyPassingBlindCheck(exec, entityId, moduleId, actionSpec, effNow, latestFallbackDateKst = null, graduatedAtUtc = graduatedAtUtc)
            true
        } catch (_: Layer0Error) {
            false
        }

        val rateScaled = BigInteger.valueOf(rev30d.toLong()).multiply(BigInteger.valueOf(10_000L))
        val rateThreshold = BigInteger.valueOf(total30d.toLong()).multiply(BigInteger.valueOf(FALLBACK_REVERSAL_RATE_BPS))
        val triggerReason: String? = when {
            mat30d >= 1 -> "MATERIAL_REVERSAL_1M_OR_BREACH"
            revWon30dBig >= BigInteger.valueOf(CUMULATIVE_30D_REVERSAL_CAP_KRW) -> "CUMULATIVE_30D_3M_BREACH"
            total30d > 0 && rateScaled > rateThreshold -> "REVERSAL_RATE_GT_1PCT"
            !blindCheckOk -> "BLIND_CHECK_FAILED_OR_LAPSED"
            unreplayedUpgradeDetected -> "UNREPLAYED_UPGRADE"
            else -> null
        }

        if (triggerReason == null) {
            return@withEntityChainTx A04FallbackOutcome(
                triggered = false,
                reversals30dCount = rev30d,
                reversals30dWonMinor = revWon30d,
                total30dCount = total30d,
            )
        }

        val payload = mapOf(
            "module_id" to moduleId,
            "action_spec" to actionSpec,
            "trigger_reason" to triggerReason,
            "rev_30d_count" to rev30d,
            "rev_30d_won" to revWon30d,
        )
        val payloadJson = CanonicalJson.serialize(payload)
        val payloadSha = CanonicalJson.sha256Tagged(payloadJson)
        val systemActor = ActorRef(ActorKind.SYSTEM_SCHEDULER, "system:a04_auto_fallback")
        val recId = UUID.nameUUIDFromBytes("fallback:${entityId.value}:$moduleId:$actionSpec".toByteArray())
        val policyMeta = PolicyEpochHelper.bumpPolicyEpochWithMetadata(
            tx,
            entityId,
            mapOf("action" to "A04_AUTO_FALLBACK", "module_id" to moduleId, "action_spec" to actionSpec, "trigger_reason" to triggerReason),
        )
        val policyMetaJson = CanonicalJson.serialize(policyMeta)

        // CG4-AD-B14: Never abort auto-fallback on a closed/filed accounting month; redirect event to next OPEN
        // provisioned period or seal a bumpRecordedSeq=true T3 safety act if no open period is provisioned.
        val openTargetPeriod: PeriodId? = run {
            val reqState = Wr01ClosedPeriodGuard.queryPeriodState(exec, entityId, "STATUTORY", attributedPeriod)
            val reqProvisioned = exec.queryReadOnly(
                sql = "SELECT public.fn_period_partitions_provisioned(?)",
                binder = { ps -> ps.setString(1, attributedPeriod.value) },
                mapper = { rs -> rs.next() && rs.getBoolean(1) },
            )
            if (reqState == "OPEN" && reqProvisioned) {
                attributedPeriod
            } else {
                Wr01ClosedPeriodGuard.resolveNextOpenPeriodOrNull(exec, entityId, "STATUTORY", attributedPeriod)
            }
        }

        val (fbActId, seq) = if (openTargetPeriod != null) {
            val receipt = tx.commitEventWithAct(
                actKind = "AUTO_FALLBACK_REVERSAL_BREACH",
                outcome = "COMMITTED",
                uiLaneLabel = "DIRECT",
                authorityBasis = "A04_SELF_BRAKING_FALLBACK",
                actMetadataJson = policyMetaJson,
                actor = systemActor,
                occurredOn = asOfDate,
                attributedPeriod = openTargetPeriod,
                bookId = "STATUTORY",
                packId = "sys.core",
                recordType = "sys.a04_auto_fallback",
                recordId = recId,
                status = "FALLBACK_RUNG2_DRAFT",
                compartmentId = "GOV",
                payloadJson = payloadJson,
            )
            receipt.actId to receipt.recordedSeq
        } else {
            val sealed = tx.sealAct(
                bundleSha256 = payloadSha,
                actKind = "AUTO_FALLBACK_REVERSAL_BREACH",
                outcome = "SEALED",
                uiLaneLabel = "DIRECT",
                committedIds = listOf(moduleId, actionSpec),
                authorityBasis = "A04_SELF_BRAKING_FALLBACK",
                actMetadataJson = policyMetaJson,
                actor = systemActor,
                actPayloadSha256 = payloadSha,
                bumpRecordedSeq = true,
            )
            sealed.actId to (sealed.recordedSeq ?: tx.currentRecordedSeq())
        }

        // G3-M11(a): Never promote RUNG_1_READ up to RUNG_2_DRAFT during safety auto-fallback!
        val demotedRung = if (ent.evalRung == "RUNG_1_READ") "RUNG_1_READ" else "RUNG_2_DRAFT"
        tx.appendEntitlementModuleVersion(
            previousRowId = ent.rowId,
            moduleId = moduleId,
            packId = ent.packId,
            subledgerDomain = ent.subledgerDomain,
            ownerSeatId = ent.ownerSeatId,
            activationState = ent.activationState,
            oracleClass = ent.oracleClass,
            evalRung = demotedRung,
            autonomyPolicyClass = "OUTCOME_GATED_CRUTCH",
            graduatedActionSpecs = emptyList(),
            graduationEvidenceJson = null,
            evalPassed = ent.evalPassed,
            ledgerModeCompatibility = ent.ledgerModeCompatibility,
            effectiveSeq = seq,
        )

        val suspendedMandates = tx.closeActiveBlanketMandates(moduleId, seq)

        val notifiedSeats = listOf(ent.ownerSeatId, "SEAT_CFO").distinct()
        exec.executeModuleOwnedWrite(
            allowedSchema = "approval_desk",
            sql = """
                INSERT INTO approval_desk.a04_fallback_log
                    (fallback_id, entity_id, module_id, action_spec, trigger_reason,
                     reversals_30d_count, reversals_30d_won_minor, total_30d_count,
                     notified_seat_ids, fallback_act_id, triggered_at_utc)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """.trimIndent(),
            binder = { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, moduleId)
                ps.setString(4, actionSpec)
                ps.setString(5, triggerReason)
                ps.setInt(6, rev30d)
                ps.setLong(7, revWon30d)
                ps.setInt(8, total30d)
                ps.setArray(9, exec.createArrayOf("text", notifiedSeats.toTypedArray()))
                ps.setObject(10, fbActId)
                ps.setTimestamp(11, Timestamp.from(effNow))
            },
        )

        A04FallbackOutcome(
            triggered = true,
            triggerReason = triggerReason,
            fallbackActId = fbActId,
            suspendedMandateCount = suspendedMandates,
            reversals30dCount = rev30d,
            reversals30dWonMinor = revWon30d,
            total30dCount = total30d,
        )
    }

    private fun loadCatalogSpec(exec: ModuleTxExecutor, moduleId: String): A04ModuleSpec =
        exec.queryReadOnly(
            sql = "SELECT * FROM approval_desk.a04_module_catalog WHERE module_id = ?",
            binder = { ps -> ps.setString(1, moduleId) },
            mapper = { rs ->
                if (!rs.next()) throw Layer0Error("ERR_A04_UNKNOWN_MODULE", "Module '$moduleId' not in 21-module A-04 catalog")
                @Suppress("UNCHECKED_CAST")
                val specs = (rs.getArray("eligible_action_specs").array as Array<String>).toSet()
                A04ModuleSpec(
                    moduleId = rs.getString("module_id"),
                    bucketClass = A04BucketClass.valueOf(rs.getString("bucket_class")),
                    packId = rs.getString("pack_id"),
                    defaultOwnerSeatId = rs.getString("default_owner_seat_id"),
                    maxEvalRung = rs.getString("max_eval_rung"),
                    autonomyPolicyClass = rs.getString("autonomy_policy_class"),
                    minSettledOutcomes = (rs.getObject("min_settled_outcomes") as? Number)?.toInt(),
                    minWindowDays = (rs.getObject("min_window_days") as? Number)?.toInt(),
                    minDistinctDiversity = (rs.getObject("min_distinct_diversity") as? Number)?.toInt(),
                    requiresPreDispatchCutoff = rs.getBoolean("requires_pre_dispatch_cutoff"),
                    eligibleActionSpecs = specs,
                )
            },
        )

    private data class ActiveMandateInfo(
        val mandateId: String,
        val packId: String,
        val recordType: String,
        val currencyCode: String,
        val minorUnitScale: Int,
        val perTxCapMinor: Long,
        val rollingCapMinor: Long,
        val validFromSeq: Long,
    )

    private fun verifyActiveMandateWithinAuthority(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        moduleId: String,
        mandateId: String,
        sponsorSeatId: String,
        effNow: Instant,
    ): ActiveMandateInfo {
        val m = exec.queryReadOnly(
            sql = """
                SELECT pack_id, record_type, currency_code, minor_unit_scale,
                       per_tx_cap_minor, rolling_cap_minor, valid_to_utc, valid_from_seq
                FROM public.b3a_blanket_mandate
                WHERE entity_id = ? AND module_id = ? AND mandate_id = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, moduleId)
                ps.setString(3, mandateId)
            },
            mapper = { rs ->
                if (!rs.next()) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Gate 1 unmet: active 5D-signed b3a_blanket_mandate '$mandateId' required for '$moduleId'",
                    )
                }
                val validTo = rs.getTimestamp("valid_to_utc")?.toInstant()
                if (validTo != null && effNow.isAfter(validTo)) {
                    throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Gate 1 unmet: mandate '$mandateId' expired at $validTo")
                }
                val perTx = rs.getLong("per_tx_cap_minor")
                val rolling = rs.getLong("rolling_cap_minor")
                if (perTx <= 0L || rolling < perTx) {
                    throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Invalid mandate caps perTx=$perTx rolling=$rolling")
                }
                ActiveMandateInfo(
                    mandateId = mandateId,
                    packId = rs.getString("pack_id"),
                    recordType = rs.getString("record_type"),
                    currencyCode = rs.getString("currency_code").trim().uppercase(),
                    minorUnitScale = rs.getInt("minor_unit_scale"),
                    perTxCapMinor = perTx,
                    rollingCapMinor = rolling,
                    validFromSeq = rs.getLong("valid_from_seq"),
                )
            },
        )

        exec.queryReadOnly(
            sql = """
                SELECT max_amount_minor, max_24h_amount_minor
                FROM public.b3a_authority_matrix
                WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ?
                  AND currency_code = ? AND minor_unit_scale = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, sponsorSeatId)
                ps.setString(3, m.packId)
                ps.setString(4, m.recordType)
                ps.setString(5, m.currencyCode)
                ps.setInt(6, m.minorUnitScale)
            },
            mapper = { rs ->
                if (!rs.next()) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Gate 1 unmet: sponsor seat '$sponsorSeatId' lacks b3a_authority_matrix entry for (${m.packId}, ${m.recordType}, ${m.currencyCode}, scale=${m.minorUnitScale})",
                    )
                }
                val maxPerTx = rs.getLong("max_amount_minor")
                val maxRolling = rs.getLong("max_24h_amount_minor")
                if (m.perTxCapMinor > maxPerTx || m.rollingCapMinor > maxRolling) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Gate 1 unmet: mandate caps (perTx=${m.perTxCapMinor}, rolling=${m.rollingCapMinor}) exceed sponsor '$sponsorSeatId' authority ($maxPerTx / $maxRolling)",
                    )
                }
            },
        )
        return m
    }

    // PR30-M03: Scope fallback cutoff by (entity_id, module_id) because auto-fallback demotes the ENTIRE module
    // (graduated_action_specs = emptyList(), eval_rung = RUNG_2_DRAFT), so all sibling action specs must re-qualify post-fallback.
    private fun loadLatestFallbackDateKst(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        moduleId: String,
        @Suppress("UNUSED_PARAMETER") actionSpec: String,
    ): LocalDate? = exec.queryReadOnly(
        sql = """
            SELECT MAX(triggered_at_utc)
            FROM approval_desk.a04_fallback_log
            WHERE entity_id = ? AND module_id = ?
        """.trimIndent(),
        binder = { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, moduleId)
        },
        mapper = { rs ->
            if (rs.next()) rs.getTimestamp(1)?.toInstant()?.atZone(KST)?.toLocalDate() else null
        },
    )

    private data class OutcomeStats(
        val totalCount: Int,
        val spanDays: Long,
        val distinctDiversity: Int,
        val maxExposureMinor: Long,
        val upperBandCount: Int,
        val materialReversals: Int,
        val minorReversals: Int,
    )

    private fun loadSettledOutcomeStats(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        moduleId: String,
        actionSpec: String,
        mandateCurrencyCode: String,
        upperBandFloorMinor: Long,
        afterFallbackDateKst: LocalDate?,
        asOfDateKst: LocalDate,
    ): OutcomeStats = exec.queryReadOnly(
        // G3-M11(c) + G3-B03: Match mandateCurrencyCode on BOTH settlements (denominator) and reversals (numerator),
        // and collapse multiple append-only reversal escalation rows per event via MAX/BOOL_OR before classifying minor vs material!
        sql = """
            WITH obs_agg AS (
                SELECT settled_event_ref,
                       MAX(reversal_won_minor) AS obs_rev_won,
                       BOOL_OR(is_material_reversal) AS obs_mat,
                       BOOL_OR(is_statutory_or_safety_breach) AS obs_breach
                FROM approval_desk.crutch_outcome_reversal_obs
                WHERE entity_id = ? AND module_id = ? AND action_spec = ?
                GROUP BY settled_event_ref
            ),
            per_event AS (
                SELECT o.event_id,
                       o.settled_on,
                       o.diversity_key,
                       o.exposure_minor,
                       (o.had_reversal OR r.settled_event_ref IS NOT NULL) AS eff_had_rev,
                       GREATEST(o.reversal_won_minor, COALESCE(r.obs_rev_won, 0)) AS eff_rev_won,
                       (o.is_material_reversal OR COALESCE(r.obs_mat, FALSE)
                        OR GREATEST(o.reversal_won_minor, COALESCE(r.obs_rev_won, 0)) >= ?
                        OR o.is_statutory_or_safety_breach OR COALESCE(r.obs_breach, FALSE)) AS eff_is_mat
                FROM approval_desk.crutch_settled_outcome o
                LEFT JOIN obs_agg r ON r.settled_event_ref = o.event_id
                WHERE o.entity_id = ? AND o.module_id = ? AND o.action_spec = ?
                  AND o.currency_code = ?
                  AND o.settled_on <= ?
                  AND (?::DATE IS NULL OR o.settled_on > ?::DATE)
            )
            SELECT COUNT(DISTINCT event_id)::INTEGER AS total_n,
                   MIN(settled_on) AS min_date,
                   MAX(settled_on) AS max_date,
                   COUNT(DISTINCT diversity_key)::INTEGER AS div_n,
                   COALESCE(MAX(exposure_minor), 0)::BIGINT AS max_exp,
                   COUNT(DISTINCT event_id) FILTER (WHERE exposure_minor >= ?)::INTEGER AS upper_n,
                   COUNT(DISTINCT event_id) FILTER (WHERE eff_is_mat = TRUE)::INTEGER AS mat_n,
                   COUNT(DISTINCT event_id) FILTER (WHERE eff_had_rev = TRUE AND eff_is_mat = FALSE)::INTEGER AS min_n
            FROM per_event
        """.trimIndent(),
        binder = { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, moduleId)
            ps.setString(3, actionSpec)
            ps.setLong(4, MATERIAL_REVERSAL_FLOOR_KRW)
            ps.setString(5, entityId.value)
            ps.setString(6, moduleId)
            ps.setString(7, actionSpec)
            ps.setString(8, mandateCurrencyCode)
            ps.setObject(9, asOfDateKst)
            if (afterFallbackDateKst != null) {
                ps.setObject(10, afterFallbackDateKst)
                ps.setObject(11, afterFallbackDateKst)
            } else {
                ps.setNull(10, java.sql.Types.DATE)
                ps.setNull(11, java.sql.Types.DATE)
            }
            ps.setLong(12, upperBandFloorMinor)
        },
        mapper = { rs ->
            rs.next()
            val minD = rs.getObject("min_date", LocalDate::class.java)
            val maxD = rs.getObject("max_date", LocalDate::class.java)
            val span = if (minD != null && maxD != null) ChronoUnit.DAYS.between(minD, maxD) else 0L
            OutcomeStats(
                totalCount = rs.getInt("total_n"),
                spanDays = span,
                distinctDiversity = rs.getInt("div_n"),
                maxExposureMinor = rs.getLong("max_exp"),
                upperBandCount = rs.getInt("upper_n"),
                materialReversals = rs.getInt("mat_n"),
                minorReversals = rs.getInt("min_n"),
            )
        },
    )

    private fun verifyPassingBlindCheck(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        moduleId: String,
        actionSpec: String,
        nowUtc: Instant,
        latestFallbackDateKst: LocalDate?,
        graduatedAtUtc: Instant? = null,
    ) {
        exec.queryReadOnly(
            sql = """
                SELECT sample_size, defect_count, trap_suite_size, trap_suite_passed, passed, checked_at_utc
                FROM approval_desk.crutch_blind_check
                WHERE entity_id = ? AND module_id = ? AND action_spec = ? AND check_kind = 'QUARTERLY_N15_EXPERT_DRIFT'
                ORDER BY checked_at_utc DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, moduleId)
                ps.setString(3, actionSpec)
            },
            mapper = { rs ->
                if (!rs.next()) {
                    throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Missing quarterly N=15 blind expert drift check")
                }
                val sample = rs.getInt("sample_size")
                val defectCount = rs.getInt("defect_count")
                val trapSize = rs.getInt("trap_suite_size")
                val trapPassed = rs.getBoolean("trap_suite_passed")
                val passed = rs.getBoolean("passed")
                val checkedAt = rs.getTimestamp("checked_at_utc").toInstant()
                val ageDays = ChronoUnit.DAYS.between(checkedAt, nowUtc)
                val checkedDateKst = checkedAt.atZone(KST).toLocalDate()
                val preFallback = latestFallbackDateKst != null && !checkedDateKst.isAfter(latestFallbackDateKst)
                if (!passed || defectCount != 0 || sample < BLIND_CHECK_MIN_SAMPLE || !trapPassed || trapSize < TRAP_SUITE_MIN_SIZE ||
                    checkedAt.isAfter(nowUtc) || ageDays !in 0L..BLIND_CHECK_MAX_AGE_DAYS || preFallback
                ) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Quarterly blind check invalid/lapsed (passed=$passed, defects=$defectCount, sample=$sample, traps=$trapSize/$trapPassed, ageDays=$ageDays, preFallback=$preFallback)",
                    )
                }
            },
        )

        // G3-M11(d): Evaluate MONTHLY_C08_VETERAN_SPOT at module level (accepting module-wide '*' or action-specific checks,
        // and failing closed if the latest monthly check on the module failed or >31d elapsed since graduation without a fresh pass!).
        exec.queryReadOnly(
            sql = """
                SELECT defect_count, passed, checked_at_utc
                FROM approval_desk.crutch_blind_check
                WHERE entity_id = ? AND module_id = ? AND check_kind = 'MONTHLY_C08_VETERAN_SPOT'
                ORDER BY checked_at_utc DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, moduleId)
            },
            mapper = { rs ->
                val overdueSinceGrad = graduatedAtUtc != null && ChronoUnit.DAYS.between(graduatedAtUtc, nowUtc) > MONTHLY_C08_MAX_AGE_DAYS
                if (rs.next()) {
                    val defectCount = rs.getInt("defect_count")
                    val passed = rs.getBoolean("passed")
                    val checkedAt = rs.getTimestamp("checked_at_utc").toInstant()
                    val ageDays = ChronoUnit.DAYS.between(checkedAt, nowUtc)
                    val checkedDateKst = checkedAt.atZone(KST).toLocalDate()
                    val preFallback = latestFallbackDateKst != null && !checkedDateKst.isAfter(latestFallbackDateKst)
                    val preGrad = overdueSinceGrad && checkedAt.isBefore(graduatedAtUtc)
                    if (!passed || defectCount != 0 || checkedAt.isAfter(nowUtc) || ageDays !in 0L..MONTHLY_C08_MAX_AGE_DAYS || preGrad || preFallback) {
                        throw Layer0Error(
                            "ERR_A04_GRADUATION_BAR_UNMET",
                            "Monthly C-08 veteran spot check failed or lapsed for module '$moduleId' (passed=$passed, defects=$defectCount, ageDays=$ageDays, preGrad=$preGrad, preFallback=$preFallback)",
                        )
                    }
                } else if (overdueSinceGrad) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Monthly C-08 veteran spot check missing and overdue (>31d since graduation at $graduatedAtUtc)",
                    )
                }
            },
        )
    }

    private data class EntitlementRow(
        val rowId: UUID,
        val packId: String,
        val subledgerDomain: String,
        val ownerSeatId: String,
        val activationState: String,
        val oracleClass: String,
        val evalRung: String,
        val autonomyPolicyClass: String,
        val graduatedActionSpecs: List<String>,
        val graduationEvidenceJson: String?,
        val evalPassed: Boolean,
        val ledgerModeCompatibility: String,
        val validFromSeq: Long,
    )

    private fun loadCurrentEntitlement(exec: ModuleTxExecutor, entityId: EntityId, moduleId: String): EntitlementRow =
        exec.queryReadOnly(
            sql = """
                SELECT row_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class,
                       eval_rung, autonomy_policy_class, graduated_action_specs, graduation_evidence_json,
                       eval_passed, ledger_mode_compatibility, valid_from_seq
                FROM public.entitlement_module
                WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, moduleId)
            },
            mapper = { rs ->
                if (!rs.next()) throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module '$moduleId' not provisioned in entitlement_module")
                @Suppress("UNCHECKED_CAST")
                val grads = (rs.getArray("graduated_action_specs").array as Array<String>).toList()
                EntitlementRow(
                    rowId = rs.getObject("row_id") as UUID,
                    packId = rs.getString("pack_id"),
                    subledgerDomain = rs.getString("subledger_domain"),
                    ownerSeatId = rs.getString("owner_seat_id"),
                    activationState = rs.getString("activation_state"),
                    oracleClass = rs.getString("oracle_class"),
                    evalRung = rs.getString("eval_rung"),
                    autonomyPolicyClass = rs.getString("autonomy_policy_class"),
                    graduatedActionSpecs = grads,
                    graduationEvidenceJson = rs.getString("graduation_evidence_json"),
                    evalPassed = rs.getBoolean("eval_passed"),
                    ledgerModeCompatibility = rs.getString("ledger_mode_compatibility"),
                    validFromSeq = rs.getLong("valid_from_seq"),
                )
            },
        )
}
