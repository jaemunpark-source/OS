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
        const val TRAP_SUITE_MIN_SIZE = 50
        private val KST = ZoneId.of("Asia/Seoul")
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
    ): UUID {
        if (exposureMinor <= 0L) {
            throw Layer0Error("ERR_A04_TRIVIAL_NOOP_EXCLUDED", "Trivial 0-won no-op pings are excluded from A-04 settled outcomes")
        }
        val isMaterial = hadReversal && (reversalWonMinor >= MATERIAL_REVERSAL_FLOOR_KRW || isStatutoryOrSafetyBreach)
        val outcomeId = UUID.randomUUID()
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                EntityFreezeGuard.assertNotFrozen(conn, entityId)
                val insertedId = conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.crutch_settled_outcome
                        (outcome_id, entity_id, module_id, action_spec, event_id, diversity_key,
                         exposure_minor, currency_code, settled_on, had_reversal, reversal_won_minor,
                         is_statutory_or_safety_breach, is_material_reversal)
                    VALUES (?,?,?,?,?,?,?,'KRW',?,?,?,?,?)
                    ON CONFLICT (entity_id, module_id, action_spec, event_id) DO NOTHING
                    RETURNING outcome_id
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, outcomeId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, moduleId)
                    ps.setString(4, actionSpec)
                    ps.setObject(5, eventId)
                    ps.setString(6, CanonicalJson.normalizeNfc(diversityKey).trim())
                    ps.setLong(7, exposureMinor)
                    ps.setObject(8, settledOn)
                    ps.setBoolean(9, hadReversal)
                    ps.setLong(10, reversalWonMinor)
                    ps.setBoolean(11, isStatutoryOrSafetyBreach)
                    ps.setBoolean(12, isMaterial)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getObject(1) as UUID else null }
                }
                val resolvedId = insertedId ?: conn.prepareStatement(
                    """
                    SELECT outcome_id
                    FROM approval_desk.crutch_settled_outcome
                    WHERE entity_id = ? AND module_id = ? AND action_spec = ? AND event_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, moduleId)
                    ps.setString(3, actionSpec)
                    ps.setObject(4, eventId)
                    ps.executeQuery().use { rs ->
                        if (rs.next()) rs.getObject(1) as UUID else outcomeId
                    }
                }
                conn.commit()
                return resolvedId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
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
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * Evaluates all 4 mandatory A-04 / C3 graduation gates and temporally appends the graduated
     * `entitlement_module` row strictly via `WriteGateTx.appendEntitlementModuleVersion`.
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

            val mandatePerTxCap = verifyActiveMandateWithinAuthority(exec, req.entityId, req.moduleId, req.mandateId, req.cfoActor.seatId!!, effNow)

            if (!req.r2dUndoReplayPassed) {
                throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Passing r2d pre-close undo replay certificate required (Gate 2)")
            }
            if (spec.requiresPreDispatchCutoff && !req.preDispatchCutoffConfigured) {
                throw Layer0Error(
                    "ERR_A04_GRADUATION_BAR_UNMET",
                    "Physical fulfillment crutch '${req.moduleId}' requires enforced pre-dispatch release cutoff window (Gate 2)",
                )
            }

            val upperBandFloor = (mandatePerTxCap + 1L) / 2L
            val asOfDateKst = effNow.atZone(KST).toLocalDate()
            val latestFallbackDate = loadLatestFallbackDateKst(exec, req.entityId, req.moduleId, req.actionSpec)
            val stats = loadSettledOutcomeStats(exec, req.entityId, req.moduleId, req.actionSpec, upperBandFloor, latestFallbackDate, asOfDateKst)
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
            if (stats.minorReversals.toLong() * 10_000L >= stats.totalCount.toLong() * GRADUATION_MAX_MINOR_REVERSAL_BPS) {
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
                    "Exposure-band stratification unmet: upper-band (>= $upperBandFloor) count=${stats.upperBandCount} < required $minUpperBandCount",
                )
            }
            verifyPassingBlindCheck(exec, req.entityId, req.moduleId, req.actionSpec, effNow, latestFallbackDate)

            val evidenceMap = linkedMapOf<String, Any?>(
                "action_spec" to req.actionSpec,
                "mandate_id" to req.mandateId,
                "settled_n" to stats.totalCount,
                "span_days" to stats.spanDays,
                "distinct_diversity" to stats.distinctDiversity,
                "max_exposure_minor" to stats.maxExposureMinor,
                "upper_band_count" to stats.upperBandCount,
                "minor_reversals" to stats.minorReversals,
                "material_reversals" to 0,
                "pre_dispatch_cutoff" to req.preDispatchCutoffConfigured,
            )
            val wysiwysDoc = CanonicalJson.serialize(
                mapOf(
                    "schema" to "SignerSawCanonicalDoc_V1",
                    "kind" to "A04_SUBACTION_GRADUATION",
                    "entity_id" to req.entityId.value,
                    "module_id" to req.moduleId,
                    "action_spec" to req.actionSpec,
                    "mandate_id" to req.mandateId,
                    "owner_seat_id" to req.ownerActor.seatId,
                    "evidence" to evidenceMap,
                ),
            )
            val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
            if (req.cfoPasskeyAssertion != null) {
                authService.verifyWebAuthnWysiwysInTx(
                    exec, req.entityId, req.cfoActor, cfoPrincipal, wysiwysSha, req.cfoPasskeyAssertion,
                    req.expectedRpId, req.expectedOrigin, req.tlsVersion,
                )
            } else if (!req.cfoActor.hw2faVerified) {
                throw Layer0Error("ERR_2FA_REQUIRED", "A-04 graduation requires Lane 5D CFO hardware 2FA / Passkey")
            }

            val payloadJson = CanonicalJson.serialize(
                mapOf(
                    "module_id" to req.moduleId,
                    "action_spec" to req.actionSpec,
                    "mandate_id" to req.mandateId,
                    "settled_n" to stats.totalCount,
                ),
            )
            val recId = UUID.nameUUIDFromBytes("${req.entityId.value}:${req.moduleId}:${req.actionSpec}".toByteArray())
            val cfoSignedActor = req.cfoActor.copy(principalKeyId = cfoPrincipal, hw2faVerified = true)
            val receipt = tx.commitEventWithAct(
                actKind = "SIGN:A04_GRADUATE_ACTION",
                outcome = "COMMITTED",
                uiLaneLabel = "5D",
                signatureScope = "STANDING_RULE",
                authorityBasis = "A04_OUTCOME_GATED_GRADUATION",
                signerSawText = wysiwysDoc,
                signerSawSha256 = wysiwysSha,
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
                graduationEvidenceJson = CanonicalJson.serialize(evidenceMap + ("graduation_act_id" to actId.toString())),
                evalPassed = true,
                ledgerModeCompatibility = ent.ledgerModeCompatibility,
                effectiveSeq = seq,
            )

            tx.bumpPolicyEpoch()
            actId
        }

    /**
     * Deterministic self-braking Auto-Fallback evaluator (Spec 4C §4.3):
     * Atomically appends temporal `entitlement_module` with `graduated_action_specs = '{}'` and closes
     * matching `b3a_blanket_mandate` rows strictly through `:core-layer0` WriteGateTx APIs.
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
        EntityFreezeGuard.assertNotFrozen(exec, entityId)
        val ent = loadCurrentEntitlement(exec, entityId, moduleId)
        if (actionSpec !in ent.graduatedActionSpecs) {
            return@withEntityChainTx A04FallbackOutcome(triggered = false)
        }

        val asOfDate = effNow.atZone(KST).toLocalDate()
        val windowStart = asOfDate.minusDays(29)
        val rolling = exec.queryReadOnly(
            sql = """
                SELECT COUNT(DISTINCT event_id)::INTEGER AS total_n,
                       COUNT(DISTINCT event_id) FILTER (WHERE had_reversal = TRUE)::INTEGER AS rev_n,
                       COUNT(DISTINCT event_id) FILTER (WHERE is_material_reversal = TRUE OR reversal_won_minor >= ? OR is_statutory_or_safety_breach = TRUE)::INTEGER AS mat_n,
                       COALESCE(SUM(reversal_won_minor), 0)::BIGINT AS rev_won
                FROM approval_desk.crutch_settled_outcome
                WHERE entity_id = ? AND module_id = ? AND action_spec = ?
                  AND settled_on BETWEEN ? AND ?
            """.trimIndent(),
            binder = { ps ->
                ps.setLong(1, MATERIAL_REVERSAL_FLOOR_KRW)
                ps.setString(2, entityId.value)
                ps.setString(3, moduleId)
                ps.setString(4, actionSpec)
                ps.setObject(5, windowStart)
                ps.setObject(6, asOfDate)
            },
            mapper = { rs ->
                rs.next()
                listOf(rs.getLong(1), rs.getLong(2), rs.getLong(3), rs.getLong(4))
            },
        )
        val total30d = rolling[0].toInt()
        val rev30d = rolling[1].toInt()
        val mat30d = rolling[2].toInt()
        val revWon30d = rolling[3]

        val blindCheckOk = try {
            verifyPassingBlindCheck(exec, entityId, moduleId, actionSpec, effNow, latestFallbackDateKst = null)
            true
        } catch (_: Layer0Error) {
            false
        }

        val triggerReason: String? = when {
            mat30d >= 1 -> "MATERIAL_REVERSAL_1M_OR_BREACH"
            revWon30d >= CUMULATIVE_30D_REVERSAL_CAP_KRW -> "CUMULATIVE_30D_3M_BREACH"
            total30d > 0 && (rev30d.toLong() * 10_000L > total30d.toLong() * FALLBACK_REVERSAL_RATE_BPS) -> "REVERSAL_RATE_GT_1PCT"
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

        Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, entityId, "STATUTORY", attributedPeriod)
        tx.assertPeriodProvisioned(attributedPeriod)

        val payload = mapOf(
            "module_id" to moduleId,
            "action_spec" to actionSpec,
            "trigger_reason" to triggerReason,
            "rev_30d_count" to rev30d,
            "rev_30d_won" to revWon30d,
        )
        val payloadJson = CanonicalJson.serialize(payload)
        val systemActor = ActorRef(ActorKind.SYSTEM_SCHEDULER, "system:a04_auto_fallback")
        val recId = UUID.nameUUIDFromBytes("fallback:${entityId.value}:$moduleId:$actionSpec".toByteArray())
        val receipt = tx.commitEventWithAct(
            actKind = "AUTO_FALLBACK_REVERSAL_BREACH",
            outcome = "COMMITTED",
            uiLaneLabel = "DIRECT",
            authorityBasis = "A04_SELF_BRAKING_FALLBACK",
            actor = systemActor,
            occurredOn = asOfDate,
            attributedPeriod = attributedPeriod,
            bookId = "STATUTORY",
            packId = "sys.core",
            recordType = "sys.a04_auto_fallback",
            recordId = recId,
            status = "FALLBACK_RUNG2_DRAFT",
            compartmentId = "GOV",
            payloadJson = payloadJson,
        )
        val fbActId = receipt.actId
        val seq = receipt.recordedSeq

        tx.appendEntitlementModuleVersion(
            previousRowId = ent.rowId,
            moduleId = moduleId,
            packId = ent.packId,
            subledgerDomain = ent.subledgerDomain,
            ownerSeatId = ent.ownerSeatId,
            activationState = ent.activationState,
            oracleClass = ent.oracleClass,
            evalRung = "RUNG_2_DRAFT",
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

        tx.bumpPolicyEpoch()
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

    private fun verifyActiveMandateWithinAuthority(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        moduleId: String,
        mandateId: String,
        sponsorSeatId: String,
        effNow: Instant,
    ): Long {
        val m = exec.queryReadOnly(
            sql = """
                SELECT pack_id, record_type, currency_code, per_tx_cap_minor, rolling_cap_minor, valid_to_utc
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
                listOf(rs.getString("pack_id"), rs.getString("record_type"), rs.getString("currency_code"), perTx.toString(), rolling.toString())
            },
        )
        val packId = m[0]
        val recordType = m[1]
        val currencyCode = m[2]
        val perTx = m[3].toLong()
        val rolling = m[4].toLong()

        exec.queryReadOnly(
            sql = """
                SELECT max_amount_minor, max_24h_amount_minor
                FROM public.b3a_authority_matrix
                WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ?
                  AND currency_code = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, sponsorSeatId)
                ps.setString(3, packId)
                ps.setString(4, recordType)
                ps.setString(5, currencyCode)
            },
            mapper = { rs ->
                if (!rs.next()) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Gate 1 unmet: sponsor seat '$sponsorSeatId' lacks b3a_authority_matrix entry for ($packId, $recordType, $currencyCode)",
                    )
                }
                val maxPerTx = rs.getLong("max_amount_minor")
                val maxRolling = rs.getLong("max_24h_amount_minor")
                if (perTx > maxPerTx || rolling > maxRolling) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Gate 1 unmet: mandate caps (perTx=$perTx, rolling=$rolling) exceed sponsor '$sponsorSeatId' authority ($maxPerTx / $maxRolling)",
                    )
                }
            },
        )
        return perTx
    }

    private fun loadLatestFallbackDateKst(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        moduleId: String,
        actionSpec: String,
    ): LocalDate? = exec.queryReadOnly(
        sql = """
            SELECT MAX(triggered_at_utc)
            FROM approval_desk.a04_fallback_log
            WHERE entity_id = ? AND module_id = ? AND action_spec = ?
        """.trimIndent(),
        binder = { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, moduleId)
            ps.setString(3, actionSpec)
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
        upperBandFloorMinor: Long,
        afterFallbackDateKst: LocalDate?,
        asOfDateKst: LocalDate,
    ): OutcomeStats = exec.queryReadOnly(
        sql = """
            SELECT COUNT(DISTINCT event_id)::INTEGER AS total_n,
                   MIN(settled_on) AS min_date,
                   MAX(settled_on) AS max_date,
                   COUNT(DISTINCT diversity_key)::INTEGER AS div_n,
                   COALESCE(MAX(exposure_minor), 0)::BIGINT AS max_exp,
                   COUNT(DISTINCT event_id) FILTER (WHERE exposure_minor >= ?)::INTEGER AS upper_n,
                   COUNT(DISTINCT event_id) FILTER (WHERE is_material_reversal = TRUE OR reversal_won_minor >= ? OR is_statutory_or_safety_breach = TRUE)::INTEGER AS mat_n,
                   COUNT(DISTINCT event_id) FILTER (WHERE had_reversal = TRUE AND is_material_reversal = FALSE AND reversal_won_minor < ? AND is_statutory_or_safety_breach = FALSE)::INTEGER AS min_n
            FROM approval_desk.crutch_settled_outcome
            WHERE entity_id = ? AND module_id = ? AND action_spec = ?
              AND settled_on <= ?
              AND (?::DATE IS NULL OR settled_on > ?::DATE)
        """.trimIndent(),
        binder = { ps ->
            ps.setLong(1, upperBandFloorMinor)
            ps.setLong(2, MATERIAL_REVERSAL_FLOOR_KRW)
            ps.setLong(3, MATERIAL_REVERSAL_FLOOR_KRW)
            ps.setString(4, entityId.value)
            ps.setString(5, moduleId)
            ps.setString(6, actionSpec)
            ps.setObject(7, asOfDateKst)
            if (afterFallbackDateKst != null) {
                ps.setObject(8, afterFallbackDateKst)
                ps.setObject(9, afterFallbackDateKst)
            } else {
                ps.setNull(8, java.sql.Types.DATE)
                ps.setNull(9, java.sql.Types.DATE)
            }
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
    ) {
        exec.queryReadOnly(
            sql = """
                SELECT sample_size, trap_suite_size, trap_suite_passed, passed, checked_at_utc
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
                val trapSize = rs.getInt("trap_suite_size")
                val trapPassed = rs.getBoolean("trap_suite_passed")
                val passed = rs.getBoolean("passed")
                val checkedAt = rs.getTimestamp("checked_at_utc").toInstant()
                val ageDays = ChronoUnit.DAYS.between(checkedAt, nowUtc)
                val checkedDateKst = checkedAt.atZone(KST).toLocalDate()
                val preFallback = latestFallbackDateKst != null && !checkedDateKst.isAfter(latestFallbackDateKst)
                if (!passed || sample < BLIND_CHECK_MIN_SAMPLE || !trapPassed || trapSize < TRAP_SUITE_MIN_SIZE ||
                    checkedAt.isAfter(nowUtc) || ageDays !in 0L..BLIND_CHECK_MAX_AGE_DAYS || preFallback
                ) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Quarterly blind check invalid/lapsed (passed=$passed, sample=$sample, traps=$trapSize/$trapPassed, ageDays=$ageDays, preFallback=$preFallback)",
                    )
                }
            },
        )

        exec.queryReadOnly(
            sql = """
                SELECT passed, checked_at_utc
                FROM approval_desk.crutch_blind_check
                WHERE entity_id = ? AND module_id = ? AND action_spec = ? AND check_kind = 'MONTHLY_C08_VETERAN_SPOT'
                ORDER BY checked_at_utc DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, moduleId)
                ps.setString(3, actionSpec)
            },
            mapper = { rs ->
                if (rs.next()) {
                    val passed = rs.getBoolean("passed")
                    val checkedAt = rs.getTimestamp("checked_at_utc").toInstant()
                    val ageDays = ChronoUnit.DAYS.between(checkedAt, nowUtc)
                    if (!passed || checkedAt.isAfter(nowUtc) || ageDays !in 0L..31L) {
                        throw Layer0Error(
                            "ERR_A04_GRADUATION_BAR_UNMET",
                            "Monthly C-08 veteran spot check failed or lapsed (passed=$passed, ageDays=$ageDays)",
                        )
                    }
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
        val evalPassed: Boolean,
        val ledgerModeCompatibility: String,
    )

    private fun loadCurrentEntitlement(exec: ModuleTxExecutor, entityId: EntityId, moduleId: String): EntitlementRow =
        exec.queryReadOnly(
            sql = """
                SELECT row_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class,
                       eval_rung, autonomy_policy_class, graduated_action_specs, eval_passed, ledger_mode_compatibility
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
                    evalPassed = rs.getBoolean("eval_passed"),
                    ledgerModeCompatibility = rs.getString("ledger_mode_compatibility"),
                )
            },
        )
}
