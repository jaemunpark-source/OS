package kr.ai.os.accounting

import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.CardRenderSanitizer
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.ModuleTxExecutor
import kr.ai.os.core.ScaledDecimal
import java.sql.Connection
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.util.UUID

data class JeongyeolCheckRequest(
    val entityId: EntityId,
    val actor: ActorRef,
    val packId: String,
    val recordType: String,
    val amount: MinorAmount,
    val functionalKrwAmount: Long? = null,
    val rateDate: LocalDate? = null,
    val counterpartyId: String? = null,
    val contractId: String? = null,
    val makerPersonTokenId: String? = null,
    val makerPrincipalKeyId: String? = null,
    val isBindingApproval: Boolean = true,
    val rollingWindowDays: Int = 30,
    val nowUtc: Instant = Instant.now(),
)

data class JeongyeolVerdict(
    val allowed: Boolean,
    val singleCapMinor: Long,
    val rolling24hCumulativeMinor: Long,
    val rolling24hCapMinor: Long,
    val rollingWindowCumulativeMinor: Long,
    val rollingWindowCapMinor: Long,
    val rollingWindowDays: Int,
)

enum class StaffAiSessionMode { READ_ONLY_QUERY, WRITE_OR_DRAFT }

data class StaffAiSessionScope(
    val entityId: EntityId,
    val sessionMode: StaffAiSessionMode,
    val pinnedEntityIds: Set<EntityId>,
    val workUnitIds: Set<String>,
    val allowedCompartments: Set<String>,
    val isCfoCrossDepartmentRead: Boolean = false,
)

/**
 * FB-1.3 Deterministic Authority (`전결`), Rolling 24h-30d Transaction-Splitting (`쪼개기 결재 차단`),
 * Fail-Closed Empty-Filter Authz (`ERR_AUTHZ_EMPTY_FILTER`), and Staff AI Session Scoping Guards.
 */
object JeongyeolAndSplittingGuard {
    const val NO_CONTRACT_BUCKET = "__NO_CONTRACT__"
    private const val MIN_ROLLING_DAYS = 1
    private const val MAX_ROLLING_DAYS = 30
    private val KST_ZONE = ZoneId.of("Asia/Seoul")
    private val WILDCARD_TOKENS = setOf("*", "%", "all")

    fun normalizeCounterparty(raw: String?): String {
        val cleaned = CanonicalJson.normalizeNfc(raw.orEmpty()).trim()
        if (cleaned.isEmpty()) {
            throw Layer0Error("ERR_COUNTERPARTY_REQUIRED", "Counterparty ID is required for authority & splitting checks")
        }
        return cleaned
    }

    fun normalizeContractBucket(raw: String?): String =
        CanonicalJson.normalizeNfc(raw.orEmpty()).trim().ifEmpty { NO_CONTRACT_BUCKET }

    /**
     * Deterministically evaluates `전결` authority and rolling 24h & 30d `(counterparty, contract)` splitting limits.
     * Always fails closed (`HARD_BLOCK`) — zero soft warnings, zero LLM classifiers.
     */
    fun assertAuthorityAndNoSplitting(conn: Connection, req: JeongyeolCheckRequest): JeongyeolVerdict {
        if (req.amount.amountMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Transaction amount must be > 0, got ${req.amount.amountMinor}")
        }
        if (req.rollingWindowDays !in MIN_ROLLING_DAYS..MAX_ROLLING_DAYS) {
            throw Layer0Error(
                "ERR_INVALID_SPLITTING_WINDOW",
                "Rolling splitting window must be in 1..30 days (24h-30d), got ${req.rollingWindowDays}",
            )
        }

        if (req.isBindingApproval && req.actor.actorKind == ActorKind.AGENT) {
            val staticTemplate = CardRenderSanitizer.renderHardBlockDenial("ACCESS_DENIED", "agent-jeongyeol-block")
            throw Layer0Error(
                "ERR_AGENT_NO_JEONGYEOL",
                "$staticTemplate | HARD_BLOCK: Agent '${req.actor.actorId}' cannot hold binding 전결 authority",
            )
        }

        val krwAmount = resolveFunctionalKrwAmount(conn, req)

        val entitySingleCap = Layer1PolicyStore.requireLongParam(
            conn, req.entityId, CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR, "amount_minor",
        )
        val entityRolling24hCap = Layer1PolicyStore.requireLongParam(
            conn, req.entityId, CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR, "amount_minor",
        )
        val rolling30dCap = Layer1PolicyStore.requireLongParam(
            conn, req.entityId, CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR, "amount_minor",
        )

        var effectiveSingleCap = entitySingleCap
        var effective24hCap = entityRolling24hCap

        if (req.isBindingApproval && req.actor.actorKind == ActorKind.HUMAN) {
            val seatId = req.actor.seatId?.trim().orEmpty()
            if (seatId.isEmpty()) {
                throw Layer0Error(
                    "ERR_EXCEEDS_AUTHORITY_CAP",
                    "HARD_BLOCK: Binding approval requires an active seated human actor",
                )
            }
            val holding = lookupActiveSeatHolding(conn, req.entityId, seatId, req.actor.personTokenId)
                ?: throw Layer0Error(
                    "ERR_ACTOR_NOT_SEATED_OR_EXPIRED",
                    "HARD_BLOCK: Binding approver '${req.actor.actorId}' holds no active t1_seat_holding on seat '$seatId'",
                )
            val checkerPerson = req.actor.personTokenId ?: holding.first
            val checkerPrincipal = req.actor.principalKeyId ?: holding.second
            if (req.actor.personTokenId != null && req.actor.personTokenId != holding.first) {
                throw Layer0Error(
                    "ERR_MAKER_CHECKER_VIOLATION",
                    "Actor person_token_id does not match active seat holding for '$seatId'",
                )
            }
            if (req.actor.principalKeyId != null && req.actor.principalKeyId != holding.second) {
                throw Layer0Error(
                    "ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER",
                    "Actor principal_key_id does not match active seat holding for '$seatId'",
                )
            }
            if (req.makerPersonTokenId != null && req.makerPersonTokenId == checkerPerson) {
                throw Layer0Error(
                    "ERR_MAKER_CHECKER_VIOLATION",
                    "HARD_BLOCK: Maker and checker share person_token_id '$checkerPerson'",
                )
            }
            if (req.makerPrincipalKeyId != null && req.makerPrincipalKeyId == checkerPrincipal) {
                throw Layer0Error(
                    "ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER",
                    "HARD_BLOCK: Maker and checker share principal_key_id '$checkerPrincipal'",
                )
            }

            val seatCaps = lookupSeatCapsOrNull(
                conn = conn,
                entityId = req.entityId,
                seatId = seatId,
                packId = req.packId,
                recordType = req.recordType,
            ) ?: throw Layer0Error(
                "ERR_EXCEEDS_AUTHORITY_CAP",
                "HARD_BLOCK: Seat '$seatId' has no active b3a_authority_matrix authorization for '${req.recordType}'",
            )
            effectiveSingleCap = minOf(effectiveSingleCap, seatCaps.first)
            effective24hCap = minOf(effective24hCap, seatCaps.second)
        }

        if (krwAmount > effectiveSingleCap) {
            throw Layer0Error(
                "ERR_EXCEEDS_AUTHORITY_CAP",
                "HARD_BLOCK: Functional amount $krwAmount KRW exceeds deterministic 전결 single cap $effectiveSingleCap KRW (escalate to 5D CFO 2FA)",
            )
        }

        val normCounterparty = normalizeCounterparty(req.counterpartyId)
        val normContract = normalizeContractBucket(req.contractId)

        // Lock per (entity, counterparty, contract) in KRW functional space to prevent concurrent & cross-currency split races.
        conn.prepareStatement("SELECT pg_advisory_xact_lock(?)").use { ps ->
            ps.setLong(
                1,
                CanonicalJson.advisoryKeyInt64(
                    "L1_SPLIT_GUARD",
                    "${req.entityId.value}:$normCounterparty:$normContract:KRW",
                ),
            )
            ps.execute()
        }

        // Clamp monotonically against persisted spend timestamps so backdated caller clocks cannot evade rolling windows.
        val effectiveNow = clampMonotonicEvalTime(conn, req.entityId, req.nowUtc)

        val prior24h = sumCounterpartyContractSpend(
            conn = conn,
            entityId = req.entityId,
            counterpartyId = normCounterparty,
            contractId = normContract,
            fromUtc = effectiveNow.minusSeconds(86_400L),
            toUtc = effectiveNow,
        )
        val prior30d = sumCounterpartyContractSpend(
            conn = conn,
            entityId = req.entityId,
            counterpartyId = normCounterparty,
            contractId = normContract,
            fromUtc = effectiveNow.minusSeconds(MAX_ROLLING_DAYS.toLong() * 86_400L),
            toUtc = effectiveNow,
        )

        val cum24h = Math.addExact(prior24h, krwAmount)
        val cum30d = Math.addExact(prior30d, krwAmount)
        val aiDefectTag = if (req.actor.actorKind == ActorKind.AGENT) " [HIGH_SEV_AI_SPLITTING_DEFECT]" else ""

        if (cum24h > effective24hCap) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiDefectTag: 24h cumulative $cum24h KRW for ($normCounterparty, $normContract) exceeds rolling 24h cap $effective24hCap KRW",
            )
        }
        if (cum30d > rolling30dCap) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiDefectTag: 30d cumulative $cum30d KRW for ($normCounterparty, $normContract) exceeds rolling 30d cap $rolling30dCap KRW",
            )
        }

        return JeongyeolVerdict(
            allowed = true,
            singleCapMinor = effectiveSingleCap,
            rolling24hCumulativeMinor = cum24h,
            rolling24hCapMinor = effective24hCap,
            rollingWindowCumulativeMinor = cum30d,
            rollingWindowCapMinor = rolling30dCap,
            rollingWindowDays = MAX_ROLLING_DAYS,
        )
    }

    fun assertAuthorityAndNoSplitting(exec: ModuleTxExecutor, req: JeongyeolCheckRequest): JeongyeolVerdict {
        if (req.amount.amountMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Transaction amount must be > 0, got ${req.amount.amountMinor}")
        }
        if (req.rollingWindowDays !in MIN_ROLLING_DAYS..MAX_ROLLING_DAYS) {
            throw Layer0Error(
                "ERR_INVALID_SPLITTING_WINDOW",
                "Rolling splitting window must be in 1..30 days (24h-30d), got ${req.rollingWindowDays}",
            )
        }
        if (req.isBindingApproval && req.actor.actorKind == ActorKind.AGENT) {
            val staticTemplate = CardRenderSanitizer.renderHardBlockDenial("ACCESS_DENIED", "agent-jeongyeol-block")
            throw Layer0Error(
                "ERR_AGENT_NO_JEONGYEOL",
                "$staticTemplate | HARD_BLOCK: Agent '${req.actor.actorId}' cannot hold binding 전결 authority",
            )
        }

        val krwAmount = resolveFunctionalKrwAmount(exec, req)
        val entitySingleCap = Layer1PolicyStore.requireLongParam(
            exec, req.entityId, CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR, "amount_minor",
        )
        val entityRolling24hCap = Layer1PolicyStore.requireLongParam(
            exec, req.entityId, CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR, "amount_minor",
        )
        val rolling30dCap = Layer1PolicyStore.requireLongParam(
            exec, req.entityId, CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR, "amount_minor",
        )

        var effectiveSingleCap = entitySingleCap
        var effective24hCap = entityRolling24hCap

        if (req.isBindingApproval && req.actor.actorKind == ActorKind.HUMAN) {
            val seatId = req.actor.seatId?.trim().orEmpty()
            if (seatId.isEmpty()) {
                throw Layer0Error(
                    "ERR_EXCEEDS_AUTHORITY_CAP",
                    "HARD_BLOCK: Binding approval requires an active seated human actor",
                )
            }
            val holding = lookupActiveSeatHolding(exec, req.entityId, seatId, req.actor.personTokenId)
                ?: throw Layer0Error(
                    "ERR_ACTOR_NOT_SEATED_OR_EXPIRED",
                    "HARD_BLOCK: Binding approver '${req.actor.actorId}' holds no active t1_seat_holding on seat '$seatId'",
                )
            val checkerPerson = req.actor.personTokenId ?: holding.first
            val checkerPrincipal = req.actor.principalKeyId ?: holding.second
            if (req.actor.personTokenId != null && req.actor.personTokenId != holding.first) {
                throw Layer0Error(
                    "ERR_MAKER_CHECKER_VIOLATION",
                    "Actor person_token_id does not match active seat holding for '$seatId'",
                )
            }
            if (req.actor.principalKeyId != null && req.actor.principalKeyId != holding.second) {
                throw Layer0Error(
                    "ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER",
                    "Actor principal_key_id does not match active seat holding for '$seatId'",
                )
            }
            if (req.makerPersonTokenId != null && req.makerPersonTokenId == checkerPerson) {
                throw Layer0Error(
                    "ERR_MAKER_CHECKER_VIOLATION",
                    "HARD_BLOCK: Maker and checker share person_token_id '$checkerPerson'",
                )
            }
            if (req.makerPrincipalKeyId != null && req.makerPrincipalKeyId == checkerPrincipal) {
                throw Layer0Error(
                    "ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER",
                    "HARD_BLOCK: Maker and checker share principal_key_id '$checkerPrincipal'",
                )
            }

            val seatCaps = lookupSeatCapsOrNull(
                exec = exec,
                entityId = req.entityId,
                seatId = seatId,
                packId = req.packId,
                recordType = req.recordType,
            ) ?: throw Layer0Error(
                "ERR_EXCEEDS_AUTHORITY_CAP",
                "HARD_BLOCK: Seat '$seatId' has no active b3a_authority_matrix authorization for '${req.recordType}'",
            )
            effectiveSingleCap = minOf(effectiveSingleCap, seatCaps.first)
            effective24hCap = minOf(effective24hCap, seatCaps.second)
        }

        if (krwAmount > effectiveSingleCap) {
            throw Layer0Error(
                "ERR_EXCEEDS_AUTHORITY_CAP",
                "HARD_BLOCK: Functional amount $krwAmount KRW exceeds deterministic 전결 single cap $effectiveSingleCap KRW (escalate to 5D CFO 2FA)",
            )
        }

        val normCounterparty = normalizeCounterparty(req.counterpartyId)
        val normContract = normalizeContractBucket(req.contractId)

        exec.advisoryXactLock("L1_SPLIT_GUARD", "$normCounterparty:$normContract:KRW")

        val effectiveNow = clampMonotonicEvalTime(exec, req.entityId, req.nowUtc)
        val prior24h = sumCounterpartyContractSpend(
            exec = exec,
            entityId = req.entityId,
            counterpartyId = normCounterparty,
            contractId = normContract,
            fromUtc = effectiveNow.minusSeconds(86_400L),
            toUtc = effectiveNow,
        )
        val prior30d = sumCounterpartyContractSpend(
            exec = exec,
            entityId = req.entityId,
            counterpartyId = normCounterparty,
            contractId = normContract,
            fromUtc = effectiveNow.minusSeconds(MAX_ROLLING_DAYS.toLong() * 86_400L),
            toUtc = effectiveNow,
        )

        val cum24h = Math.addExact(prior24h, krwAmount)
        val cum30d = Math.addExact(prior30d, krwAmount)
        val aiDefectTag = if (req.actor.actorKind == ActorKind.AGENT) " [HIGH_SEV_AI_SPLITTING_DEFECT]" else ""

        if (cum24h > effective24hCap) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiDefectTag: 24h cumulative $cum24h KRW for ($normCounterparty, $normContract) exceeds rolling 24h cap $effective24hCap KRW",
            )
        }
        if (cum30d > rolling30dCap) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiDefectTag: 30d cumulative $cum30d KRW for ($normCounterparty, $normContract) exceeds rolling 30d cap $rolling30dCap KRW",
            )
        }

        return JeongyeolVerdict(
            allowed = true,
            singleCapMinor = effectiveSingleCap,
            rolling24hCumulativeMinor = cum24h,
            rolling24hCapMinor = effective24hCap,
            rollingWindowCumulativeMinor = cum30d,
            rollingWindowCapMinor = rolling30dCap,
            rollingWindowDays = MAX_ROLLING_DAYS,
        )
    }

    fun recordCounterpartyContractSpendInTx(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String?,
        recordType: String,
        functionalKrwAmount: Long,
        recordedAtUtc: Instant,
        eventId: UUID?,
        stagedProposalId: UUID?,
        actorSeatId: String?,
        authorityActId: UUID,
    ): UUID {
        if (functionalKrwAmount <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Recorded spend KRW must be > 0, got $functionalKrwAmount")
        }
        val normCounterparty = normalizeCounterparty(counterpartyId)
        val normContract = normalizeContractBucket(contractId)
        val spendId = UUID.randomUUID()
        exec.executeModuleOwnedWrite(
            allowedSchema = "l1_acct",
            sql = """
                INSERT INTO l1_acct.counterparty_contract_spend_log
                    (spend_id, entity_id, counterparty_id, contract_id, record_type,
                     amount_minor, currency_code, unit_scale, recorded_at_utc,
                     event_id, staged_proposal_id, actor_seat_id, authority_act_id)
                VALUES (?,?,?,?,?,?,'KRW',0,?,?,?,?,?)
            """.trimIndent(),
            binder = { ps ->
                ps.setObject(1, spendId)
                ps.setString(2, entityId.value)
                ps.setString(3, normCounterparty)
                ps.setString(4, normContract)
                ps.setString(5, recordType)
                ps.setLong(6, functionalKrwAmount)
                ps.setTimestamp(7, Timestamp.from(recordedAtUtc))
                if (eventId != null) ps.setObject(8, eventId) else ps.setNull(8, java.sql.Types.OTHER)
                if (stagedProposalId != null) ps.setObject(9, stagedProposalId) else ps.setNull(9, java.sql.Types.OTHER)
                ps.setString(10, actorSeatId)
                ps.setObject(11, authorityActId)
            },
        )
        return spendId
    }

    fun recordCounterpartyContractSpendInTx(
        conn: Connection,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String?,
        recordType: String,
        functionalKrwAmount: Long,
        recordedAtUtc: Instant,
        eventId: UUID?,
        stagedProposalId: UUID?,
        actorSeatId: String?,
        authorityActId: UUID,
    ): UUID {
        if (functionalKrwAmount <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Recorded spend KRW must be > 0, got $functionalKrwAmount")
        }
        val normCounterparty = normalizeCounterparty(counterpartyId)
        val normContract = normalizeContractBucket(contractId)
        val spendId = UUID.randomUUID()
        conn.prepareStatement(
            """
            INSERT INTO l1_acct.counterparty_contract_spend_log
                (spend_id, entity_id, counterparty_id, contract_id, record_type,
                 amount_minor, currency_code, unit_scale, recorded_at_utc,
                 event_id, staged_proposal_id, actor_seat_id, authority_act_id)
            VALUES (?,?,?,?,?,?,'KRW',0,?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, spendId)
            ps.setString(2, entityId.value)
            ps.setString(3, normCounterparty)
            ps.setString(4, normContract)
            ps.setString(5, recordType)
            ps.setLong(6, functionalKrwAmount)
            ps.setTimestamp(7, Timestamp.from(recordedAtUtc))
            if (eventId != null) ps.setObject(8, eventId) else ps.setNull(8, java.sql.Types.OTHER)
            if (stagedProposalId != null) ps.setObject(9, stagedProposalId) else ps.setNull(9, java.sql.Types.OTHER)
            ps.setString(10, actorSeatId)
            ps.setObject(11, authorityActId)
            ps.executeUpdate()
        }
        return spendId
    }

    /**
     * FB-1.3 Fail-closed empty authorization filter check: MUST throw `ERR_AUTHZ_EMPTY_FILTER`
     * regardless of whether any feature flag is ON or OFF.
     */
    fun assertNonEmptyAuthzFilter(
        allowedCompartments: Collection<String>,
        featureFlags: Map<String, Boolean>,
        flagName: String,
    ) {
        val flagEnabled = featureFlags[flagName] ?: false
        val clean = allowedCompartments.map { CanonicalJson.normalizeNfc(it).trim() }
            .filter { it.isNotEmpty() && it.lowercase() !in WILDCARD_TOKENS }
        if (clean.isEmpty()) {
            throw Layer0Error(
                "ERR_AUTHZ_EMPTY_FILTER",
                "Fail-closed denial: empty/wildcard authorization filter forbidden (flag '$flagName'=$flagEnabled)",
            )
        }
    }

    /**
     * FB-1.3 Staff AI session scope pin:
     * - Strictly 1 entity_id ALWAYS.
     * - Strictly 1 work_unit_id on WRITE_OR_DRAFT sessions only (zero wildcards).
     * - Read-only cross-department CFO queries permitted within the same single entity.
     */
    fun assertStaffAiSessionScope(
        scope: StaffAiSessionScope,
        featureFlags: Map<String, Boolean> = emptyMap(),
        flagName: String = "staff_ai_enabled",
    ) {
        assertNonEmptyAuthzFilter(scope.allowedCompartments, featureFlags, flagName)

        if (scope.pinnedEntityIds.size != 1 || scope.entityId !in scope.pinnedEntityIds) {
            throw Layer0Error(
                "ERR_STAFF_AI_MULTI_ENTITY_FORBIDDEN",
                "Staff AI session must pin strictly 1 entity_id (got ${scope.pinnedEntityIds})",
            )
        }
        val normalizedUnits = scope.workUnitIds.map { CanonicalJson.normalizeNfc(it).trim() }
        if (normalizedUnits.any { it.isEmpty() || it.lowercase() in WILDCARD_TOKENS }) {
            throw Layer0Error("ERR_AUTHZ_EMPTY_FILTER", "Staff AI work_unit_ids cannot contain blank or wildcard tokens")
        }
        val cleanUnits = normalizedUnits.toSet()
        if (cleanUnits.isEmpty()) {
            throw Layer0Error("ERR_AUTHZ_EMPTY_FILTER", "Staff AI session work_unit_ids cannot be empty")
        }
        if (scope.sessionMode == StaffAiSessionMode.WRITE_OR_DRAFT && cleanUnits.size != 1) {
            throw Layer0Error(
                "ERR_STAFF_AI_WRITE_MULTI_WORK_UNIT_FORBIDDEN",
                "Staff AI write/draft session must pin strictly 1 work_unit_id (got $cleanUnits)",
            )
        }
        if (scope.sessionMode == StaffAiSessionMode.READ_ONLY_QUERY && cleanUnits.size > 1 && !scope.isCfoCrossDepartmentRead) {
            throw Layer0Error(
                "ERR_STAFF_AI_CROSS_DEPT_READ_REQUIRES_CFO",
                "Multi-department read-only query inside entity '${scope.entityId.value}' requires CFO cross-department read authorization",
            )
        }
    }

    private fun resolveFunctionalKrwAmount(conn: Connection, req: JeongyeolCheckRequest): Long {
        if (req.amount.unitCode == "KRW") {
            if (req.amount.unitScale != 0.toShort()) {
                throw Layer0Error("ERR_INVALID_UNIT_SCALE", "KRW authority checks require unitScale=0, got ${req.amount.unitScale}")
            }
            return req.amount.amountMinor
        }
        if (req.functionalKrwAmount != null) {
            if (req.functionalKrwAmount <= 0L) {
                throw Layer0Error("ERR_INVALID_AMOUNT", "Functional KRW amount must be > 0, got ${req.functionalKrwAmount}")
            }
            return req.functionalKrwAmount
        }
        val asOf = req.rateDate ?: req.nowUtc.atZone(KST_ZONE).toLocalDate()
        conn.prepareStatement(
            """
            SELECT rate_basis_unit, rate_v, rate_scale
            FROM l1_acct.official_fx_rate
            WHERE currency_code = ?
              AND rate_source IN ('ECOS_731Y001', 'KOREAEXIM_3068846_AP01', 'IBK_15047817')
              AND rate_purpose IN ('SPOT_ACCOUNTING', 'MONTH_END_CLOSING')
              AND rate_date <= ?
            ORDER BY rate_date DESC,
                     CASE rate_source
                         WHEN 'ECOS_731Y001' THEN 1
                         WHEN 'KOREAEXIM_3068846_AP01' THEN 2
                         ELSE 3
                     END ASC
            LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, req.amount.unitCode)
            ps.setObject(2, asOf)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error(
                        "ERR_FX_RATE_NOT_FOUND",
                        "Cannot normalize ${req.amount.unitCode} against KRW 전결 caps without official spot FX rate on/before $asOf",
                    )
                }
                return ExactMath.convertForeignMinorToKrw(
                    txnAmountMinor = req.amount.amountMinor,
                    txnUnitScale = req.amount.unitScale,
                    officialRate = ScaledDecimal(rs.getLong("rate_v"), rs.getShort("rate_scale")),
                    basisUnit = rs.getInt("rate_basis_unit"),
                )
            }
        }
    }

    private fun lookupActiveSeatHolding(
        conn: Connection,
        entityId: EntityId,
        seatId: String,
        personTokenId: String? = null,
    ): Pair<String, String>? {
        val sql = if (personTokenId != null) {
            """
            SELECT person_token_id, principal_key_id
            FROM public.t1_seat_holding
            WHERE entity_id = ? AND seat_id = ? AND person_token_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent()
        } else {
            """
            SELECT person_token_id, principal_key_id
            FROM public.t1_seat_holding
            WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent()
        }
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, seatId)
            if (personTokenId != null) ps.setString(3, personTokenId)
            ps.executeQuery().use { rs ->
                return if (rs.next()) rs.getString(1) to rs.getString(2) else null
            }
        }
    }

    private fun lookupSeatCapsOrNull(
        conn: Connection,
        entityId: EntityId,
        seatId: String,
        packId: String,
        recordType: String,
    ): Pair<Long, Long>? {
        conn.prepareStatement(
            """
            SELECT max_amount_minor, max_24h_amount_minor
            FROM public.b3a_authority_matrix
            WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ?
              AND currency_code = 'KRW' AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, seatId)
            ps.setString(3, packId)
            ps.setString(4, recordType)
            ps.executeQuery().use { rs ->
                return if (rs.next()) rs.getLong("max_amount_minor") to rs.getLong("max_24h_amount_minor") else null
            }
        }
    }

    private fun clampMonotonicEvalTime(conn: Connection, entityId: EntityId, requestedNow: Instant): Instant {
        conn.prepareStatement(
            "SELECT MAX(recorded_at_utc) FROM l1_acct.counterparty_contract_spend_log WHERE entity_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs ->
                if (rs.next()) {
                    val maxTs = rs.getTimestamp(1)?.toInstant()
                    if (maxTs != null && requestedNow.isBefore(maxTs)) {
                        return maxTs
                    }
                }
            }
        }
        return requestedNow
    }

    private fun resolveFunctionalKrwAmount(exec: ModuleTxExecutor, req: JeongyeolCheckRequest): Long {
        if (req.amount.unitCode == "KRW") {
            if (req.amount.unitScale != 0.toShort()) {
                throw Layer0Error("ERR_INVALID_UNIT_SCALE", "KRW authority checks require unitScale=0, got ${req.amount.unitScale}")
            }
            return req.amount.amountMinor
        }
        if (req.functionalKrwAmount != null) {
            if (req.functionalKrwAmount <= 0L) {
                throw Layer0Error("ERR_INVALID_AMOUNT", "Functional KRW amount must be > 0, got ${req.functionalKrwAmount}")
            }
            return req.functionalKrwAmount
        }
        val asOf = req.rateDate ?: req.nowUtc.atZone(KST_ZONE).toLocalDate()
        return exec.queryReadOnly(
            sql = """
                SELECT rate_basis_unit, rate_v, rate_scale
                FROM l1_acct.official_fx_rate
                WHERE currency_code = ?
                  AND rate_source IN ('ECOS_731Y001', 'KOREAEXIM_3068846_AP01', 'IBK_15047817')
                  AND rate_purpose IN ('SPOT_ACCOUNTING', 'MONTH_END_CLOSING')
                  AND rate_date <= ?
                ORDER BY rate_date DESC,
                         CASE rate_source
                             WHEN 'ECOS_731Y001' THEN 1
                             WHEN 'KOREAEXIM_3068846_AP01' THEN 2
                             ELSE 3
                         END ASC
                LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, req.amount.unitCode)
                ps.setObject(2, asOf)
            },
            mapper = { rs ->
                if (!rs.next()) {
                    throw Layer0Error(
                        "ERR_FX_RATE_NOT_FOUND",
                        "Cannot normalize ${req.amount.unitCode} against KRW 전결 caps without official spot FX rate on/before $asOf",
                    )
                }
                ExactMath.convertForeignMinorToKrw(
                    txnAmountMinor = req.amount.amountMinor,
                    txnUnitScale = req.amount.unitScale,
                    officialRate = ScaledDecimal(rs.getLong("rate_v"), rs.getShort("rate_scale")),
                    basisUnit = rs.getInt("rate_basis_unit"),
                )
            },
        )
    }

    private fun lookupActiveSeatHolding(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        seatId: String,
        personTokenId: String? = null,
    ): Pair<String, String>? {
        val sql = if (personTokenId != null) {
            """
            SELECT person_token_id, principal_key_id
            FROM public.t1_seat_holding
            WHERE entity_id = ? AND seat_id = ? AND person_token_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent()
        } else {
            """
            SELECT person_token_id, principal_key_id
            FROM public.t1_seat_holding
            WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent()
        }
        return exec.queryReadOnly(
            sql = sql,
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, seatId)
                if (personTokenId != null) ps.setString(3, personTokenId)
            },
            mapper = { rs -> if (rs.next()) rs.getString(1) to rs.getString(2) else null },
        )
    }

    private fun lookupSeatCapsOrNull(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        seatId: String,
        packId: String,
        recordType: String,
    ): Pair<Long, Long>? = exec.queryReadOnly(
        sql = """
            SELECT max_amount_minor, max_24h_amount_minor
            FROM public.b3a_authority_matrix
            WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ?
              AND currency_code = 'KRW' AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
        """.trimIndent(),
        binder = { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, seatId)
            ps.setString(3, packId)
            ps.setString(4, recordType)
        },
        mapper = { rs -> if (rs.next()) rs.getLong("max_amount_minor") to rs.getLong("max_24h_amount_minor") else null },
    )

    private fun clampMonotonicEvalTime(exec: ModuleTxExecutor, entityId: EntityId, requestedNow: Instant): Instant {
        val maxTs = exec.queryReadOnly(
            sql = "SELECT MAX(recorded_at_utc) FROM l1_acct.counterparty_contract_spend_log WHERE entity_id = ?",
            binder = { ps -> ps.setString(1, entityId.value) },
            mapper = { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null },
        )
        return if (maxTs != null && requestedNow.isBefore(maxTs)) maxTs else requestedNow
    }

    private fun sumCounterpartyContractSpend(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String,
        fromUtc: Instant,
        toUtc: Instant,
    ): Long = exec.queryReadOnly(
        sql = """
            SELECT COALESCE(SUM(orig.amount_minor), 0)::BIGINT
            FROM l1_acct.counterparty_contract_spend_log orig
            WHERE orig.entity_id = ?
              AND orig.counterparty_id = ?
              AND orig.contract_id = ?
              AND orig.currency_code = 'KRW'
              AND orig.is_reversal = FALSE
              AND orig.recorded_at_utc >= ?
              AND orig.recorded_at_utc <= ?
              AND NOT EXISTS (
                  SELECT 1
                  FROM l1_acct.counterparty_contract_spend_log rev
                  WHERE rev.entity_id = orig.entity_id
                    AND rev.is_reversal = TRUE
                    AND rev.reversal_of_id = orig.spend_id
              )
        """.trimIndent(),
        binder = { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, counterpartyId)
            ps.setString(3, contractId)
            ps.setTimestamp(4, Timestamp.from(fromUtc))
            ps.setTimestamp(5, Timestamp.from(toUtc))
        },
        mapper = { rs ->
            rs.next()
            rs.getLong(1)
        },
    )

    private fun sumCounterpartyContractSpend(
        conn: Connection,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String,
        fromUtc: Instant,
        toUtc: Instant,
    ): Long {
        conn.prepareStatement(
            """
            SELECT COALESCE(SUM(orig.amount_minor), 0)::BIGINT
            FROM l1_acct.counterparty_contract_spend_log orig
            WHERE orig.entity_id = ?
              AND orig.counterparty_id = ?
              AND orig.contract_id = ?
              AND orig.currency_code = 'KRW'
              AND orig.is_reversal = FALSE
              AND orig.recorded_at_utc >= ?
              AND orig.recorded_at_utc <= ?
              AND NOT EXISTS (
                  SELECT 1
                  FROM l1_acct.counterparty_contract_spend_log rev
                  WHERE rev.entity_id = orig.entity_id
                    AND rev.is_reversal = TRUE
                    AND rev.reversal_of_id = orig.spend_id
              )
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, counterpartyId)
            ps.setString(3, contractId)
            ps.setTimestamp(4, Timestamp.from(fromUtc))
            ps.setTimestamp(5, Timestamp.from(toUtc))
            ps.executeQuery().use { rs ->
                rs.next()
                return rs.getLong(1)
            }
        }
    }
}
