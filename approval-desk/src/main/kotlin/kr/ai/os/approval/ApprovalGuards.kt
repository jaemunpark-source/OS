package kr.ai.os.approval

import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.ModuleTxExecutor
import kr.ai.os.core.OriginSurface
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.TaintEnvelope
import java.sql.Connection
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.time.YearMonth
import java.time.format.DateTimeFormatter
import java.util.UUID

/**
 * WR-01 Hard-Locked Closed Accounting Months:
 * Zero CFO period reopening; all adjustments to closed/closing/filed months MUST post as reversing entries
 * in the next OPEN period.
 */
object Wr01ClosedPeriodGuard {
    private val PERIOD_FMT = DateTimeFormatter.ofPattern("yyyy-MM")

    fun queryPeriodState(conn: Connection, entityId: EntityId, bookId: String, period: PeriodId): String {
        val sql = """
            SELECT state
            FROM public.period
            WHERE entity_id = ? AND book_id = ? AND period_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, bookId)
            ps.setString(3, period.value)
            ps.executeQuery().use { rs ->
                return if (rs.next()) rs.getString("state") else "OPEN"
            }
        }
    }

    /**
     * WR-01: Blocks ANY posting or approval into a non-OPEN month (CLOSING, CLOSED_CORRECTION_WINDOW, FILED_LOCKED),
     * even by CFO with 2FA.
     */
    fun assertPeriodOpenForWrite(conn: Connection, entityId: EntityId, bookId: String, period: PeriodId) {
        val state = queryPeriodState(conn, entityId, bookId, period)
        if (state != "OPEN") {
            throw Layer0Error(
                "ERR_CLOSED_PERIOD_LOCKED",
                "WR-01 hard-locked closed period '${period.value}' (book=$bookId, state=$state): zero reopening; post reversing entry in next OPEN period",
            )
        }
    }

    /**
     * WR-01: Explicitly forbids CFO or admin reopening of any closed accounting month.
     */
    fun forbidClosedPeriodReopen(entityId: EntityId, bookId: String, period: PeriodId, actor: ActorRef): Nothing {
        throw Layer0Error(
            "ERR_WR01_PERIOD_REOPEN_FORBIDDEN",
            "WR-01 forbids reopening closed month '${period.value}' (entity=${entityId.value}, book=$bookId, actor=${actor.actorId}); use next-open-period reversing entries only",
        )
    }

    /**
     * Resolves the earliest OPEN provisioned month strictly after [closedPeriod] for reversing entries.
     */
    fun resolveNextOpenPeriod(conn: Connection, entityId: EntityId, bookId: String, closedPeriod: PeriodId): PeriodId {
        val baseYm = YearMonth.parse(closedPeriod.value.substring(0, 7), PERIOD_FMT)
        for (offset in 1..24) {
            val cand = PeriodId(baseYm.plusMonths(offset.toLong()).format(PERIOD_FMT))
            val state = queryPeriodState(conn, entityId, bookId, cand)
            if (state == "OPEN") {
                val provisioned = conn.prepareStatement("SELECT public.fn_period_partitions_provisioned(?)").use { ps ->
                    ps.setString(1, cand.value)
                    ps.executeQuery().use { rs -> rs.next() && rs.getBoolean(1) }
                }
                if (provisioned) return cand
            }
        }
        throw Layer0Error(
            "ERR_NO_NEXT_OPEN_PERIOD_PROVISIONED",
            "No OPEN pre-provisioned period found after '${closedPeriod.value}' for entity=${entityId.value} book=$bookId",
        )
    }

    fun queryPeriodState(exec: kr.ai.os.core.ModuleTxExecutor, entityId: EntityId, bookId: String, period: PeriodId): String =
        exec.queryReadOnly(
            sql = """
                SELECT state
                FROM public.period
                WHERE entity_id = ? AND book_id = ? AND period_id = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, bookId)
                ps.setString(3, period.value)
            },
            mapper = { rs -> if (rs.next()) rs.getString("state") else "OPEN" },
        )

    fun assertPeriodOpenForWrite(exec: kr.ai.os.core.ModuleTxExecutor, entityId: EntityId, bookId: String, period: PeriodId) {
        val state = queryPeriodState(exec, entityId, bookId, period)
        if (state != "OPEN") {
            throw Layer0Error(
                "ERR_CLOSED_PERIOD_LOCKED",
                "WR-01 hard-locked closed period '${period.value}' (book=$bookId, state=$state): zero reopening; post reversing entry in next OPEN period",
            )
        }
    }

    fun resolveNextOpenPeriodOrNull(exec: kr.ai.os.core.ModuleTxExecutor, entityId: EntityId, bookId: String, closedPeriod: PeriodId): PeriodId? {
        val baseYm = YearMonth.parse(closedPeriod.value.substring(0, 7), PERIOD_FMT)
        for (offset in 1..24) {
            val cand = PeriodId(baseYm.plusMonths(offset.toLong()).format(PERIOD_FMT))
            val state = queryPeriodState(exec, entityId, bookId, cand)
            if (state == "OPEN") {
                val provisioned = exec.queryReadOnly(
                    sql = "SELECT public.fn_period_partitions_provisioned(?)",
                    binder = { ps -> ps.setString(1, cand.value) },
                    mapper = { rs -> rs.next() && rs.getBoolean(1) },
                )
                if (provisioned) return cand
            }
        }
        return null
    }

    fun resolveNextOpenPeriod(exec: kr.ai.os.core.ModuleTxExecutor, entityId: EntityId, bookId: String, closedPeriod: PeriodId): PeriodId =
        resolveNextOpenPeriodOrNull(exec, entityId, bookId, closedPeriod)
            ?: throw Layer0Error(
                "ERR_NO_NEXT_OPEN_PERIOD_PROVISIONED",
                "No OPEN pre-provisioned period found after '${closedPeriod.value}' for entity=${entityId.value} book=$bookId",
            )
}

data class SynthesizedTeamPrecedent(
    val proseRuleKo: String,
    val normalizedCompartmentId: String,
    val normalizedScope: Map<String, String>,
    val validToKst: LocalDate,
    val structuredDiffField: String,
    val structuredDiffValue: String,
)

/**
 * WR-01 + B-07 Hard Wall:
 * - Hard-blocks one-tap precedent saving on ALL accounting, tax, statutory, and authority-cap workflows.
 * - Allows opt-in 1-tap toggle strictly on clean non-statutory F-03 Tier-1 team preferences (C1 90d default / 180d cap).
 */
object Wr01B07PrecedentGuard {
    const val DEFAULT_TTL_DAYS = 90
    const val MAX_TTL_DAYS = 180

    private val ALLOWED_CARDS = setOf(CardPattern.STANDARD, CardPattern.OPTIONS_FIRST)
    private val ALLOWED_SCOPE_KEYS = setOf("party_id", "item_id", "sku_group", "compartment_id")
    private val FORBIDDEN_SCOPE_VALUES = setOf("", "*", "%", "all", "entity_wide", "firm_public")
    private val SURROGATE_RE = Regex("^[A-Za-z0-9_:-]{2,64}$")
    private val AI_PREFIX_RE = Regex("^(AI_|AGENT_)", RegexOption.IGNORE_CASE)
    private val ACCOUNTING_AND_STATUTORY_MODULE_PREFIXES = listOf(
        "FN-", "TX-", "GL-", "AP-", "AR-", "VAT-", "ACCT-", "LG-", "CN-", "HR-",
    )
    private val ACCOUNTING_AND_STATUTORY_RECORD_PREFIXES = listOf(
        "fin.", "acct.", "tax.", "vat.", "gl.", "ap.", "ar.", "cogs.", "wht.",
        "legal.", "hr.", "payroll.", "subcontract.", "epc.",
    )

    // Strictly non-statutory team operating preferences (zero tax/accounting/cap fields).
    private val ALLOWED_NON_STATUTORY_TEMPLATES: Map<String, String> = mapOf(
        "freight_carrier_id" to "지정 범위 출고의 기본 운송사를 [%s]로 제안",
        "routing_seat_id" to "지정 범위 팀 업무 검토의 1차 지정 직위를 [%s]로 지정",
        "memo_template_code" to "지정 범위 팀 운영 카드에 표준 메모 서식 [%s] 적용",
        "ops_tag_code" to "지정 범위 내부 운영 분류 태그를 [%s]로 지정",
    )

    fun isAccountingWorkflow(
        workflowCategory: WorkflowCategory,
        moduleId: String,
        packId: String = "",
        recordType: String = "",
    ): Boolean {
        if (workflowCategory != WorkflowCategory.NON_STATUTORY_TEAM_OPS) return true
        val modUpper = CanonicalJson.normalizeNfc(moduleId).trim().uppercase()
        if (ACCOUNTING_AND_STATUTORY_MODULE_PREFIXES.any { modUpper.startsWith(it) }) return true
        val packLower = CanonicalJson.normalizeNfc(packId).trim().lowercase()
        if (packLower.contains("finance") || packLower.contains("statutory") || packLower.contains("acct") ||
            packLower.contains("tax") || packLower.contains("legal") || packLower.contains("ehs") ||
            packLower.contains("epc") || packLower.contains("payroll")
        ) {
            return true
        }
        val recLower = CanonicalJson.normalizeNfc(recordType).trim().lowercase()
        if (ACCOUNTING_AND_STATUTORY_RECORD_PREFIXES.any { recLower.startsWith(it) }) return true
        return false
    }

    fun validateAndSynthesize(
        optIn: OneTapPrecedentOptIn,
        packId: String,
        recordType: String,
        draftTaint: TaintEnvelope,
        originSurface: OriginSurface,
        checkerActor: ActorRef,
        makerPersonTokenId: String?,
        makerPrincipalKeyId: String?,
        managerCompartments: Set<String>,
        validFromKst: LocalDate,
    ): SynthesizedTeamPrecedent? {
        // Fence 1: Strict opt-in default ("this item only") — false never writes a precedent.
        if (!optIn.saveAsPrecedent) return null
        if (!optIn.signerSawConfirmed) {
            throw Layer0Error(
                "ERR_PRECEDENT_OPT_IN_REQUIRED",
                "One-tap precedent requires explicit SignerSaw confirmation inside SignerSawCanonicalDoc_V1",
            )
        }
        if (originSurface == OriginSurface.STAFF_WORKSPACE_R6) {
            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "Staff AI workspace R6 forbids B-07 one-tap precedents")
        }
        if (optIn.cardPattern !in ALLOWED_CARDS) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Card pattern ${optIn.cardPattern} forbids B-07 one-tap precedent creation",
            )
        }
        // WR-01 hard wall: ALL accounting/tax/statutory/authority workflows permanently ban B-07 one-tap rule saving.
        if (isAccountingWorkflow(optIn.workflowCategory, optIn.moduleId, packId, recordType)) {
            throw Layer0Error(
                "ERR_WR01_ACCOUNTING_B07_FORBIDDEN",
                "WR-01 hard-blocks B-07 one-tap rule saving on accounting/statutory workflow (category=${optIn.workflowCategory}, module=${optIn.moduleId}, recordType=$recordType)",
            )
        }
        if (optIn.targetWriteGateLane == ApprovalLane.COMMIT_5A || optIn.targetWriteGateLane == ApprovalLane.COMMIT_5B) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "One-tap team preferences may never expand COMMIT_5A or COMMIT_5B auto-commit lanes",
            )
        }
        if (optIn.contractBound != "NONE") {
            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "One-tap precedents must set contract_bound=NONE")
        }
        // Fence 2b: Human Tier-1 manager authority inside single non-public compartment, maker != checker.
        if (checkerActor.actorKind != ActorKind.HUMAN) {
            throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "Agents may never create B-07 team precedents")
        }
        val seatId = checkerActor.seatId?.trim().orEmpty()
        if (seatId.isEmpty() || AI_PREFIX_RE.containsMatchIn(seatId)) {
            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "Invalid human manager seat_id: '$seatId'")
        }
        if (makerPersonTokenId != null && makerPersonTokenId == checkerActor.personTokenId) {
            throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "maker == checker on person_token_id")
        }
        if (makerPrincipalKeyId != null && makerPrincipalKeyId == checkerActor.principalKeyId) {
            throw Layer0Error("ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER", "maker == checker on principal_key_id")
        }
        val dept = CanonicalJson.normalizeNfc(optIn.compartmentId).trim()
        if (dept.isEmpty() || dept.equals("FIRM_PUBLIC", ignoreCase = true) || dept !in managerCompartments) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Compartment '$dept' outside acting Tier-1 manager scope $managerCompartments",
            )
        }
        // Fence 2c: Whole-draft EXTERNAL_UNTRUSTED unconditionally blocked (even if verified=true).
        if (draftTaint.origin == OriginTaint.EXTERNAL_UNTRUSTED) {
            throw Layer0Error(
                "ERR_PRECEDENT_UNTRUSTED_TAINT",
                "Whole-draft EXTERNAL_UNTRUSTED taint unconditionally blocks B-07 fast-path (downgrade to Lane A STAGED_UNVERIFIED)",
            )
        }
        if (!optIn.customFreeTextProse.isNullOrBlank()) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Arbitrary free-text prose forbidden on B-07 one-tap precedents; route to Lane A STAGED_UNVERIFIED",
            )
        }
        val template = ALLOWED_NON_STATUTORY_TEMPLATES[optIn.structuredDiffField]
            ?: throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Field '${optIn.structuredDiffField}' is outside non-statutory Tier-1 team preference catalog",
            )
        val normVal = CanonicalJson.normalizeNfc(optIn.structuredDiffValue).trim()
        if (!SURROGATE_RE.matches(normVal)) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Structured diff value '$normVal' must be a valid surrogate code matching ^[A-Za-z0-9_:-]{2,64}$",
            )
        }
        // Fence 3: Narrow scope & C1 bounded TTL (90d default / 180d hard cap).
        if (optIn.scopeFilter.isEmpty()) {
            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "scope_filter_json must be non-empty")
        }
        val cleanScope = linkedMapOf<String, String>()
        for ((k, v) in optIn.scopeFilter) {
            val key = CanonicalJson.normalizeNfc(k).trim()
            if (key !in ALLOWED_SCOPE_KEYS) {
                throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "Disallowed scope_filter key '$key'")
            }
            val value = CanonicalJson.normalizeNfc(v).trim()
            if (value.lowercase() in FORBIDDEN_SCOPE_VALUES) {
                throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "Wildcard or entity-wide scope_filter value '$value' forbidden")
            }
            if (key == "compartment_id" && value != dept) {
                throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "scope_filter compartment_id '$value' must match '$dept'")
            }
            cleanScope[key] = value
        }
        if (optIn.ttlDays !in 1..MAX_TTL_DAYS) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "C1 TTL must be within 1..$MAX_TTL_DAYS days (default $DEFAULT_TTL_DAYS), got ${optIn.ttlDays}",
            )
        }
        val proseKo = CanonicalJson.normalizeNfc(String.format(template, normVal))
        return SynthesizedTeamPrecedent(
            proseRuleKo = proseKo,
            normalizedCompartmentId = dept,
            normalizedScope = cleanScope,
            validToKst = validFromKst.plusDays(optIn.ttlDays.toLong()),
            structuredDiffField = optIn.structuredDiffField,
            structuredDiffValue = normVal,
        )
    }
}

/**
 * F-12 + R2 + CS-053:
 * - Enforces mandatory 3-field high-risk UI verification checks (bank_hash, price_margin_delta, deadline).
 * - Rejects ALL individual surveillance keys AND Phase-2 k>=5 approval-speed / defect-drill telemetry in Phase 1.
 */
object AntiSurveillanceAndF12Guard {
    private val PHASE2_HELD_KEYS = setOf(
        "approval_speed_ms",
        "approval_speed_sec",
        "median_dwell_ms",
        "k5_approval_speed",
        "k_anonymity_dwell",
        "defect_drill_catch_rate",
        "individual_catch_rate",
    )

    private val PERSON_TELEMETRY_KEYS = setOf(
        "person_token_id",
        "principal_key_id",
        "employee_id",
        "approver_person_id",
        "reviewer_person_id",
    )

    fun assertHighRiskChecksSatisfied(
        required: Set<HighRiskCheckField>,
        confirmations: HighRiskConfirmations,
    ) {
        val missing = required.filterNot { confirmations.isVerified(it) }
        if (missing.isNotEmpty()) {
            throw Layer0Error(
                "ERR_HIGH_RISK_ACK_REQUIRED",
                "F-12 mandatory high-risk confirmation checkboxes missing: ${missing.map { it.ackKey }}",
            )
        }
    }

    fun assertNoSurveillanceOrPhase1HeldTelemetry(payload: Map<String, Any?>, path: String = "$") {
        CanonicalJson.assertNoSurveillanceKeys(payload, path)
        scanForbidden(payload, path)
    }

    private fun scanForbidden(value: Any?, path: String) {
        when (value) {
            is Map<*, *> -> value.forEach { (k, v) ->
                val ks = CanonicalJson.normalizeNfc(k.toString()).lowercase()
                if (ks in PHASE2_HELD_KEYS) {
                    throw Layer0Error(
                        "ERR_SURVEILLANCE_KEY_FORBIDDEN",
                        "CS-053 holds approval-speed / dwell / defect-drill telemetry out of Phase 1 (key='$ks' at $path)",
                    )
                }
                if (ks in PERSON_TELEMETRY_KEYS) {
                    throw Layer0Error(
                        "ERR_SURVEILLANCE_KEY_FORBIDDEN",
                        "Individual person identifier '$ks' forbidden in approval-desk telemetry at $path",
                    )
                }
                scanForbidden(v, "$path.$ks")
            }
            is Iterable<*> -> value.forEachIndexed { i, item -> scanForbidden(item, "$path[$i]") }
            is Array<*> -> value.forEachIndexed { i, item -> scanForbidden(item, "$path[$i]") }
            else -> Unit
        }
    }
}

/**
 * Commercial Act Art. 398 Related-Party Recusal & 2/3 Total-Directors Board Quorum Guard.
 */
object CommercialAct398Guard {
    data class RelatedPartyInterest(
        val interestedSeatIds: Set<String>,
        val interestedPersonTokens: Set<String>,
        val interestedPrincipalKeys: Set<String>,
    ) {
        val isRelatedParty: Boolean
            get() = interestedSeatIds.isNotEmpty() || interestedPersonTokens.isNotEmpty() || interestedPrincipalKeys.isNotEmpty()
    }

    fun lookupRelatedPartyInterest(
        conn: Connection,
        entityId: EntityId,
        counterpartyId: String?,
    ): RelatedPartyInterest {
        if (counterpartyId.isNullOrBlank()) {
            return RelatedPartyInterest(emptySet(), emptySet(), emptySet())
        }
        val seats = linkedSetOf<String>()
        val persons = linkedSetOf<String>()
        val principals = linkedSetOf<String>()
        conn.prepareStatement(
            """
            SELECT interested_seat_id, interested_person_token_id, interested_principal_key_id
            FROM approval_desk.related_party_registry
            WHERE entity_id = ? AND counterparty_id = ? AND valid_to_seq IS NULL
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, CanonicalJson.normalizeNfc(counterpartyId).trim())
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    seats.add(rs.getString(1))
                    persons.add(rs.getString(2))
                    principals.add(rs.getString(3))
                }
            }
        }
        return RelatedPartyInterest(seats, persons, principals)
    }

    fun lookupRelatedPartyInterest(
        exec: kr.ai.os.core.ModuleTxExecutor,
        entityId: EntityId,
        counterpartyId: String?,
    ): RelatedPartyInterest {
        if (counterpartyId.isNullOrBlank()) {
            return RelatedPartyInterest(emptySet(), emptySet(), emptySet())
        }
        return exec.queryReadOnly(
            sql = """
                SELECT interested_seat_id, interested_person_token_id, interested_principal_key_id
                FROM approval_desk.related_party_registry
                WHERE entity_id = ? AND counterparty_id = ? AND valid_to_seq IS NULL
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, CanonicalJson.normalizeNfc(counterpartyId).trim())
            },
            mapper = { rs ->
                val seats = linkedSetOf<String>()
                val persons = linkedSetOf<String>()
                val principals = linkedSetOf<String>()
                while (rs.next()) {
                    seats.add(rs.getString(1))
                    persons.add(rs.getString(2))
                    principals.add(rs.getString(3))
                }
                RelatedPartyInterest(seats, persons, principals)
            },
        )
    }

    fun assertNotRecused(
        interest: RelatedPartyInterest,
        actor: ActorRef,
        verifiedPrincipalKeyId: String?,
    ) {
        val hitSeat = actor.seatId != null && actor.seatId in interest.interestedSeatIds
        val hitPerson = actor.personTokenId != null && actor.personTokenId in interest.interestedPersonTokens
        val hitPrincipal = (actor.principalKeyId != null && actor.principalKeyId in interest.interestedPrincipalKeys) ||
            (verifiedPrincipalKeyId != null && verifiedPrincipalKeyId in interest.interestedPrincipalKeys)
        if (hitSeat || hitPerson || hitPrincipal) {
            throw Layer0Error(
                "ERR_RECUSAL_REQUIRED",
                "Commercial Act Art. 398 mandatory recusal: interested director '${actor.actorId}' cannot vote or approve related-party transaction",
            )
        }
    }

    /**
     * Exact integer arithmetic for >= 2/3 of total board directors (재적이사 3분의 2 이상).
     * Uses 64-bit Long arithmetic to prevent 32-bit overflow on large director counts (Major #8).
     */
    fun isTwoThirdsQuorumMet(validDisinterestedApprovals: Int, totalBoardDirectors: Int): Boolean {
        if (totalBoardDirectors < 3) {
            throw Layer0Error("ERR_COMM398_INVALID_BOARD_SIZE", "Board requires >= 3 directors for Art. 398 quorum")
        }
        if (validDisinterestedApprovals < 0) return false
        return validDisinterestedApprovals.toLong() * 3L >= totalBoardDirectors.toLong() * 2L
    }
}

/**
 * FB-1.3 Staff AI Session Scoping, Fail-Closed Empty Authz Filter (Flag-ON & Flag-OFF),
 * and Rolling 24h-30d (counterparty, contract) Transaction-Splitting Block (`쪼개기 결재 차단`).
 */
object StaffAiAndSplittingGuard {
    const val NO_CONTRACT_BUCKET = "__NO_CONTRACT__"
    private val WILDCARDS = setOf("*", "%", "all")

    /**
     * Fail-closed empty/wildcard authorization filter check.
     * MUST throw `ERR_AUTHZ_EMPTY_FILTER` regardless of whether [flagName] is ON or OFF.
     */
    fun assertNonEmptyAuthzFilter(
        allowedCompartments: Collection<String>,
        featureFlags: Map<String, Boolean>,
        flagName: String = "approval_desk_authz_v2",
    ) {
        val flagOn = featureFlags[flagName] ?: false
        val normalized = allowedCompartments.map { CanonicalJson.normalizeNfc(it).trim() }
        // PR30-B12: Reject empty collections OR ANY blank/wildcard element (e.g., setOf("FINANCE", "*") MUST fail closed!).
        if (normalized.isEmpty() || normalized.any { it.isEmpty() || it.lowercase() in WILDCARDS }) {
            throw Layer0Error(
                "ERR_AUTHZ_EMPTY_FILTER",
                "Fail-closed denial: empty or wildcard authorization filter forbidden (flag '$flagName'=$flagOn)",
            )
        }
    }

    /**
     * FB-1.3 Staff AI session scope pin:
     * - Strictly 1 entity_id ALWAYS.
     * - Strictly 1 work_unit_id on WRITE_OR_DRAFT sessions ONLY.
     * - Cross-department READ_ONLY_QUERY within the same single entity allowed strictly for CFO cross-dept read.
     */
    fun assertStaffAiSessionScope(
        session: StaffAiSessionContext,
        targetEntityId: EntityId = session.entityId,
        featureFlags: Map<String, Boolean> = emptyMap(),
        flagName: String = "staff_ai_enabled",
    ) {
        AntiSurveillanceAndF12Guard.assertNoSurveillanceOrPhase1HeldTelemetry(session.metadata, "staff_ai.metadata")
        assertNonEmptyAuthzFilter(session.allowedCompartments, featureFlags, flagName)

        if (session.pinnedEntityIds.size != 1 || session.entityId !in session.pinnedEntityIds || targetEntityId != session.entityId) {
            throw Layer0Error(
                "ERR_STAFF_AI_MULTI_ENTITY_FORBIDDEN",
                "FB-1.3 Staff AI session must pin strictly 1 entity_id (pinned=${session.pinnedEntityIds}, target=${targetEntityId.value})",
            )
        }
        val cleanUnits = session.workUnitIds.map { CanonicalJson.normalizeNfc(it).trim() }
        if (cleanUnits.isEmpty() || cleanUnits.any { it.isEmpty() || it.lowercase() in WILDCARDS }) {
            throw Layer0Error("ERR_AUTHZ_EMPTY_FILTER", "Staff AI work_unit_ids cannot be empty or wildcard")
        }
        val distinctUnits = cleanUnits.toSet()
        if (session.mode == StaffAiMode.WRITE_OR_DRAFT) {
            if (distinctUnits.size != 1 || distinctUnits.first().equals("FIRM_PUBLIC", ignoreCase = true)) {
                throw Layer0Error(
                    "ERR_STAFF_AI_WRITE_MULTI_WORK_UNIT_FORBIDDEN",
                    "FB-1.3 Staff AI write/draft session must pin strictly 1 concrete work_unit_id, got $distinctUnits",
                )
            }
        } else if (distinctUnits.size > 1 && !session.isCfoCrossDepartmentRead) {
            throw Layer0Error(
                "ERR_STAFF_AI_CROSS_DEPT_READ_REQUIRES_CFO",
                "Cross-department read-only query inside entity '${session.entityId.value}' requires CFO cross-department read scope",
            )
        }
    }

    data class VerifiedCfoReadContext(
        val cfoSeatId: String,
        val clampedNow: Instant,
        val personTokenId: String?,
        val agentId: String?,
    )

    /**
     * Verifies in PostgreSQL (`t1_org_seat`, `t1_seat_holding`, `t1_agent_identity`) that the acting human
     * or sponsoring human seat holds active CFO authority so `isCfoCrossDepartmentRead` can never be caller-spoofed.
     * G2-M03: Checks `effective_from_utc <= clock_timestamp()` strictly against authoritative PostgreSQL wall-clock
     * (never advancing `effective_from_utc` with caller `nowUtc` or future chain timestamps), while checking expiry
     * against `GREATEST(clock_timestamp(), chainLastAt)` so neither future holdings nor expired holdings pass.
     * Returns verified `(cfoSeatId, dbNow, personTokenId, agentId)` for DB-side M4 read-grant issuance (PR30-B02).
     */
    fun verifyCfoCrossDeptReadAuthority(
        conn: Connection,
        entityId: EntityId,
        actor: ActorRef,
        @Suppress("UNUSED_PARAMETER") nowUtc: Instant,
    ): VerifiedCfoReadContext {
        val dbNow = conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
            ps.executeQuery().use { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
        }
        val chainLastAt = conn.prepareStatement(
            "SELECT MAX(last_recorded_at) FROM t3.entity_chain_head WHERE entity_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
        }
        val expiryFloor = if (chainLastAt != null && chainLastAt.isAfter(dbNow)) chainLastAt else dbNow

        var verifiedAgentId: String? = null
        val targetSeatId = when (actor.actorKind) {
            ActorKind.HUMAN -> {
                // G3-M04: Bind both dbNow (effective_from_utc <= dbNow) and expiryFloor (valid_to_utc >= expiryFloor)
                // to the EXACT same verified (seat_id, person_token_id, principal_key_id) holding row + ACTIVE credential.
                val (verifiedPrincipal, _) = kr.ai.os.core.WriteGate.verifyActiveHumanSeat(conn, entityId, actor, dbNow)
                val sameRowValid = conn.prepareStatement(
                    """
                    SELECT 1
                    FROM public.t1_seat_holding h
                    JOIN public.t1_person_credential c
                      ON c.entity_id = h.entity_id
                     AND c.person_token_id = h.person_token_id
                     AND c.principal_key_id = h.principal_key_id
                     AND c.valid_to_seq IS NULL
                     AND c.status = 'ACTIVE'
                    WHERE h.entity_id = ?
                      AND h.seat_id = ?
                      AND h.person_token_id = ?
                      AND h.principal_key_id = ?
                      AND h.valid_to_seq IS NULL
                      AND h.effective_from_utc <= ?
                      AND (h.valid_to_utc IS NULL OR h.valid_to_utc >= ?)
                    LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, actor.seatId!!)
                    ps.setString(3, actor.personTokenId!!)
                    ps.setString(4, verifiedPrincipal)
                    ps.setTimestamp(5, Timestamp.from(dbNow))
                    ps.setTimestamp(6, Timestamp.from(expiryFloor))
                    ps.executeQuery().use { rs -> rs.next() }
                }
                if (!sameRowValid) {
                    throw Layer0Error(
                        "ERR_STAFF_AI_CROSS_DEPT_READ_REQUIRES_CFO",
                        "CFO seat holding ($verifiedPrincipal) not continuously active across [$dbNow, $expiryFloor]",
                    )
                }
                actor.seatId!!
            }
            ActorKind.AGENT -> {
                val aid = actor.agentId?.trim()?.takeIf { it.isNotEmpty() }
                    ?: throw Layer0Error("ERR_STAFF_AI_CROSS_DEPT_READ_REQUIRES_CFO", "Agent missing agent_id")
                val sponsor = conn.prepareStatement(
                    """
                    SELECT status, sponsor_seat_id
                    FROM public.t1_agent_identity
                    WHERE entity_id = ? AND agent_id = ? AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, aid)
                    ps.executeQuery().use { rs ->
                        if (rs.next() && rs.getString("status") == "ACTIVE") rs.getString("sponsor_seat_id") else null
                    }
                } ?: throw Layer0Error("ERR_STAFF_AI_CROSS_DEPT_READ_REQUIRES_CFO", "Agent '$aid' has no active sponsoring seat")

                // CG4-AD-B09 + G2-M03: Require active human seat holding effective at clock_timestamp() (never future-boosted) & unexpired at expiryFloor.
                val hasActiveHumanSponsor = conn.prepareStatement(
                    """
                    SELECT 1
                    FROM public.t1_seat_holding h
                    JOIN public.t1_person_credential c
                      ON c.entity_id = h.entity_id
                     AND c.person_token_id = h.person_token_id
                     AND c.principal_key_id = h.principal_key_id
                     AND c.valid_to_seq IS NULL
                     AND c.status = 'ACTIVE'
                    WHERE h.entity_id = ?
                      AND h.seat_id = ?
                      AND h.valid_to_seq IS NULL
                      AND h.effective_from_utc <= ?
                      AND (h.valid_to_utc IS NULL OR h.valid_to_utc >= ?)
                    LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, sponsor)
                    ps.setTimestamp(3, Timestamp.from(dbNow))
                    ps.setTimestamp(4, Timestamp.from(expiryFloor))
                    ps.executeQuery().use { rs -> rs.next() }
                }
                if (!hasActiveHumanSponsor) {
                    throw Layer0Error(
                        "ERR_STAFF_AI_CROSS_DEPT_READ_REQUIRES_CFO",
                        "Agent '$aid' sponsoring CFO seat '$sponsor' has no active human seat holding / credential at $dbNow",
                    )
                }
                verifiedAgentId = aid
                sponsor
            }
            else -> throw Layer0Error("ERR_STAFF_AI_CROSS_DEPT_READ_REQUIRES_CFO", "Non-CFO actor cannot perform cross-dept read")
        }

        val isCfoSeat = conn.prepareStatement(
            """
            SELECT seat_code, role_tags, status
            FROM public.t1_org_seat
            WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, targetSeatId)
            ps.executeQuery().use { rs ->
                if (!rs.next() || rs.getString("status") != "ACTIVE") {
                    false
                } else {
                    val code = rs.getString("seat_code").uppercase()
                    @Suppress("UNCHECKED_CAST")
                    val tags = (rs.getArray("role_tags")?.array as? Array<String>)?.map { it.uppercase() }?.toSet() ?: emptySet()
                    targetSeatId == "SEAT_CFO" || code == "CFO" || "CFO" in tags || "CROSS_DEPT_CFO_READ" in tags
                }
            }
        }
        if (!isCfoSeat) {
            throw Layer0Error(
                "ERR_STAFF_AI_CROSS_DEPT_READ_REQUIRES_CFO",
                "Seat '$targetSeatId' is not an active CFO seat in t1_org_seat; cross-department Staff AI read denied",
            )
        }
        return VerifiedCfoReadContext(
            cfoSeatId = targetSeatId,
            clampedNow = dbNow,
            personTokenId = if (actor.actorKind == ActorKind.HUMAN) actor.personTokenId else null,
            agentId = verifiedAgentId,
        )
    }

    fun assertStaffAiSessionScopeWithDb(
        conn: Connection,
        session: StaffAiSessionContext,
        actor: ActorRef,
        targetEntityId: EntityId = session.entityId,
        featureFlags: Map<String, Boolean> = emptyMap(),
        nowUtc: Instant = Instant.now(),
        flagName: String = "staff_ai_enabled",
    ) {
        assertStaffAiSessionScope(session, targetEntityId, featureFlags, flagName)
        val distinctUnits = session.workUnitIds.map { CanonicalJson.normalizeNfc(it).trim() }.toSet()
        if (session.mode == StaffAiMode.READ_ONLY_QUERY && (distinctUnits.size > 1 || session.isCfoCrossDepartmentRead)) {
            verifyCfoCrossDeptReadAuthority(conn, targetEntityId, actor, nowUtc)
        }
    }

    fun assertNoDirectWorkspaceCommitOrSign(originSurface: OriginSurface, operation: String) {
        if (originSurface == OriginSurface.STAFF_WORKSPACE_R6) {
            val code = when (operation) {
                "COMMIT" -> "ERR_WORKSPACE_DIRECT_COMMIT_FORBIDDEN"
                "SIGN", "SIGN_BATCH" -> "ERR_WORKSPACE_SIGN_FORBIDDEN"
                else -> "ERR_WORKSPACE_DIRECT_COMMIT_FORBIDDEN"
            }
            throw Layer0Error(code, "Staff AI Workspace R6 forbids $operation (read + draft/stage only)")
        }
    }

    /**
     * Deterministic rolling 24h & 30d `(counterparty, contract)` transaction-splitting guard (`쪼개기 결재 차단`).
     * When `contractId == "__ANY__"` (wildcard policy), sums across ALL `contract_id`s for `(entity_id, counterparty_id)`.
     */
    fun assertNoTransactionSplitting(
        conn: Connection,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String?,
        functionalKrwMinor: Long,
        rolling24hCapMinor: Long,
        rolling30dCapMinor: Long,
        actor: ActorRef,
        nowUtc: Instant,
    ) {
        if (functionalKrwMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Functional KRW amount must be > 0")
        }
        val normCp = CanonicalJson.normalizeNfc(counterpartyId).trim()
        val normContract = CanonicalJson.normalizeNfc(contractId.orEmpty()).trim().ifEmpty { NO_CONTRACT_BUCKET }
        val sumAllContracts = normContract == "__ANY__"
        // CG4-AD-B06: Serialize ALL splitting checks & spend inserts for (entityId, normCp) on ONE shared advisory lock
        // so __ANY__ wildcard and exact-contract policies can never race concurrently.
        conn.prepareStatement("SELECT pg_advisory_xact_lock(?)").use { ps ->
            ps.setLong(1, CanonicalJson.advisoryKeyInt64("AD_SPLIT_GUARD", "${entityId.value}:$normCp"))
            ps.execute()
        }
        val (effNow, dbNow) = clampMonotonicSpendClockWithDbNow(conn, entityId, nowUtc)
        // G2-M06: Anchor rolling 24h/30d lookback start to LEAST(clock_timestamp(), effNow) - window so a future-dated
        // T3 chain seal can never age real-time wall-clock spend out of the anti-splitting window!
        val lookbackAnchor = if (dbNow.isBefore(effNow)) dbNow else effNow
        val upperEnd = if (effNow.isAfter(dbNow)) effNow else dbNow
        val prior24h = sumRollingSpend(conn, entityId, normCp, normContract, lookbackAnchor.minusSeconds(86_400L), upperEnd, sumAllContracts)
        val prior30d = sumRollingSpend(conn, entityId, normCp, normContract, lookbackAnchor.minusSeconds(30L * 86_400L), upperEnd, sumAllContracts)
        val aiFlag = if (actor.actorKind == ActorKind.AGENT) " [HIGH_SEV_AI_SPLITTING_DEFECT]" else ""
        val cum24h = try {
            Math.addExact(prior24h, functionalKrwMinor)
        } catch (_: ArithmeticException) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiFlag: 24h cumulative spend overflow for ($normCp, $normContract)",
            )
        }
        val cum30d = try {
            Math.addExact(prior30d, functionalKrwMinor)
        } catch (_: ArithmeticException) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiFlag: 30d cumulative spend overflow for ($normCp, $normContract)",
            )
        }
        if (cum24h > rolling24hCapMinor) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiFlag: 24h cumulative $cum24h KRW for ($normCp, $normContract) exceeds cap $rolling24hCapMinor KRW",
            )
        }
        if (cum30d > rolling30dCapMinor) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiFlag: 30d cumulative $cum30d KRW for ($normCp, $normContract) exceeds cap $rolling30dCapMinor KRW",
            )
        }
    }

    fun recordSpendInTx(
        conn: Connection,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String?,
        recordType: String,
        functionalKrwMinor: Long,
        recordedAtUtc: Instant,
        eventId: UUID?,
        stagedProposalId: UUID?,
        authorityActId: UUID,
    ): UUID {
        val spendId = UUID.randomUUID()
        val normCp = CanonicalJson.normalizeNfc(counterpartyId).trim()
        val normContract = CanonicalJson.normalizeNfc(contractId.orEmpty()).trim().ifEmpty { NO_CONTRACT_BUCKET }
        conn.prepareStatement("SELECT pg_advisory_xact_lock(?)").use { ps ->
            ps.setLong(1, CanonicalJson.advisoryKeyInt64("AD_SPLIT_GUARD", "${entityId.value}:$normCp"))
            ps.execute()
        }
        val (effNow, _) = clampMonotonicSpendClockWithDbNow(conn, entityId, recordedAtUtc)
        conn.prepareStatement(
            """
            INSERT INTO approval_desk.splitting_spend_ledger
                (spend_id, entity_id, counterparty_id, contract_id, record_type, functional_krw_minor,
                 recorded_at_utc, event_id, staged_proposal_id, authority_act_id)
            VALUES (?,?,?,?,?,?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, spendId)
            ps.setString(2, entityId.value)
            ps.setString(3, normCp)
            ps.setString(4, normContract)
            ps.setString(5, recordType)
            ps.setLong(6, functionalKrwMinor)
            ps.setTimestamp(7, Timestamp.from(effNow))
            if (eventId != null) ps.setObject(8, eventId) else ps.setNull(8, java.sql.Types.OTHER)
            if (stagedProposalId != null) ps.setObject(9, stagedProposalId) else ps.setNull(9, java.sql.Types.OTHER)
            ps.setObject(10, authorityActId)
            ps.executeUpdate()
        }
        return spendId
    }

    private fun clampMonotonicSpendClockWithDbNow(conn: Connection, entityId: EntityId, requested: Instant): Pair<Instant, Instant> {
        // PR30-M07 + G2-M06: Enforce BOTH lower monotonic bound (max prior spend/chain ts) AND upper authoritative DB clock bound,
        // returning (effNow, dbNow) so lookback windows always anchor to LEAST(clock_timestamp(), effNow).
        var eff = requested
        var dbNow = requested
        conn.prepareStatement(
            """
            SELECT clock_timestamp(),
                   GREATEST(
                       (SELECT MAX(recorded_at_utc) FROM approval_desk.splitting_spend_ledger WHERE entity_id = ?),
                       (SELECT MAX(last_recorded_at) FROM t3.entity_chain_head WHERE entity_id = ?)
                   )
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, entityId.value)
            ps.executeQuery().use { rs ->
                if (rs.next()) {
                    dbNow = rs.getTimestamp(1).toInstant()
                    val maxTs = rs.getTimestamp(2)?.toInstant()
                    val upperBound = if (maxTs != null && maxTs.isAfter(dbNow)) maxTs else dbNow
                    if (maxTs != null && eff.isBefore(maxTs)) eff = maxTs
                    if (eff.isAfter(upperBound)) eff = upperBound
                }
            }
        }
        return eff to dbNow
    }

    private fun sumRollingSpend(
        conn: Connection,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String,
        fromUtc: Instant,
        toUtc: Instant,
        sumAllContracts: Boolean,
    ): Long {
        if (sumAllContracts) {
            conn.prepareStatement(
                """
                SELECT COALESCE(SUM(functional_krw_minor), 0)
                FROM approval_desk.splitting_spend_ledger
                WHERE entity_id = ? AND counterparty_id = ?
                  AND recorded_at_utc >= ? AND recorded_at_utc <= ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, counterpartyId)
                ps.setTimestamp(3, Timestamp.from(fromUtc))
                ps.setTimestamp(4, Timestamp.from(toUtc))
                ps.executeQuery().use { rs ->
                    rs.next()
                    return rs.getLong(1)
                }
            }
        }
        conn.prepareStatement(
            """
            SELECT COALESCE(SUM(functional_krw_minor), 0)
            FROM approval_desk.splitting_spend_ledger
            WHERE entity_id = ? AND counterparty_id = ? AND contract_id = ?
              AND recorded_at_utc >= ? AND recorded_at_utc <= ?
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

    fun assertNoTransactionSplitting(
        exec: kr.ai.os.core.ModuleTxExecutor,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String?,
        functionalKrwMinor: Long,
        rolling24hCapMinor: Long,
        rolling30dCapMinor: Long,
        actor: ActorRef,
        nowUtc: Instant,
    ) {
        if (functionalKrwMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Functional KRW amount must be > 0")
        }
        val normCp = CanonicalJson.normalizeNfc(counterpartyId).trim()
        val normContract = CanonicalJson.normalizeNfc(contractId.orEmpty()).trim().ifEmpty { NO_CONTRACT_BUCKET }
        val sumAllContracts = normContract == "__ANY__"
        // CG4-AD-B06: Lock strictly on (entityId, normCp) matching Connection overload.
        exec.advisoryXactLock("AD_SPLIT_GUARD", normCp)
        val (effNow, dbNow) = clampMonotonicSpendClockWithDbNow(exec, entityId, nowUtc)
        // G2-M06: Anchor rolling 24h/30d lookback start to LEAST(clock_timestamp(), effNow) - window!
        val lookbackAnchor = if (dbNow.isBefore(effNow)) dbNow else effNow
        val upperEnd = if (effNow.isAfter(dbNow)) effNow else dbNow
        val prior24h = sumRollingSpend(exec, entityId, normCp, normContract, lookbackAnchor.minusSeconds(86_400L), upperEnd, sumAllContracts)
        val prior30d = sumRollingSpend(exec, entityId, normCp, normContract, lookbackAnchor.minusSeconds(30L * 86_400L), upperEnd, sumAllContracts)
        val aiFlag = if (actor.actorKind == ActorKind.AGENT) " [HIGH_SEV_AI_SPLITTING_DEFECT]" else ""
        val cum24h = try {
            Math.addExact(prior24h, functionalKrwMinor)
        } catch (_: ArithmeticException) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiFlag: 24h cumulative spend overflow for ($normCp, $normContract)",
            )
        }
        val cum30d = try {
            Math.addExact(prior30d, functionalKrwMinor)
        } catch (_: ArithmeticException) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiFlag: 30d cumulative spend overflow for ($normCp, $normContract)",
            )
        }
        if (cum24h > rolling24hCapMinor) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiFlag: 24h cumulative $cum24h KRW for ($normCp, $normContract) exceeds cap $rolling24hCapMinor KRW",
            )
        }
        if (cum30d > rolling30dCapMinor) {
            throw Layer0Error(
                "ERR_TRANSACTION_SPLITTING_BLOCKED",
                "HARD_BLOCK (쪼개기 결재 차단)$aiFlag: 30d cumulative $cum30d KRW for ($normCp, $normContract) exceeds cap $rolling30dCapMinor KRW",
            )
        }
    }

    fun recordSpendInTx(
        exec: kr.ai.os.core.ModuleTxExecutor,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String?,
        recordType: String,
        functionalKrwMinor: Long,
        recordedAtUtc: Instant,
        eventId: UUID?,
        stagedProposalId: UUID?,
        authorityActId: UUID,
    ): UUID {
        val spendId = UUID.randomUUID()
        val normCp = CanonicalJson.normalizeNfc(counterpartyId).trim()
        val normContract = CanonicalJson.normalizeNfc(contractId.orEmpty()).trim().ifEmpty { NO_CONTRACT_BUCKET }
        exec.advisoryXactLock("AD_SPLIT_GUARD", normCp)
        val (effNow, _) = clampMonotonicSpendClockWithDbNow(exec, entityId, recordedAtUtc)
        exec.executeModuleOwnedWrite(
            allowedSchema = "approval_desk",
            sql = """
                INSERT INTO approval_desk.splitting_spend_ledger
                    (spend_id, entity_id, counterparty_id, contract_id, record_type, functional_krw_minor,
                     recorded_at_utc, event_id, staged_proposal_id, authority_act_id)
                VALUES (?,?,?,?,?,?,?,?,?,?)
            """.trimIndent(),
            binder = { ps ->
                ps.setObject(1, spendId)
                ps.setString(2, entityId.value)
                ps.setString(3, normCp)
                ps.setString(4, normContract)
                ps.setString(5, recordType)
                ps.setLong(6, functionalKrwMinor)
                ps.setTimestamp(7, Timestamp.from(effNow))
                if (eventId != null) ps.setObject(8, eventId) else ps.setNull(8, java.sql.Types.OTHER)
                if (stagedProposalId != null) ps.setObject(9, stagedProposalId) else ps.setNull(9, java.sql.Types.OTHER)
                ps.setObject(10, authorityActId)
            },
        )
        return spendId
    }

    private fun clampMonotonicSpendClockWithDbNow(
        exec: kr.ai.os.core.ModuleTxExecutor,
        entityId: EntityId,
        requested: Instant,
    ): Pair<Instant, Instant> {
        // PR30-M07 + G2-M06: Enforce BOTH lower monotonic bound AND upper authoritative DB clock bound, returning (effNow, dbNow).
        val (dbNow, maxTs) = exec.queryReadOnly(
            sql = """
                SELECT clock_timestamp(),
                       GREATEST(
                           (SELECT MAX(recorded_at_utc) FROM approval_desk.splitting_spend_ledger WHERE entity_id = ?),
                           (SELECT MAX(last_recorded_at) FROM t3.entity_chain_head WHERE entity_id = ?)
                       )
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, entityId.value)
            },
            mapper = { rs ->
                rs.next()
                rs.getTimestamp(1).toInstant() to rs.getTimestamp(2)?.toInstant()
            },
        )
        val upperBound = if (maxTs != null && maxTs.isAfter(dbNow)) maxTs else dbNow
        var eff = requested
        if (maxTs != null && eff.isBefore(maxTs)) eff = maxTs
        if (eff.isAfter(upperBound)) eff = upperBound
        return eff to dbNow
    }

    private fun sumRollingSpend(
        exec: kr.ai.os.core.ModuleTxExecutor,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String,
        fromUtc: Instant,
        toUtc: Instant,
        sumAllContracts: Boolean,
    ): Long = if (sumAllContracts) {
        exec.queryReadOnly(
            sql = """
                SELECT COALESCE(SUM(functional_krw_minor), 0)
                FROM approval_desk.splitting_spend_ledger
                WHERE entity_id = ? AND counterparty_id = ?
                  AND recorded_at_utc >= ? AND recorded_at_utc <= ?
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, counterpartyId)
                ps.setTimestamp(3, Timestamp.from(fromUtc))
                ps.setTimestamp(4, Timestamp.from(toUtc))
            },
            mapper = { rs -> rs.next(); rs.getLong(1) },
        )
    } else {
        exec.queryReadOnly(
            sql = """
                SELECT COALESCE(SUM(functional_krw_minor), 0)
                FROM approval_desk.splitting_spend_ledger
                WHERE entity_id = ? AND counterparty_id = ? AND contract_id = ?
                  AND recorded_at_utc >= ? AND recorded_at_utc <= ?
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, counterpartyId)
                ps.setString(3, contractId)
                ps.setTimestamp(4, Timestamp.from(fromUtc))
                ps.setTimestamp(5, Timestamp.from(toUtc))
            },
            mapper = { rs -> rs.next(); rs.getLong(1) },
        )
    }
}

/**
 * B-06 Entity Application Freeze Guard:
 * Enforces fail-closed `ERR_APPLICATION_FROZEN` across all primary and secondary mutating endpoints
 * while `approval_desk.entity_shadow_policy.application_frozen = TRUE`.
 */
object EntityFreezeGuard {
    fun assertNotFrozen(conn: Connection, entityId: EntityId) {
        conn.prepareStatement(
            "SELECT application_frozen, freeze_reason_code FROM approval_desk.entity_shadow_policy WHERE entity_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs ->
                if (rs.next() && rs.getBoolean(1)) {
                    throw Layer0Error(
                        "ERR_APPLICATION_FROZEN",
                        "Entity '${entityId.value}' application is frozen (${rs.getString(2)})",
                    )
                }
            }
        }
    }

    fun assertNotFrozen(exec: ModuleTxExecutor, entityId: EntityId) {
        val frozenReason = exec.queryReadOnly(
            sql = "SELECT application_frozen, freeze_reason_code FROM approval_desk.entity_shadow_policy WHERE entity_id = ?",
            binder = { ps -> ps.setString(1, entityId.value) },
            mapper = { rs ->
                if (rs.next() && rs.getBoolean(1)) rs.getString(2) ?: "FROZEN" else null
            },
        )
        if (frozenReason != null) {
            throw Layer0Error(
                "ERR_APPLICATION_FROZEN",
                "Entity '${entityId.value}' application is frozen ($frozenReason)",
            )
        }
    }
}

/**
 * B-03 transaction-scoped PostgreSQL GUC helper ensuring every standalone `:approval-desk`
 * connection binds `app.current_entity_id` strictly within the active transaction.
 */
object ApprovalDeskRls {
    fun setEntityContextInTx(conn: Connection, entityId: EntityId) {
        conn.prepareStatement("SELECT set_config('app.current_entity_id', ?, true)").use { ps ->
            ps.setString(1, entityId.value)
            ps.execute()
        }
    }
}

/**
 * B-04 Closed Internal-Origin Allow-List Wrapper (`UntaintedPayload<T>`):
 * Lane 5A auto-commit eligibility requires an explicit positive allow-list match
 * (`INTERNAL_TRUSTED`, zero security fence tags, zero external overlays), never a negative
 * `!EXTERNAL_UNTRUSTED` check.
 */
class UntaintedPayload<T> private constructor(
    val value: T,
    val taint: TaintEnvelope,
) {
    companion object {
        val CLOSED_INTERNAL_ORIGIN_ALLOWLIST: Set<OriginTaint> = setOf(OriginTaint.INTERNAL_TRUSTED)

        fun isEligibleForLane5A(taint: TaintEnvelope): Boolean =
            taint.origin in CLOSED_INTERNAL_ORIGIN_ALLOWLIST &&
                taint.fenceTags.isEmpty() &&
                taint.overlayIds.isEmpty()

        fun <T> wrapOrThrow(value: T, taint: TaintEnvelope): UntaintedPayload<T> {
            if (!isEligibleForLane5A(taint)) {
                throw Layer0Error(
                    "ERR_UNTAINTED_PAYLOAD_REQUIRED",
                    "Lane 5A requires closed internal-origin UntaintedPayload<T> (origin=${taint.origin}, fences=${taint.fenceTags}, overlays=${taint.overlayIds})",
                )
            }
            return UntaintedPayload(value, taint)
        }
    }
}

/**
 * BT-02 / BT-05 Fail-Closed Refusal Guard for `DISABLED_VERIFIED` shadow-scope branches.
 * Rejects disabled branches before any DB write or model call.
 */
object Bt05DisabledBranchGuard {
    const val GATE_BT02_IMAGE_PDF_OCR_INTAKE = "BT-02_image_pdf_ocr_intake"
    const val BRANCH_FIXED_ASSETS = "fixed_assets_ledger_and_depreciation_20xx_8180"
    const val BRANCH_MULTI_ENTITY_CONSOLIDATION = "multi_entity_rollup_consolidation"
    const val BRANCH_EMPLOYEE_PAYROLL_HR03 = "employee_wage_payroll_hr03"
    const val BRANCH_PLANT_STANDARD_COSTING_TX03B = "multi_stage_plant_standard_costing_tx03b"
    const val BRANCH_LIVE_POPBILL_ETAX_KEYS = "live_popbill_etax_issuance_keys"

    val DEFAULT_DISABLED_BRANCHES: Set<String> = setOf(
        BRANCH_FIXED_ASSETS,
        BRANCH_MULTI_ENTITY_CONSOLIDATION,
        BRANCH_EMPLOYEE_PAYROLL_HR03,
        BRANCH_PLANT_STANDARD_COSTING_TX03B,
        BRANCH_LIVE_POPBILL_ETAX_KEYS,
    )

    val ALL_DISABLED_VERIFIED_GATES: Set<String> = DEFAULT_DISABLED_BRANCHES + GATE_BT02_IMAGE_PDF_OCR_INTAKE

    fun detectDisabledBranch(
        moduleId: String,
        recordType: String,
        extraMetadata: Map<String, Any?> = emptyMap(),
        disabledBranches: Set<String> = DEFAULT_DISABLED_BRANCHES,
        legs: List<LedgerLegInput> = emptyList(),
    ): String? {
        // CG4-AD-B08: Mandatory DISABLED_VERIFIED gates are ALWAYS enforced regardless of caller/entity overrides.
        val effectiveDisabled = disabledBranches + ALL_DISABLED_VERIFIED_GATES
        val explicitGate = extraMetadata["disabled_verified_branch"]?.toString()?.trim()
        if (!explicitGate.isNullOrEmpty() && explicitGate in effectiveDisabled) {
            return explicitGate
        }
        val intakeMode = extraMetadata["intake_format"]?.toString()?.trim()?.uppercase()
        if (intakeMode in setOf("IMAGE", "PDF", "OCR", "SCAN_PHOTO")) {
            return GATE_BT02_IMAGE_PDF_OCR_INTAKE
        }
        val modTrim = moduleId.trim()
        val rtTrim = recordType.trim()
        val modUp = modTrim.uppercase()
        val rtLow = rtTrim.lowercase()
        val hasFixedAssetLeg = legs.any { leg ->
            val acct = leg.accountOrBinId.trim().uppercase()
            acct.startsWith("20") || acct.startsWith("8180")
        }
        val metaAcctCodes = buildList<String> {
            extraMetadata["account_or_bin_id"]?.toString()?.let { add(it) }
            (extraMetadata["account_codes"] as? Collection<*>)?.forEach { it?.toString()?.let { c -> add(c) } }
        }
        val hasFixedAssetMetaAcct = metaAcctCodes.any { code ->
            val acct = code.trim().uppercase()
            acct.startsWith("20") || acct.startsWith("8180")
        }
        return when {
            modTrim.isNotEmpty() && modTrim in effectiveDisabled -> modTrim
            rtTrim.isNotEmpty() && rtTrim in effectiveDisabled -> rtTrim
            (rtLow.contains("fixed_asset") || rtLow.contains("depreciation") || modUp == "FA-01" || hasFixedAssetLeg || hasFixedAssetMetaAcct) &&
                BRANCH_FIXED_ASSETS in effectiveDisabled ->
                BRANCH_FIXED_ASSETS
            (rtLow.contains("consolidation") || rtLow.contains("multi_entity_rollup") || modUp == "CONSOL-01") && BRANCH_MULTI_ENTITY_CONSOLIDATION in effectiveDisabled ->
                BRANCH_MULTI_ENTITY_CONSOLIDATION
            (modUp == "HR-03" || rtLow.startsWith("hr.payroll") || rtLow.contains("wage_payroll")) && BRANCH_EMPLOYEE_PAYROLL_HR03 in effectiveDisabled ->
                BRANCH_EMPLOYEE_PAYROLL_HR03
            (modUp == "TX-03B" || rtLow.contains("standard_costing")) && BRANCH_PLANT_STANDARD_COSTING_TX03B in effectiveDisabled ->
                BRANCH_PLANT_STANDARD_COSTING_TX03B
            (rtLow.contains("popbill_live") || extraMetadata["live_etax_issuance_key"] != null) && BRANCH_LIVE_POPBILL_ETAX_KEYS in effectiveDisabled ->
                BRANCH_LIVE_POPBILL_ETAX_KEYS
            else -> null
        }
    }

    fun assertBranchEnabled(
        branchId: String,
        disabledBranches: Set<String> = DEFAULT_DISABLED_BRANCHES,
    ) {
        val effectiveDisabled = disabledBranches + ALL_DISABLED_VERIFIED_GATES
        if (branchId in effectiveDisabled) {
            throw Layer0Error(
                "ERR_DISABLED_VERIFIED_BRANCH",
                "Feature/branch '$branchId' is visibly switched off (DISABLED_VERIFIED); 0 DB writes and 0 model calls permitted",
            )
        }
    }
}

/**
 * DEF-04 SW01 Policy-Epoch Audit Synchronization Helper:
 * Reads current `t3.entity_chain_head.policy_epoch` for the locked chain, calls `tx.bumpPolicyEpoch()`,
 * and emits canonical transition metadata (`policy_epoch_bumped`, `policy_epoch_before`, `policy_epoch`)
 * into `t3.sealed_act.act_metadata_json` so `Sw01OfflineVerifier` cryptographically verifies every increment.
 */
object PolicyEpochHelper {
    fun bumpPolicyEpochWithMetadata(
        tx: kr.ai.os.core.WriteGate.WriteGateTx,
        entityId: EntityId,
        extraMetadata: Map<String, Any?> = emptyMap(),
        chainId: String = "default",
    ): Map<String, Any?> {
        val epochBefore = tx.queryReadOnly(
            sql = "SELECT policy_epoch FROM t3.entity_chain_head WHERE entity_id = ? AND chain_id = ?",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, chainId)
            },
            mapper = { rs -> if (rs.next()) rs.getLong(1) else 0L },
        )
        tx.bumpPolicyEpoch()
        val merged = linkedMapOf<String, Any?>()
        merged.putAll(extraMetadata)
        merged["policy_epoch_bumped"] = true
        merged["policy_epoch_before"] = epochBefore
        merged["policy_epoch"] = epochBefore + 1L
        return merged
    }
}

