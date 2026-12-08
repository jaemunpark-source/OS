package kr.ai.os.memory

import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.CardRenderSanitizer
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import java.text.Normalizer
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeParseException
import java.util.UUID
import kotlin.math.sqrt

object RawPiiGuard {
    private val RAW_CLASS0_PII_RE = Regex("""\b\d{6}-[1-8]\d{6}\b|\b01[016789]-?\d{3,4}-?\d{4}\b""")
    private val RAW_OFFLINE_CUSTOMER_PII_RE = Regex(
        """\b\d{6}-[1-8]\d{6}\b|\b\d{3}-\d{2}-\d{5}\b|\b01[016789]-?\d{3,4}-?\d{4}\b|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""",
    )

    fun assertNoRawClass0Pii(text: String, field: String) {
        val norm = CanonicalJson.normalizeNfc(text)
        if (RAW_CLASS0_PII_RE.containsMatchIn(norm)) {
            throw Layer0Error(
                "ERR_RAW_PII_IN_MEMORY_FORBIDDEN",
                "Raw Class-0 personal identifier forbidden in memory field '$field' (Spec 4B §1.2)",
            )
        }
    }

    fun assertNoOfflineCustomerPii(text: String, field: String) {
        val norm = CanonicalJson.normalizeNfc(text)
        if (RAW_OFFLINE_CUSTOMER_PII_RE.containsMatchIn(norm)) {
            throw Layer0Error(
                "ERR_RAW_PII_IN_MEMORY_FORBIDDEN",
                "Raw customer identifier (RRN/FRN/BizNo/mobile/email) forbidden in offline R&D field '$field'",
            )
        }
    }
}

object ModelProvenanceGuard {
    private val BANNED_COMPACT_TOKENS = listOf(
        "qwen", "glm", "deepseek", "kimi", "moonshot", "baichuan",
        "minimax", "doubao", "ernie",
        "joey1", "clef", "swe17", "swe2",
        "upstage",
    )

    private val BANNED_YI_BOUNDARY_RE = Regex("""(?:^|[^a-z0-9])yi[-_.\s]?[0-9]""", RegexOption.IGNORE_CASE)
    private val BANNED_CROSS_REGION_RE = Regex("""(?:^|[:/])(?:apac|global|us|eu)\.""", RegexOption.IGNORE_CASE)
    private val SEPARATOR_RE = Regex("""[-_.\s]+""")

    fun assertAllowedModel(modelOrigin: String, modelSnapshotId: String) {
        CanonicalJson.assertNotBannedModel(modelOrigin, modelSnapshotId)
        val origNorm = Normalizer.normalize(modelOrigin, Normalizer.Form.NFKC).lowercase()
        val snapNorm = Normalizer.normalize(modelSnapshotId, Normalizer.Form.NFKC).lowercase()
        val origCompact = SEPARATOR_RE.replace(origNorm, "")
        val snapCompact = SEPARATOR_RE.replace(snapNorm, "")

        if (
            BANNED_COMPACT_TOKENS.any { tok -> origCompact.contains(tok) || snapCompact.contains(tok) } ||
            BANNED_YI_BOUNDARY_RE.containsMatchIn(origNorm) ||
            BANNED_YI_BOUNDARY_RE.containsMatchIn(snapNorm)
        ) {
            throw Layer0Error(
                "ERR_CN_MODEL_BANNED",
                "Banned Chinese or disallowed derivative model rejected: origin=$modelOrigin snapshot=$modelSnapshotId",
            )
        }
        if (BANNED_CROSS_REGION_RE.containsMatchIn(snapNorm)) {
            throw Layer0Error(
                "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                "Cross-region inference profile forbidden (Seoul-only ap-northeast-2): $modelSnapshotId",
            )
        }
    }

    fun assertAllowedHarness(profile: HarnessProfile) {
        assertAllowedModel(profile.modelOrigin, profile.modelSnapshotId)
        assertAllowedModel(profile.modelOrigin, profile.embeddingModelId)
        if (profile.endpointRegion != "ap-northeast-2") {
            throw Layer0Error(
                "ERR_NON_SEOUL_ENDPOINT_FORBIDDEN",
                "Day-1 launch floor requires ap-northeast-2 Seoul endpoint, got '${profile.endpointRegion}'",
            )
        }
        if (!profile.zeroDataRetention) {
            throw Layer0Error(
                "ERR_ZDR_REQUIRED",
                "Zero Data Retention (ZDR) is mandatory for customer books",
            )
        }
        if (profile.cacheMode != "EPHEMERAL") {
            throw Layer0Error(
                "ERR_CACHE_MODE_MUST_BE_EPHEMERAL",
                "ZDR cacheMode must be EPHEMERAL, got '${profile.cacheMode}'",
            )
        }
        if (profile.thinkingEffort != "DEFAULT_FULL") {
            throw Layer0Error(
                "ERR_THINKING_EFFORT_DOWNGRADE_FORBIDDEN",
                "Default thinkingEffort downgrade forbidden without passing accounting evals (FB-1.8): '${profile.thinkingEffort}'",
            )
        }
    }
}

object ProviderStateGuard {
    private val FORBIDDEN_STATE_KEYS = setOf(
        "thread_id",
        "openai_thread_id",
        "claude_session_id",
        "provider_thread_id",
        "provider_state_id",
        "responses_previous_id",
        "previous_response_id",
        "managed_agent_session_id",
        "server_compaction_enabled",
        "provider_memory_store_id",
    )

    fun assertNoProviderManagedState(payload: Map<String, Any?>, path: String = "$") {
        scanNode(payload, path)
    }

    private fun scanNode(value: Any?, path: String) {
        when (value) {
            is Map<*, *> -> value.forEach { (k, v) ->
                val ks = CanonicalJson.normalizeNfc(k.toString()).lowercase()
                if (ks in FORBIDDEN_STATE_KEYS) {
                    throw Layer0Error(
                        "ERR_PROVIDER_MANAGED_STATE_FORBIDDEN",
                        "Provider-managed thread/state/compaction key '$ks' forbidden at $path (FB-1.4)",
                    )
                }
                scanNode(v, "$path.$ks")
            }
            is Iterable<*> -> value.forEachIndexed { idx, v -> scanNode(v, "$path[$idx]") }
            is Array<*> -> value.forEachIndexed { idx, v -> scanNode(v, "$path[$idx]") }
            else -> Unit
        }
    }
}

object FenceZoneEvaluator {
    const val CLASS3_CORE_TECH_TAG = "KR_CLASS3_CORE_TECH"

    fun allowedFenceTagsForZone(zone: ComputeZone): Set<String> = when (zone) {
        ComputeZone.KR_CLOUD_SEOUL -> emptySet()
        ComputeZone.ON_PREM_SOVEREIGN -> setOf(CLASS3_CORE_TECH_TAG)
    }

    fun assertTagsPermittedInZone(zone: ComputeZone, unionTags: Collection<String>) {
        if (unionTags.isEmpty()) return
        val allowed = allowedFenceTagsForZone(zone)
        val disallowed = unionTags.filter { it !in allowed }
        if (disallowed.isNotEmpty()) {
            val code = if (CLASS3_CORE_TECH_TAG in disallowed) {
                "ERR_CLASS3_PRE_INFERENCE_BLOCK"
            } else {
                "ERR_FENCE_INTERSECTION_EMPTY"
            }
            throw Layer0Error(code, "Security fence tags $disallowed not permitted in compute zone $zone")
        }
    }
}

object StaffAiSessionGuard {
    fun assertSessionScope(
        session: StaffAiSession,
        targetEntityId: EntityId?,
        requestedWorkUnitIds: List<String>,
    ) {
        ProviderStateGuard.assertNoProviderManagedState(session.sessionMetadata, "session.metadata")
        CanonicalJson.assertNoSurveillanceKeys(session.sessionMetadata, "session.metadata")

        if (targetEntityId != null && targetEntityId != session.entityId) {
            throw Layer0Error(
                "ERR_CROSS_ENTITY_MEMORY_FORBIDDEN",
                "Session pinned strictly to entity '${session.entityId.value}', cross-entity target '${targetEntityId.value}' denied (FB-1.3 / M2)",
            )
        }

        if (session.mode == SessionMode.WRITE_OR_DRAFT) {
            val pinnedUnit = session.workUnitId?.trim()
            if (pinnedUnit.isNullOrEmpty() || pinnedUnit.equals("FIRM_PUBLIC", ignoreCase = true)) {
                throw Layer0Error(
                    "ERR_STAFF_AI_WORK_UNIT_SCOPE_VIOLATION",
                    "WRITE_OR_DRAFT Staff AI session must pin exactly 1 concrete department work_unit_id (FB-1.3)",
                )
            }
            val distinctRequested = requestedWorkUnitIds.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
            if (distinctRequested.size > 1 || (distinctRequested.size == 1 && distinctRequested[0] != pinnedUnit)) {
                throw Layer0Error(
                    "ERR_STAFF_AI_WORK_UNIT_SCOPE_VIOLATION",
                    "WRITE_OR_DRAFT session pinned to work_unit_id='$pinnedUnit' cannot span $distinctRequested (FB-1.3)",
                )
            }
            val threadNonPublic = session.activeThreadWalls
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() && it != "FIRM_PUBLIC" }
                ?.distinct()
                ?: emptyList()
            if (threadNonPublic.any { it != pinnedUnit }) {
                throw Layer0Error(
                    "ERR_STAFF_AI_WORK_UNIT_SCOPE_VIOLATION",
                    "WRITE_OR_DRAFT session pinned to work_unit_id='$pinnedUnit' forbids foreign thread walls $threadNonPublic (FB-1.3)",
                )
            }
        }
    }
}

data class SynthesizedPrecedent(
    val proseRuleKo: String,
    val structuredPredicate: Map<String, Any?>,
    val normalizedScopeFilter: Map<String, String>,
    val normalizedWorkflowTypes: List<String>,
    val validToKst: LocalDate,
)

/**
 * Deterministic B-07 3-fence one-tap precedent validator and template synthesizer (Spec 4B v2.1 §3.2, WR-01).
 */
object B07PrecedentValidator {
    private val ALLOWED_SURFACES = setOf(
        ApprovalCardSurface.CARD_1_STANDARD,
        ApprovalCardSurface.CARD_4_OPTIONS_FIRST,
    )

    private val ALLOWED_SCOPE_KEYS = setOf("party_id", "item_id", "sku_group", "compartment_id")
    private val FORBIDDEN_SCOPE_VALUES = setOf("", "*", "%", "all", "entity_wide", "firm_public")

    private val FORBIDDEN_ACCOUNTING_COMPARTMENTS = setOf(
        "FIRM_PUBLIC", "FINANCE", "ACCOUNTING", "ACCT", "TAX", "VAT", "TREASURY",
        "CASH", "CLOSE", "PAYROLL", "COGS", "FX", "GL", "AP", "AR", "WHT",
        "AUDIT", "STATUTORY", "LEGAL", "GOV", "PRIVACY", "PLANT",
    )

    private val FORBIDDEN_COMPARTMENT_PREFIXES = listOf("HR_", "FIN_", "ACCT_", "TAX_", "AUDIT_")

    private val FORBIDDEN_WORKFLOW_PREFIXES = listOf(
        "TX-", "TX_", "FN-", "FN_", "SL-", "SL_", "GL", "AP", "AR", "VAT", "CASH",
        "CLOSE", "TAX", "PAYROLL", "COGS", "FX", "WHT", "ACCOUNT", "JOURNAL",
        "LEDGER", "ETAX", "SUBCONTRACT", "HR-03", "HR_03", "STATUTORY", "AUDIT",
        "PLANT",
    )

    val ALLOWED_NON_STATUTORY_WORKFLOWS: Set<String> = setOf(
        "SALES_ORDER",
        "SALES_QUOTE",
        "CRM_TIMELINE",
        "CRM_FOLLOWUP",
        "FREIGHT_DISPATCH",
        "FREIGHT_ROUTING",
        "LOGISTICS_DISPATCH",
        "DELIVERY_SCHEDULE_CHECK",
        "SHIPPING_CARRIER_PREF",
        "TICKET_TRIAGE",
        "TICKET_ROUTING",
        "TEAM_PREF_ROUTING",
        "TEAM_PREF_MEMO",
        "OPS_DISPATCH_PREF",
    )

    fun isAllowedNonStatutoryWorkflow(workflowType: String): Boolean {
        val norm = CanonicalJson.normalizeNfc(workflowType).trim().uppercase()
        if (norm.isEmpty()) return false
        if (FORBIDDEN_WORKFLOW_PREFIXES.any { norm == it || norm.startsWith(it) }) return false
        return norm in ALLOWED_NON_STATUTORY_WORKFLOWS
    }

    private val ALLOWED_DIFF_TEMPLATES: Map<String, String> = mapOf(
        "cost_center_id" to "지정 범위 전표의 기본 귀속 코스트센터를 [%s]로 제안",
        "freight_carrier_id" to "지정 범위 출고의 기본 운송사를 [%s]로 제안",
        "routing_seat_id" to "지정 범위 예외 건의 1차 검토 직위를 [%s]로 지정",
        "memo_template_code" to "지정 범위 승인 카드에 표준 비고 템플릿 [%s] 적용",
    )

    private val SURROGATE_CODE_RE = Regex("^[A-Za-z0-9_:-]{2,64}$")
    private val AI_PREFIX_RE = Regex("^(AI_|AGENT_)", RegexOption.IGNORE_CASE)

    fun validateNonAccountingOneTapScope(
        compartmentIds: List<String>,
        workflowTypes: List<String>,
    ): List<String> {
        val cleanDepts = compartmentIds.map { CanonicalJson.normalizeNfc(it).trim() }.filter { it.isNotEmpty() }
        if (cleanDepts.size != 1) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "B-07 one-tap precedent requires exactly 1 non-accounting compartment, got $cleanDepts",
            )
        }
        val deptUpper = cleanDepts[0].uppercase()
        if (deptUpper in FORBIDDEN_ACCOUNTING_COMPARTMENTS ||
            FORBIDDEN_COMPARTMENT_PREFIXES.any { deptUpper.startsWith(it) }
        ) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "WR-01 forbids APPROVAL_CARD_ONETAP precedent saving on accounting/statutory/public compartment '${cleanDepts[0]}'",
            )
        }
        val cleanWfs = workflowTypes
            .map { CanonicalJson.normalizeNfc(it).trim().uppercase() }
            .filter { it.isNotEmpty() }
            .distinct()
        if (cleanWfs.isEmpty()) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "WR-01 requires explicit allow-listed F-03 non-statutory workflowTypes on APPROVAL_CARD_ONETAP",
            )
        }
        for (wf in cleanWfs) {
            if (FORBIDDEN_WORKFLOW_PREFIXES.any { wf == it || wf.startsWith(it) }) {
                throw Layer0Error(
                    "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                    "WR-01 forbids APPROVAL_CARD_ONETAP precedent saving on accounting/statutory workflow '$wf'",
                )
            }
            if (wf !in ALLOWED_NON_STATUTORY_WORKFLOWS) {
                throw Layer0Error(
                    "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                    "WR-01 fail-closed: workflow '$wf' is outside allow-listed F-03 Tier-1 team preferences $ALLOWED_NON_STATUTORY_WORKFLOWS",
                )
            }
        }
        return cleanWfs
    }

    fun validateAndSynthesize(
        req: OneTapPrecedentRequest,
        managerCompartments: Set<String>,
        verifiedCheckerPrincipalKeyId: String,
    ): SynthesizedPrecedent {
        if (!req.saveAsPrecedent || !req.signerSawConfirmed) {
            throw Layer0Error(
                "ERR_PRECEDENT_OPT_IN_REQUIRED",
                "One-tap precedent requires explicit save_as_precedent=true and SignerSaw confirmation",
            )
        }
        if (req.cardSurface !in ALLOWED_SURFACES) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Surface ${req.cardSurface} permanently forbids APPROVAL_CARD_ONETAP fast-path",
            )
        }
        if (req.tier != PlaybookTier.TIER_B_RATIFIED_PRECEDENT) {
            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "TIER_A statutory cards forbid APPROVAL_CARD_ONETAP")
        }
        if (req.precedentDomain != PrecedentDomain.TEAM_OPERATING_PREFERENCE) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Only TEAM_OPERATING_PREFERENCE allowed on APPROVAL_CARD_ONETAP, got ${req.precedentDomain}",
            )
        }
        if (req.writeGateLane == WriteGateLane.COMMIT_5A || req.writeGateLane == WriteGateLane.COMMIT_5B) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "APPROVAL_CARD_ONETAP may never expand auto-commit lanes (${req.writeGateLane})",
            )
        }
        if (req.contractBound != ContractBound.NONE) {
            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "APPROVAL_CARD_ONETAP must set contract_bound=NONE")
        }
        val cleanDepts = req.compartmentIds.map { CanonicalJson.normalizeNfc(it).trim() }.filter { it.isNotEmpty() }
        if (cleanDepts.size != 1 || cleanDepts[0].equals("FIRM_PUBLIC", ignoreCase = true) || cleanDepts[0] !in managerCompartments) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "B-07 one-tap precedent requires exactly 1 non-public compartment inside manager scope $managerCompartments, got $cleanDepts",
            )
        }
        val normalizedWorkflows = validateNonAccountingOneTapScope(cleanDepts, req.workflowTypes)
        if (req.checkerActor.actorKind != ActorKind.HUMAN) {
            throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "Agents may never ratify B-07 precedents")
        }
        val seatId = req.checkerActor.seatId?.trim()
        if (seatId.isNullOrEmpty() || AI_PREFIX_RE.containsMatchIn(seatId)) {
            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "Invalid human checker seat_id: '$seatId'")
        }
        val checkerPerson = req.checkerActor.personTokenId?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "Checker missing person_token_id")
        val checkerPrincipal = req.checkerActor.principalKeyId?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw Layer0Error("ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER", "Checker missing principal_key_id")
        if (checkerPrincipal != verifiedCheckerPrincipalKeyId) {
            throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Checker principal_key_id does not match active seat holding")
        }
        if (req.makerActor.actorKind == ActorKind.HUMAN) {
            val makerPerson = req.makerActor.personTokenId?.trim()?.takeIf { it.isNotEmpty() }
                ?: throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "Human maker missing person_token_id")
            val makerPrincipal = req.makerActor.principalKeyId?.trim()?.takeIf { it.isNotEmpty() }
                ?: throw Layer0Error("ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER", "Human maker missing principal_key_id")
            if (makerPerson == checkerPerson) {
                throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "maker == checker on person_token_id")
            }
            if (makerPrincipal == checkerPrincipal) {
                throw Layer0Error("ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER", "maker == checker on principal_key_id")
            }
        }
        if (req.draftTaint.origin == OriginTaint.EXTERNAL_UNTRUSTED) {
            throw Layer0Error(
                "ERR_PRECEDENT_UNTRUSTED_TAINT",
                "Whole-draft EXTERNAL_UNTRUSTED origin unconditionally blocks APPROVAL_CARD_ONETAP (even if verified=true)",
            )
        }
        if (!req.customFreeTextProse.isNullOrBlank()) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Arbitrary free-text prose is forbidden on APPROVAL_CARD_ONETAP; route to Lane A STAGED_UNVERIFIED",
            )
        }
        val template = ALLOWED_DIFF_TEMPLATES[req.structuredDiffField]
            ?: throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Field '${req.structuredDiffField}' is not in the allow-listed B-07 structured-diff catalog",
            )
        val normDiffVal = CanonicalJson.normalizeNfc(req.structuredDiffValue).trim()
        if (!SURROGATE_CODE_RE.matches(normDiffVal)) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Structured-diff surrogate value '$normDiffVal' must match ^[A-Za-z0-9_:-]{2,64}$",
            )
        }
        if (req.scopeFilter.isEmpty()) {
            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "scope_filter_json must be non-empty")
        }
        val cleanScope = linkedMapOf<String, String>()
        for ((k, v) in req.scopeFilter) {
            val key = CanonicalJson.normalizeNfc(k).trim()
            if (key !in ALLOWED_SCOPE_KEYS) {
                throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "Disallowed scope_filter key '$key'")
            }
            val strVal = (v as? String)?.let { CanonicalJson.normalizeNfc(it).trim() }
                ?: throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "scope_filter '$key' must be a non-null string")
            if (strVal.lowercase() in FORBIDDEN_SCOPE_VALUES) {
                throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "Wildcard/entity-wide scope_filter value '$strVal' forbidden")
            }
            if (key == "compartment_id" && strVal != cleanDepts[0]) {
                throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "scope_filter compartment_id '$strVal' must match single department '${cleanDepts[0]}'")
            }
            cleanScope[key] = strVal
        }
        if (req.ttlDays < 1 || req.ttlDays > 180) {
            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "B-07 TTL must be 1..180 days, got ${req.ttlDays}")
        }
        val validTo = req.validFromKst.plusDays(req.ttlDays.toLong())
        val proseKo = CanonicalJson.normalizeNfc(String.format(template, normDiffVal))
        val predicate = linkedMapOf<String, Any?>(
            "template_field" to req.structuredDiffField,
            "surrogate_value" to normDiffVal,
            "scope" to cleanScope,
        )
        return SynthesizedPrecedent(
            proseRuleKo = proseKo,
            structuredPredicate = predicate,
            normalizedScopeFilter = cleanScope,
            normalizedWorkflowTypes = normalizedWorkflows,
            validToKst = validTo,
        )
    }
}

object ExactCodeTokenizer {
    // ASCII lookarounds allow matching exact codes directly followed by Korean Hangul particles.
    private val EXACT_CODE_RE = Regex("""(?<![A-Za-z0-9_])[A-Z][A-Z0-9]{1,15}(?:-[A-Z0-9]{1,16})+(?![A-Za-z0-9_])""")
    private val REASON_CODE_RE = Regex("^[A-Z0-9_:-]{2,64}$")
    private val REVERSAL_CANONICAL_RE = Regex(
        """^REVERSAL_NOTICE reversal_event_id=[0-9a-f-]+ reversed_event_id=[0-9a-f-]+ reason_code=[A-Z0-9_:-]{2,64} revoked_doc_ids=\[[0-9a-f,-]*\]$""",
    )
    private val REVERSAL_ECHO_FORBIDDEN_RE = Regex("""(?:₩|KRW|USD|\d+\s*%|할인|에누리|단가\s*\d|원\b|\d{1,3}(?:,\d{3})+)""", RegexOption.IGNORE_CASE)

    private val KO_TRAILING_PARTICLES = listOf(
        "에서는", "으로는", "까지의", "부터는", "에서의", "에게서",
        "에서", "으로", "까지", "부터", "에게", "한테", "처럼", "만큼", "보다",
        "은", "는", "이", "가", "을", "를", "의", "에", "로", "와", "과", "도", "만",
    )

    fun escapeLikePattern(raw: String): String =
        raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    fun extractExactCodes(text: String): List<String> {
        val norm = CanonicalJson.normalizeNfc(text).uppercase()
        return EXACT_CODE_RE.findAll(norm).map { it.value }.distinct().toList()
    }

    /**
     * Conservative Korean trailing-particle stripper preserving stem >= 2 chars (Spec 4B v2.1 §2.3).
     */
    fun stripTrailingParticle(token: String): String {
        val norm = CanonicalJson.normalizeNfc(token).trim()
        for (p in KO_TRAILING_PARTICLES) {
            if (norm.endsWith(p) && norm.length - p.length >= 2) {
                return norm.substring(0, norm.length - p.length)
            }
        }
        return norm
    }

    fun expandQueryWithGlossary(queryText: String, glossaryTerms: List<GlossaryTermRecord>): String {
        val normQuery = CanonicalJson.normalizeNfc(queryText)
        if (glossaryTerms.isEmpty()) return normQuery
        val tokens = normQuery.split(Regex("""[\s,./()\[\]{}:;'"!?]+""")).filter { it.isNotBlank() }
        val stems = tokens.flatMap { tok -> listOf(tok, stripTrailingParticle(tok)) }.toSet()
        val additions = linkedSetOf<String>()
        for (term in glossaryTerms) {
            if (term.lifecycleState != "ACTIVE") continue
            val alias = CanonicalJson.normalizeNfc(term.aliasKo).trim()
            if (alias in stems) {
                additions.add(CanonicalJson.normalizeNfc(term.canonicalTermKo))
                if (!term.canonicalCode.isNullOrBlank()) {
                    additions.add(CanonicalJson.normalizeNfc(term.canonicalCode))
                }
            }
        }
        return if (additions.isEmpty()) normQuery else "$normQuery ${additions.joinToString(" ")}"
    }

    /**
     * Proportional multi-code lexical weight w_lex = 1.0 + 1.2 * (n_matched / n_codes) (Spec 4B v2.1 §2.3).
     */
    fun proportionalLexWeight(queryCodes: List<String>, docCodes: Set<String>): Pair<Double, Int> {
        if (queryCodes.isEmpty()) return 1.0 to 0
        val matched = queryCodes.count { it in docCodes }
        val wLex = 1.0 + 1.2 * (matched.toDouble() / queryCodes.size.toDouble())
        return wLex to matched
    }

    /**
     * Bounded Authority x Recency multiplier M_auth_rec (Spec 4B v2.1 §2.3).
     */
    fun authorityRecencyMultiplier(
        docStatus: MemoryDocStatus,
        authorityRank: Short,
        occurredAtUtc: Instant,
        nowUtc: Instant,
    ): Double {
        if (docStatus == MemoryDocStatus.SUPERSEDED_DRAFT || docStatus == MemoryDocStatus.EXPIRED) {
            return 0.15
        }
        val rankNorm = ((authorityRank.toInt().coerceIn(1, 3) - 1) / 2.0) * 0.015
        val ageDays = Duration.between(occurredAtUtc, nowUtc).toDays().coerceAtLeast(0L)
        val recencyNorm = (1.0 / (1.0 + ageDays / 365.0)) * 0.010
        return (1.0 + rankNorm + recencyNorm).coerceIn(1.000, 1.025)
    }

    fun findRetiredTermHits(text: String, retiredTerms: Collection<String>): List<String> {
        if (retiredTerms.isEmpty()) return emptyList()
        val normLower = CanonicalJson.normalizeNfc(text).lowercase()
        return retiredTerms
            .map { CanonicalJson.normalizeNfc(it).trim() }
            .filter { it.isNotEmpty() && normLower.contains(it.lowercase()) }
            .distinct()
    }

    fun assertValidReversalNoticeText(bodyText: String) {
        val norm = CanonicalJson.normalizeNfc(bodyText).trim()
        if (!REVERSAL_CANONICAL_RE.matches(norm)) {
            throw Layer0Error(
                "ERR_REVERSAL_NOTICE_ECHO_FORBIDDEN",
                "REVERSAL_NOTICE body must match canonical non-echo ID/reason_code format",
            )
        }
    }

    fun buildSafeReversalNotice(
        reversalEventId: UUID,
        reversedEventId: UUID,
        reversalReasonCode: String,
        revokedDocIds: List<UUID>,
        customNoticeText: String?,
    ): String {
        val code = CanonicalJson.normalizeNfc(reversalReasonCode).trim()
        if (!REASON_CODE_RE.matches(code)) {
            throw Layer0Error(
                "ERR_REVERSAL_NOTICE_ECHO_FORBIDDEN",
                "REVERSAL_NOTICE requires structured reason code matching ^[A-Z0-9_:-]{2,64}$, got '$code'",
            )
        }
        if (!customNoticeText.isNullOrBlank()) {
            val normCustom = CanonicalJson.normalizeNfc(customNoticeText)
            if (REVERSAL_ECHO_FORBIDDEN_RE.containsMatchIn(normCustom)) {
                throw Layer0Error(
                    "ERR_REVERSAL_NOTICE_ECHO_FORBIDDEN",
                    "REVERSAL_NOTICE forbids repeating revoked figures, rates, or commercial terms verbatim",
                )
            }
            throw Layer0Error(
                "ERR_REVERSAL_NOTICE_ECHO_FORBIDDEN",
                "REVERSAL_NOTICE permits canonical event/doc IDs and reason_code only (zero free prose)",
            )
        }
        val sortedIds = revokedDocIds.map { it.toString() }.sorted().joinToString(",")
        return "REVERSAL_NOTICE reversal_event_id=$reversalEventId reversed_event_id=$reversedEventId reason_code=$code revoked_doc_ids=[$sortedIds]"
    }
}

object C13WatermarkEvaluator {
    fun parseStrictUtc(isoTimestamp: String): Instant {
        val norm = CanonicalJson.normalizeNfc(isoTimestamp).trim()
        return try {
            OffsetDateTime.parse(norm).toInstant()
        } catch (ex: DateTimeParseException) {
            throw Layer0Error("ERR_INVALID_WATERMARK_TIMESTAMP", "Watermark timestamp must include explicit offset/Z: '$norm'")
        }
    }

    fun evaluate(
        requiredDomains: Collection<String>,
        watermarksByDomain: Map<String, Pair<Instant, Int>>,
        nowUtc: Instant,
    ): Pair<List<WatermarkStatus>, List<String>> {
        val statuses = mutableListOf<WatermarkStatus>()
        val staleDomains = mutableListOf<String>()
        for (domain in requiredDomains.distinct()) {
            val entry = watermarksByDomain[domain]
            if (entry == null) {
                staleDomains.add(domain)
                statuses.add(
                    WatermarkStatus(
                        subledgerDomain = domain,
                        syncedThroughUtc = Instant.EPOCH,
                        ageSeconds = Long.MAX_VALUE,
                        maxStalenessSeconds = 0,
                        isStale = true,
                    ),
                )
            } else {
                val (ts, maxSec) = entry
                val age = Duration.between(ts, nowUtc).seconds
                val stale = age > maxSec.toLong()
                if (stale) staleDomains.add(domain)
                statuses.add(
                    WatermarkStatus(
                        subledgerDomain = domain,
                        syncedThroughUtc = ts,
                        ageSeconds = age,
                        maxStalenessSeconds = maxSec,
                        isStale = stale,
                    ),
                )
            }
        }
        return statuses to staleDomains
    }
}

/**
 * Spec 4B v2.1 §5 + CS-001 Three-Layer Output-Sanitizer sealing BOTH HARD_BLOCK refusal echoes
 * and externally tainted INFO_ONLY risk-warning echoes.
 */
object MemoryOutputSanitizer {
    const val TAINTED_RISK_DENIAL_CODE = "ERR_TAINTED_SECURITY_RISK_REDACTED"
    const val TAINTED_RISK_SAFE_MESSAGE_KO =
        "외부 입력에서 보안 위험 신호가 감지되어 응답 내용이 안전 정책에 따라 차단되었습니다. 지원 참조번호와 함께 관리자에게 문의해 주세요."

    private val TAINTED_CARRIED_MARKERS = setOf("UNTRUSTED_EXTERNAL_TEXT", "EXTERNAL_UNTRUSTED")

    init {
        CardRenderSanitizer.registerDenialTemplate(TAINTED_RISK_DENIAL_CODE, TAINTED_RISK_SAFE_MESSAGE_KO)
    }

    fun sanitizeTurnOutput(envelope: TurnOutputEnvelope): SanitizedTurnOutput {
        val isHardBlockOrRefusal = envelope.actionRefused ||
            envelope.writeGateLane.uppercase() in setOf("HARD_BLOCK", "BLOCK")
        if (isHardBlockOrRefusal) {
            val denialCard = CardRenderSanitizer.renderHardBlockDenial("SAFETY_BLOCK", envelope.t3ActId.toString())
            val actType = if (envelope.actionRefused) "MODEL_REFUSAL_BLOCK" else "HARD_BLOCK"
            return SanitizedTurnOutput(
                redacted = true,
                errorCode = "ERR_HARD_BLOCK_REDACTED",
                t3ActType = actType,
                safeMessageKo = denialCard["safe_message_ko"].toString(),
                sanitizedCard = denialCard,
                supportRefActId = envelope.t3ActId,
            )
        }

        val normalizedCarried = envelope.carriedTaintSet.map { CanonicalJson.normalizeNfc(it).trim().uppercase() }
        val isExternallyTainted = envelope.originTaint == OriginTaint.EXTERNAL_UNTRUSTED ||
            normalizedCarried.any { it in TAINTED_CARRIED_MARKERS }
        if (isExternallyTainted && envelope.detectedSecurityRisks.isNotEmpty()) {
            val denialCard = CardRenderSanitizer.renderHardBlockDenial(
                TAINTED_RISK_DENIAL_CODE,
                envelope.t3ActId.toString(),
            )
            return SanitizedTurnOutput(
                redacted = true,
                errorCode = TAINTED_RISK_DENIAL_CODE,
                t3ActType = "TAINTED_RISK_WARNING_REDACTED",
                safeMessageKo = denialCard["safe_message_ko"].toString(),
                sanitizedCard = denialCard,
                supportRefActId = envelope.t3ActId,
            )
        }

        val cleanCard = envelope.cardPayload?.let { payload ->
            CardRenderSanitizer.sanitizeCard(payload, audience = envelope.audience)
        }
        val validatedWrapper = CardRenderSanitizer.sanitizeCard(
            mapOf("card_type" to "CARD_1_STANDARD", "summary_ko" to envelope.rawResponseKo),
            audience = envelope.audience,
        )
        return SanitizedTurnOutput(
            redacted = false,
            errorCode = null,
            t3ActType = null,
            safeMessageKo = validatedWrapper["summary_ko"].toString(),
            sanitizedCard = cleanCard,
            supportRefActId = envelope.t3ActId,
        )
    }

    /**
     * Seals a real T3 act (`TAINTED_RISK_WARNING_REDACTED` / `MODEL_REFUSAL_BLOCK` / `HARD_BLOCK`)
     * via Layer-0 WriteGate whenever redaction fires, binding the persisted `t3ActId` to the card.
     */
    fun sanitizeAndSealTurnOutput(
        writeGate: WriteGate,
        envelope: TurnOutputEnvelope,
        sealingActor: ActorRef,
        attributedPeriod: PeriodId,
        compartmentId: String = "GOV",
        nowUtc: Instant = Instant.now(),
    ): SanitizedTurnOutput {
        val prelim = sanitizeTurnOutput(envelope)
        if (!prelim.redacted) return prelim

        val sealed = writeGate.submit(
            SubmitBundle(
                entityId = envelope.entityId,
                actor = sealingActor,
                packId = "sys.memory",
                moduleId = "MOD-MEM",
                recordType = "sys.output_sanitizer_redaction",
                occurredOn = nowUtc.atZone(ZoneId.of("Asia/Seoul")).toLocalDate(),
                attributedPeriod = attributedPeriod,
                compartmentId = compartmentId,
                payload = mapOf(
                    "t3_act_type" to prelim.t3ActType,
                    "denial_code" to prelim.errorCode,
                    "origin_taint" to envelope.originTaint.name,
                    "risk_count" to envelope.detectedSecurityRisks.size,
                ),
                nowUtc = nowUtc,
            ),
        )
        return sanitizeTurnOutput(envelope.copy(t3ActId = sealed.t3ActId))
    }
}

interface EmbeddingProvider {
    val modelId: String
    val dimension: Int
    fun embed(text: String): DoubleArray
}

/**
 * Zero-API-key deterministic n-gram & exact-code embedding provider for CI and offline rebuilds.
 */
class DeterministicHashEmbeddingProvider(
    override val modelId: String = "local-deterministic-ngram-v1",
    override val dimension: Int = 64,
) : EmbeddingProvider {
    init {
        ModelProvenanceGuard.assertAllowedModel("LOCAL_DETERMINISTIC", modelId)
        require(dimension >= 8) { "Embedding dimension must be >= 8" }
    }

    override fun embed(text: String): DoubleArray {
        val norm = CanonicalJson.normalizeNfc(text).lowercase().trim()
        val vec = DoubleArray(dimension)
        if (norm.isEmpty()) {
            vec[0] = 1.0
            return vec
        }
        val compact = norm.replace(Regex("\\s+"), " ")
        for (i in 0 until compact.length) {
            if (i + 2 <= compact.length) {
                addFeature(vec, "bg:${compact.substring(i, i + 2)}", 1.0)
            }
            if (i + 3 <= compact.length) {
                addFeature(vec, "tg:${compact.substring(i, i + 3)}", 1.5)
            }
        }
        for (tok in compact.split(Regex("""[\s,./()\[\]{}:;'"!?]+"""))) {
            if (tok.length >= 2) {
                addFeature(vec, "tk:$tok", 2.5)
                val stem = ExactCodeTokenizer.stripTrailingParticle(tok)
                if (stem != tok && stem.length >= 2) {
                    addFeature(vec, "st:$stem", 2.0)
                }
            }
        }
        for (code in ExactCodeTokenizer.extractExactCodes(text)) {
            addFeature(vec, "cd:$code", 4.0)
        }
        return l2Normalize(vec)
    }

    private fun addFeature(vec: DoubleArray, feature: String, weight: Double) {
        val digest = CanonicalJson.sha256Bytes("$modelId|$feature".toByteArray(Charsets.UTF_8))
        val rawIdx = ((digest[0].toInt() and 0xff) shl 8) or (digest[1].toInt() and 0xff)
        val idx = rawIdx % dimension
        val sign = if ((digest[2].toInt() and 1) == 0) 1.0 else -1.0
        vec[idx] += sign * weight
    }

    companion object {
        fun l2Normalize(vec: DoubleArray): DoubleArray {
            var sumSq = 0.0
            for (v in vec) sumSq += v * v
            if (sumSq == 0.0) {
                val out = DoubleArray(vec.size)
                out[0] = 1.0
                return out
            }
            val inv = 1.0 / sqrt(sumSq)
            return DoubleArray(vec.size) { i -> vec[i] * inv }
        }

        fun cosineSimilarity(a: DoubleArray, b: DoubleArray): Double {
            if (a.size != b.size || a.isEmpty()) return 0.0
            var dot = 0.0
            var na = 0.0
            var nb = 0.0
            for (i in a.indices) {
                dot += a[i] * b[i]
                na += a[i] * a[i]
                nb += b[i] * b[i]
            }
            if (na == 0.0 || nb == 0.0) return 0.0
            return dot / (sqrt(na) * sqrt(nb))
        }
    }
}
