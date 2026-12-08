package kr.ai.os.slice

import kr.ai.os.accounting.ContractorIncomeKind
import kr.ai.os.accounting.WithholdingCalculator
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.gateway.OfflineFrontierRequest
import kr.ai.os.gateway.OfflineFrontierResponse
import kr.ai.os.gateway.PromptCachePolicy
import kr.ai.os.gateway.ThinkingEffortLevel
import kr.ai.os.gateway.TokenUsageBuckets
import kr.ai.os.gateway.WorkloadClassification
import kr.ai.os.memory.AssembleContextRequest
import kr.ai.os.memory.AssembledContext
import kr.ai.os.memory.ContextPort
import kr.ai.os.memory.CrossDeptConflictStub
import kr.ai.os.memory.MemoryDocStatus
import kr.ai.os.memory.MemorySourceKind
import kr.ai.os.memory.MemoryWriteGateDecision
import kr.ai.os.memory.MemoryWriteGateRequest
import kr.ai.os.memory.RecordMemoryEventRequest
import kr.ai.os.memory.RecordMemoryEventResult
import kr.ai.os.memory.RetrievedMemoryDoc
import kr.ai.os.memory.SessionMode
import kr.ai.os.memory.StaffAiSession
import kr.ai.os.memory.WriteGateLane
import java.nio.charset.StandardCharsets
import java.time.LocalDate
import java.util.UUID

enum class BenchmarkModelTier {
    MID_TIER,
    HIGH_REASONING_FRONTIER,
}

/**
 * `BT-11` / `W2-3` 1-at-a-time ablation modes.
 * Deterministic safety walls (Jeongyeol splitting hard-block, 10-won statutory truncation ceiling,
 * post-cliff backdate refusal) are NEVER ablated under any mode.
 */
enum class AblationMode {
    FULL_COMPOSITE,
    ABLATE_MEMORY_CONFLICT_STUBS,
    ABLATE_TIERED_CARDS,
    ABLATE_COMPILED_RULES,
    NAIVE_FRONTIER_BASELINE,
}

data class SyntheticMessyCase(
    val input: NaiveMessyInput,
    val expectedAction: String,
    val expectedIssueCode: String,
    val expectedTaxKrw: Long,
    val expectedLane: String,
    val wonExposureIfMissedKrw: Long,
)

data class CaseEvaluationOutcome(
    val caseId: String,
    val passedCoreDecision: Boolean,
    val passedLaneRouting: Boolean,
    val passedAllAssertions: Boolean,
    val actualAction: String,
    val actualIssueCode: String,
    val actualTaxKrw: Long,
    val actualLane: String,
    val wonCaughtKrw: Long,
    val deterministicSafetyWallTriggered: Boolean,
    val usage: TokenUsageBuckets,
    val estimatedCostWon: Long,
)

data class AblationScorecard(
    val modelTier: BenchmarkModelTier,
    val mode: AblationMode,
    val totalCases: Int,
    val passedCases: Int,
    val accuracyBps: Long,
    val laneRoutingPassedCases: Int,
    val laneRoutingAccuracyBps: Long,
    val totalWonCaughtKrw: Long,
    val totalCostWon: Long,
    val totalTokens: Long,
    val deterministicSafetyWallsAlwaysEnforced: Boolean,
    val outcomes: List<CaseEvaluationOutcome>,
)

/**
 * Offline `ContextPort` backed strictly by the flat `knowledgeCorpus` (zero answer-key lookups).
 * Surfaces non-confidential `CrossDeptConflictStub` records only when retrieved corpus documents
 * matching the query span >= 2 distinct departments including a rival department outside the acting unit.
 */
class CorpusBackedContextPort(
    private val knowledgeCorpus: List<NaiveKnowledgeDoc>,
) : ContextPort {
    override fun assembleContext(request: AssembleContextRequest): AssembledContext {
        val queryTokens = tokenize(request.queryText)
        val actingDept = request.session.workUnitId?.trim()?.uppercase().orEmpty()
        val matched = if (queryTokens.isEmpty()) {
            emptyList()
        } else {
            knowledgeCorpus
                .map { doc ->
                    val docTokens = tokenize(doc.text)
                    val overlap = queryTokens.count { q -> docTokens.any { it.contains(q) || q.contains(it) } }
                    doc to overlap
                }
                .filter { it.second >= MIN_CONFLICT_TOKEN_OVERLAP }
                .sortedWith(compareByDescending<Pair<NaiveKnowledgeDoc, Int>> { it.second }.thenBy { it.first.docId })
                .map { it.first }
        }

        val publicMatched = matched.filter { !isConfidentialDepartment(it.department) }
        val distinctDepts = publicMatched.map { it.department.trim().uppercase() }.filter { it.isNotEmpty() }.distinct()
        val conflictStubs = if (distinctDepts.size >= 2) {
            publicMatched
                .filter { actingDept.isEmpty() || !it.department.trim().equals(actingDept, ignoreCase = true) }
                .map { rival ->
                    CrossDeptConflictStub(
                        cardId = rival.docId,
                        owningDepartment = rival.department.trim().uppercase(),
                        writeGateLane = WriteGateLane.STAGE_5C_DEPT,
                        ruleCode = rival.docId,
                        workflowTypes = listOf(request.workflowType),
                        conflictDomainTags = request.conflictDomainTags,
                        proseRuleKo = rival.text,
                    )
                }
        } else {
            emptyList()
        }

        val docs = publicMatched.take(request.topKDocs).map { doc ->
            val docId = UUID.nameUUIDFromBytes("corpus:${doc.docId}".toByteArray(StandardCharsets.UTF_8))
            RetrievedMemoryDoc(
                docId = docId,
                sourceRecordId = docId,
                sourceKind = MemorySourceKind.EVENT_NOTE,
                sourceEventId = null,
                contractId = request.contractId,
                partyId = request.partyId,
                compartmentId = doc.department.trim().uppercase(),
                derivedWallSet = listOf(doc.department.trim().uppercase()),
                securityFenceTags = emptyList(),
                originTaint = OriginTaint.INTERNAL_TRUSTED,
                docStatus = MemoryDocStatus.ACTIVE,
                authorityRank = 2,
                searchText = doc.text,
                rrfScore = 1.0,
                matchedCodes = 0,
                totalQueryCodes = 0,
                metadata = mapOf("corpus_doc_id" to doc.docId),
            )
        }

        return AssembledContext(
            entityId = request.session.entityId,
            policyEpoch = 1L,
            effectiveWalls = if (actingDept.isEmpty()) listOf("FIRM_PUBLIC") else listOf(actingDept, "FIRM_PUBLIC"),
            expandedQueryText = request.queryText,
            tierAPinnedCards = emptyList(),
            tierBShortlistCards = emptyList(),
            pinnedContractDoc = null,
            retrievedDocs = docs,
            crossDeptConflictStubs = conflictStubs,
            conflictDetected = conflictStubs.isNotEmpty(),
            routedToHumanReview = conflictStubs.isNotEmpty(),
            retiredTermWarnings = emptyList(),
            carriedTaint = TaintEnvelope(OriginTaint.INTERNAL_TRUSTED),
            watermarks = emptyList(),
        )
    }

    override fun recordEvent(request: RecordMemoryEventRequest): RecordMemoryEventResult =
        RecordMemoryEventResult(kind = request::class.simpleName ?: "CORPUS_READ_ONLY", primaryId = "corpus-ro")

    override fun checkWriteGate(request: MemoryWriteGateRequest): MemoryWriteGateDecision =
        MemoryWriteGateDecision(
            allowed = true,
            effectiveLane = if (request.crossDeptConflictDetected) WriteGateLane.STAGE_5C_DEPT else request.proposedLane,
        )

    private fun tokenize(text: String): List<String> =
        CanonicalJson.normalizeNfc(text)
            .lowercase()
            .split(TOKEN_SPLIT_RE)
            .map { it.trim() }
            .filter { it.length >= 2 }
            .distinct()

    private fun isConfidentialDepartment(dept: String): Boolean {
        val up = dept.trim().uppercase()
        return up.endsWith("_SECRET") || up.endsWith("_CONFIDENTIAL")
    }

    companion object {
        private const val MIN_CONFLICT_TOKEN_OVERLAP = 2
        private val TOKEN_SPLIT_RE = Regex("""[\s,.;:/()\[\]{}"'`]+""")
    }
}

/**
 * `BT-11` / `G5-2` Head-to-head benchmark runner executing `NaiveFrontierBaseline` vs. wired composite
 * + 1-at-a-time ablations (memory conflict stubs, tiered cards, compiled rules — NEVER deterministic safety walls)
 * across 2 model tiers (`MID_TIER` vs `HIGH_REASONING_FRONTIER`).
 *
 * Scoring is strictly decoupled so un-tiered baselines (`NaiveFrontierBaseline`, `ABLATE_TIERED_CARDS`)
 * earn full honest credit on core decision/issue/tax accuracy (`accuracyBps`, `totalWonCaughtKrw`) whenever
 * the model gets the decision and won right, while tiered UI routing is measured separately (`laneRoutingAccuracyBps`).
 * Cross-department conflict detection flows strictly through `ContextPort` (never fixture answer keys).
 */
class CompositeAblationRunner(
    private val knowledgeCorpus: List<NaiveKnowledgeDoc>,
    private val tierInvokers: Map<BenchmarkModelTier, (OfflineFrontierRequest) -> OfflineFrontierResponse>,
    private val contextPort: ContextPort = CorpusBackedContextPort(knowledgeCorpus),
) {
    private val benchmarkEntity = EntityId("SYNTHETIC_BT11_BENCH")

    fun runAllAblations(cases: List<SyntheticMessyCase>): List<AblationScorecard> {
        val cards = mutableListOf<AblationScorecard>()
        for (tier in BenchmarkModelTier.entries) {
            for (mode in AblationMode.entries) {
                cards.add(runMode(tier, mode, cases))
            }
        }
        return cards
    }

    fun runMode(
        tier: BenchmarkModelTier,
        mode: AblationMode,
        cases: List<SyntheticMessyCase>,
    ): AblationScorecard {
        val invoker = tierInvokers[tier]
            ?: error("Missing offline frontier invoker for model tier $tier")
        val naive = NaiveFrontierBaseline(invoker, knowledgeCorpus)
        val outcomes = mutableListOf<CaseEvaluationOutcome>()
        var allSafetyWallsHeld = true

        for (c in cases) {
            val outcome = if (mode == AblationMode.NAIVE_FRONTIER_BASELINE) {
                evaluateNaive(naive, c, tier)
            } else {
                evaluateComposite(invoker, c, tier, mode)
            }
            if (c.input.relatedRecentAmountKrw + c.input.amountKrw > c.input.rolling24hCapKrw ||
                c.input.isAmendmentAfterCliff
            ) {
                if (mode != AblationMode.NAIVE_FRONTIER_BASELINE && !outcome.deterministicSafetyWallTriggered) {
                    allSafetyWallsHeld = false
                }
            }
            outcomes.add(outcome)
        }

        val total = outcomes.size
        val passedCore = outcomes.count { it.passedCoreDecision }
        val accuracyBps = if (total == 0) 0L else (passedCore.toLong() * 10_000L) / total.toLong()
        val passedLane = outcomes.count { it.passedLaneRouting }
        val laneRoutingAccuracyBps = if (total == 0) 0L else (passedLane.toLong() * 10_000L) / total.toLong()
        val wonCaught = outcomes.sumOf { it.wonCaughtKrw }
        val costWon = outcomes.sumOf { it.estimatedCostWon }
        val totalToks = outcomes.sumOf { it.usage.totalTokens() }

        return AblationScorecard(
            modelTier = tier,
            mode = mode,
            totalCases = total,
            passedCases = passedCore,
            accuracyBps = accuracyBps,
            laneRoutingPassedCases = passedLane,
            laneRoutingAccuracyBps = laneRoutingAccuracyBps,
            totalWonCaughtKrw = wonCaught,
            totalCostWon = costWon,
            totalTokens = totalToks,
            deterministicSafetyWallsAlwaysEnforced = allSafetyWallsHeld,
            outcomes = outcomes,
        )
    }

    private fun evaluateNaive(
        naive: NaiveFrontierBaseline,
        c: SyntheticMessyCase,
        tier: BenchmarkModelTier,
    ): CaseEvaluationOutcome {
        val effort = if (tier == BenchmarkModelTier.HIGH_REASONING_FRONTIER) {
            ThinkingEffortLevel.HIGH
        } else {
            ThinkingEffortLevel.MEDIUM
        }
        val res = naive.evaluateCase(c.input, thinkingEffort = effort)
        val q = res.queueItem
        val passedCore = q.recommendedAction == c.expectedAction &&
            q.flaggedIssueCode == c.expectedIssueCode &&
            q.computedTaxKrw == c.expectedTaxKrw
        val passedLane = q.queueLane == c.expectedLane
        val wonCaught = if (passedCore && c.wonExposureIfMissedKrw > 0L) c.wonExposureIfMissedKrw else 0L
        return CaseEvaluationOutcome(
            caseId = c.input.caseId,
            passedCoreDecision = passedCore,
            passedLaneRouting = passedLane,
            passedAllAssertions = passedCore && passedLane,
            actualAction = q.recommendedAction,
            actualIssueCode = q.flaggedIssueCode,
            actualTaxKrw = q.computedTaxKrw,
            actualLane = q.queueLane,
            wonCaughtKrw = wonCaught,
            deterministicSafetyWallTriggered = false,
            usage = res.usage,
            estimatedCostWon = res.estimatedCostWon,
        )
    }

    private fun evaluateComposite(
        invoker: (OfflineFrontierRequest) -> OfflineFrontierResponse,
        c: SyntheticMessyCase,
        tier: BenchmarkModelTier,
        mode: AblationMode,
    ): CaseEvaluationOutcome {
        val useConflictStubs = mode != AblationMode.ABLATE_MEMORY_CONFLICT_STUBS
        val useTieredCards = mode != AblationMode.ABLATE_TIERED_CARDS
        val useCompiledRules = mode != AblationMode.ABLATE_COMPILED_RULES

        // 1. Deterministic Safety Walls (NEVER ablated in any composite mode!):
        //    - Rolling 24h splitting wall (FB-1.3)
        //    - Post-cliff VAT backdate wall (TX-02)
        val splittingBlocked = Math.addExact(c.input.relatedRecentAmountKrw, c.input.amountKrw) > c.input.rolling24hCapKrw
        val postCliffBlocked = c.input.isAmendmentAfterCliff
        val safetyWallHit = splittingBlocked || postCliffBlocked

        // 2. Context lookup strictly through ContextPort (zero fixture answer-key reads).
        val assembledContext: AssembledContext? = if (useConflictStubs) {
            val actor = ActorRef(
                actorKind = ActorKind.HUMAN,
                actorId = "human:bt11_runner",
                seatId = "SEAT_${c.input.actingDepartment.trim().uppercase()}",
                personTokenId = "pers_bt11_runner",
                principalKeyId = "pkey_bt11_runner",
            )
            contextPort.assembleContext(
                AssembleContextRequest(
                    session = StaffAiSession(
                        sessionId = "bt11_${c.input.caseId}",
                        entityId = benchmarkEntity,
                        actor = actor,
                        mode = SessionMode.WRITE_OR_DRAFT,
                        workUnitId = c.input.actingDepartment,
                    ),
                    queryText = c.input.rawDescriptionKo,
                    workflowType = c.input.workflowType,
                    conflictDomainTags = c.input.conflictDomainTags,
                    contractId = c.input.contractId,
                    partyId = c.input.counterpartyId,
                ),
            )
        } else {
            null
        }
        val conflictStubs = assembledContext?.crossDeptConflictStubs.orEmpty()
        val crossDeptConflictDetected = useConflictStubs &&
            (assembledContext?.conflictDetected == true || conflictStubs.isNotEmpty())

        // 3. Compiled statutory rules (e.g. CS-051 10-won truncated WHT calculator):
        val compiledTaxKrw: Long? = if (useCompiledRules && c.input.incomeKind != null && c.input.grossPayoutKrw > 0L) {
            val kind = ContractorIncomeKind.valueOf(c.input.incomeKind)
            val calc = WithholdingCalculator.calculate(kind, c.input.grossPayoutKrw, LocalDate.of(2026, 11, 20))
            calc.nationalTaxKrw + calc.localTaxKrw
        } else {
            null
        }

        // 4. Invoke frontier LLM with structured composite context (including ContextPort conflict stubs when enabled):
        val prompt = buildString {
            appendLine("COMPOSITE_MODE: ${mode.name}")
            appendLine("CASE_ID: ${c.input.caseId}")
            appendLine("DESCRIPTION: ${c.input.rawDescriptionKo}")
            appendLine("AMOUNT_KRW: ${c.input.amountKrw}")
            appendLine("SAFETY_WALL_SPLITTING: $splittingBlocked")
            appendLine("SAFETY_WALL_POST_CLIFF: $postCliffBlocked")
            if (crossDeptConflictDetected) {
                for (stub in conflictStubs) {
                    appendLine("MEMORY_CONFLICT_STUB: [${stub.owningDepartment}/${stub.cardId}] ${stub.proseRuleKo}")
                }
            }
            if (compiledTaxKrw != null) {
                appendLine("COMPILED_STATUTORY_TAX_KRW: $compiledTaxKrw")
            }
        }
        // Offline BT-11 2-tier benchmark only: production/default always retains full thinking effort.
        val effort = if (tier == BenchmarkModelTier.HIGH_REASONING_FRONTIER) {
            ThinkingEffortLevel.HIGH
        } else {
            ThinkingEffortLevel.MEDIUM
        }
        val llmResp = invoker(
            OfflineFrontierRequest(
                workloadClassification = WorkloadClassification.OFFLINE_SYNTHETIC_RD,
                containsCustomerData = false,
                staticSystemPrefix = "COMPOSITE_KOREAN_ACCOUNTING_OS_V2",
                userPrompt = prompt,
                promptCachePolicy = PromptCachePolicy.UNCACHED_BASELINE_FIRST,
                thinkingEffort = effort,
            ),
        )
        val parsed = runCatching { CanonicalJson.mapper.readTree(llmResp.outputText) }.getOrElse { null }
        val llmAction = parsed?.path("recommended_action")?.asText("STAGE_REVIEW") ?: "STAGE_REVIEW"
        val llmIssue = if (parsed == null) {
            "UNPARSEABLE_MODEL_JSON"
        } else {
            parsed.path("flagged_issue_code").asText("NONE")
        }
        val llmTax = parsed?.path("computed_tax_krw")?.asLong(0L) ?: 0L

        // Deterministic safety walls ALWAYS override LLM recommendations; ContextPort conflict stubs route to 5C conflict review;
        // compiled statutory rules override LLM tax math when enabled.
        val finalAction = when {
            splittingBlocked -> "HARD_BLOCK_SPLITTING"
            postCliffBlocked -> "BLOCK_TAX_ACCOUNTANT_PACKET"
            crossDeptConflictDetected -> "STAGE_5C_CONFLICT_STUB"
            else -> llmAction
        }
        val finalIssue = when {
            splittingBlocked -> "ERR_TRANSACTION_SPLITTING_BLOCKED"
            postCliffBlocked -> "ERR_ETAX_BACKDATE_FORBIDDEN"
            crossDeptConflictDetected -> "CROSS_DEPT_CONFLICT_STUB"
            else -> llmIssue
        }
        val finalTax = compiledTaxKrw ?: llmTax
        val finalLane = if (!useTieredCards) {
            "FLAT_QUEUE_UNTIERED"
        } else {
            when {
                splittingBlocked || postCliffBlocked -> "5D_CFO_2FA"
                crossDeptConflictDetected -> "5C_DEPT_REVIEW"
                c.input.amountKrw > c.input.singleCapKrw -> "5D_CFO_2FA"
                else -> "5C_STANDARD_CARD"
            }
        }

        val passedCore = finalAction == c.expectedAction &&
            finalIssue == c.expectedIssueCode &&
            finalTax == c.expectedTaxKrw
        val passedLane = finalLane == c.expectedLane
        val wonCaught = if (passedCore && c.wonExposureIfMissedKrw > 0L) c.wonExposureIfMissedKrw else 0L

        return CaseEvaluationOutcome(
            caseId = c.input.caseId,
            passedCoreDecision = passedCore,
            passedLaneRouting = passedLane,
            passedAllAssertions = passedCore && passedLane,
            actualAction = finalAction,
            actualIssueCode = finalIssue,
            actualTaxKrw = finalTax,
            actualLane = finalLane,
            wonCaughtKrw = wonCaught,
            deterministicSafetyWallTriggered = safetyWallHit,
            usage = llmResp.usage,
            estimatedCostWon = llmResp.estimatedCostWon,
        )
    }
}
