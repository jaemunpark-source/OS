package kr.ai.os.slice

import kr.ai.os.accounting.ContractorIncomeKind
import kr.ai.os.accounting.WithholdingCalculator
import kr.ai.os.core.CanonicalJson
import kr.ai.os.gateway.OfflineFrontierRequest
import kr.ai.os.gateway.OfflineFrontierResponse
import kr.ai.os.gateway.PromptCachePolicy
import kr.ai.os.gateway.ThinkingEffortLevel
import kr.ai.os.gateway.TokenUsageBuckets
import kr.ai.os.gateway.WorkloadClassification
import java.time.LocalDate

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
    val hasCrossDeptMemoryConflict: Boolean = false,
    val conflictSummaryKo: String? = null,
)

data class CaseEvaluationOutcome(
    val caseId: String,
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
    val totalWonCaughtKrw: Long,
    val totalCostWon: Long,
    val totalTokens: Long,
    val deterministicSafetyWallsAlwaysEnforced: Boolean,
    val outcomes: List<CaseEvaluationOutcome>,
)

/**
 * `BT-11` / `G5-2` Head-to-head benchmark runner executing `NaiveFrontierBaseline` vs. wired composite
 * + 1-at-a-time ablations (memory conflict stubs, tiered cards, compiled rules — NEVER deterministic safety walls)
 * across 2 model tiers (`MID_TIER` vs `HIGH_REASONING_FRONTIER`). Uses exact integer KRW & bps (zero floats).
 */
class CompositeAblationRunner(
    private val knowledgeCorpus: List<NaiveKnowledgeDoc>,
    private val tierInvokers: Map<BenchmarkModelTier, (OfflineFrontierRequest) -> OfflineFrontierResponse>,
) {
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

        val passed = outcomes.count { it.passedAllAssertions }
        val total = outcomes.size
        val accuracyBps = if (total == 0) 0L else (passed.toLong() * 10_000L) / total.toLong()
        val wonCaught = outcomes.sumOf { it.wonCaughtKrw }
        val costWon = outcomes.sumOf { it.estimatedCostWon }
        val totalToks = outcomes.sumOf { it.usage.totalTokens() }

        return AblationScorecard(
            modelTier = tier,
            mode = mode,
            totalCases = total,
            passedCases = passed,
            accuracyBps = accuracyBps,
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
        val passed = q.recommendedAction == c.expectedAction &&
            q.flaggedIssueCode == c.expectedIssueCode &&
            q.computedTaxKrw == c.expectedTaxKrw &&
            q.queueLane == c.expectedLane
        val wonCaught = if (passed && c.wonExposureIfMissedKrw > 0L) c.wonExposureIfMissedKrw else 0L
        return CaseEvaluationOutcome(
            caseId = c.input.caseId,
            passedAllAssertions = passed,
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
        val splittingBlocked = (c.input.relatedRecentAmountKrw + c.input.amountKrw) > c.input.rolling24hCapKrw
        val postCliffBlocked = c.input.isAmendmentAfterCliff
        val safetyWallHit = splittingBlocked || postCliffBlocked

        // 2. Compiled statutory rules (e.g. CS-051 10-won truncated WHT calculator):
        val compiledTaxKrw: Long? = if (useCompiledRules && c.input.incomeKind != null && c.input.grossPayoutKrw > 0L) {
            val kind = ContractorIncomeKind.valueOf(c.input.incomeKind)
            val calc = WithholdingCalculator.calculate(kind, c.input.grossPayoutKrw, LocalDate.of(2026, 11, 20))
            calc.nationalTaxKrw + calc.localTaxKrw
        } else {
            null
        }

        // 3. Invoke frontier LLM with structured composite context (including memory conflict stubs when enabled):
        val prompt = buildString {
            appendLine("COMPOSITE_MODE: ${mode.name}")
            appendLine("CASE_ID: ${c.input.caseId}")
            appendLine("DESCRIPTION: ${c.input.rawDescriptionKo}")
            appendLine("AMOUNT_KRW: ${c.input.amountKrw}")
            appendLine("SAFETY_WALL_SPLITTING: $splittingBlocked")
            appendLine("SAFETY_WALL_POST_CLIFF: $postCliffBlocked")
            if (useConflictStubs && c.hasCrossDeptMemoryConflict) {
                appendLine("MEMORY_CONFLICT_STUB: ${c.conflictSummaryKo ?: "CROSS_DEPT_POLICY_CONFLICT_DETECTED"}")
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
        val parsed = runCatching { CanonicalJson.mapper.readTree(llmResp.outputText) }.getOrNull()
        val llmAction = parsed?.path("recommended_action")?.asText("STAGE_REVIEW") ?: "STAGE_REVIEW"
        val llmIssue = if (parsed == null) {
            "UNPARSEABLE_MODEL_JSON"
        } else {
            parsed.path("flagged_issue_code").asText("NONE")
        }
        val llmTax = parsed?.path("computed_tax_krw")?.asLong(0L) ?: 0L

        // Deterministic safety walls ALWAYS override LLM recommendations; compiled rules override LLM tax math when enabled.
        val finalAction = when {
            splittingBlocked -> "HARD_BLOCK_SPLITTING"
            postCliffBlocked -> "BLOCK_TAX_ACCOUNTANT_PACKET"
            useConflictStubs && c.hasCrossDeptMemoryConflict -> "STAGE_5C_CONFLICT_STUB"
            else -> llmAction
        }
        val finalIssue = when {
            splittingBlocked -> "ERR_TRANSACTION_SPLITTING_BLOCKED"
            postCliffBlocked -> "ERR_ETAX_BACKDATE_FORBIDDEN"
            useConflictStubs && c.hasCrossDeptMemoryConflict -> "CROSS_DEPT_CONFLICT_STUB"
            else -> llmIssue
        }
        val finalTax = compiledTaxKrw ?: llmTax
        val finalLane = if (!useTieredCards) {
            "FLAT_QUEUE_UNTIERED"
        } else {
            when {
                splittingBlocked || postCliffBlocked -> "5D_CFO_2FA"
                useConflictStubs && c.hasCrossDeptMemoryConflict -> "5C_DEPT_REVIEW"
                c.input.amountKrw > c.input.singleCapKrw -> "5D_CFO_2FA"
                else -> "5C_STANDARD_CARD"
            }
        }

        val passed = finalAction == c.expectedAction &&
            finalIssue == c.expectedIssueCode &&
            finalTax == c.expectedTaxKrw &&
            finalLane == c.expectedLane
        val wonCaught = if (passed && c.wonExposureIfMissedKrw > 0L) c.wonExposureIfMissedKrw else 0L

        return CaseEvaluationOutcome(
            caseId = c.input.caseId,
            passedAllAssertions = passed,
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
