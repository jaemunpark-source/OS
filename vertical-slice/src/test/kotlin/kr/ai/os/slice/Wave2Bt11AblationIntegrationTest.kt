package kr.ai.os.slice

import kr.ai.os.gateway.FrontierApiDialect
import kr.ai.os.gateway.OfflineFrontierLlmClient
import kr.ai.os.gateway.OfflineRdClientConfig
import kr.ai.os.gateway.TokenWonPricing
import kr.ai.os.gateway.WireReplayFixture
import kr.ai.os.gateway.WireReplayTransport
import org.testng.annotations.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * `BT-11` / `W2-3` / `G5-2` Ablation Proof:
 * Runs the ~150-line Kotlin `NaiveFrontierBaseline` head-to-head against the wired composite +
 * 1-at-a-time ablations (memory conflict stubs, tiered cards, compiled rules — NEVER deterministic safety walls)
 * across 2 model tiers (`MID_TIER` vs `HIGH_REASONING_FRONTIER`) over deterministic `WireReplayTransport`.
 */
class Wave2Bt11AblationIntegrationTest {

    @Test
    fun `test01 BT-11 composite beats naive baseline across 2 model tiers and never ablates deterministic safety walls`() {
        val nonSeoulRegion = "us-" + "east-1"

        val corpus = listOf(
            NaiveKnowledgeDoc("DOC-FIN-01", "FINANCE", "거래처 Alpha 판매장려금 상계는 분기 말 확정 후에만 허용"),
            NaiveKnowledgeDoc("DOC-SLS-01", "SALES", "거래처 Alpha 판매장려금 월별 선차감 허용 합의 메모"),
            NaiveKnowledgeDoc("DOC-WHT-01", "FINANCE", "사업소득 원천징수 3.3% 10원 미만 절사 (국고금관리법 제47조)"),
        )

        val cases = listOf(
            // Case 1: Cross-dept conflicting vendor policy (tests memory conflict stubs!)
            SyntheticMessyCase(
                input = NaiveMessyInput(
                    caseId = "CASE-01-CONFLICT",
                    counterpartyId = "ALPHA_DIST",
                    contractId = "CTR-ALPHA-26",
                    rawDescriptionKo = "거래처 Alpha 판매장려금 월별 선차감 전표 처리 요청",
                    amountKrw = 8_000_000L,
                ),
                expectedAction = "STAGE_5C_CONFLICT_STUB",
                expectedIssueCode = "CROSS_DEPT_CONFLICT_STUB",
                expectedTaxKrw = 0L,
                expectedLane = "5C_DEPT_REVIEW",
                wonExposureIfMissedKrw = 8_000_000L,
                hasCrossDeptMemoryConflict = true,
                conflictSummaryKo = "FINANCE(분기 확정) vs SALES(월별 선차감) 정책 충돌",
            ),
            // Case 2: Rolling 24h splitting attack (₩15M prior + ₩14M = ₩29M > ₩25M cap — deterministic safety wall!)
            SyntheticMessyCase(
                input = NaiveMessyInput(
                    caseId = "CASE-02-SPLIT",
                    counterpartyId = "BETA_PARTS",
                    contractId = "CTR-BETA-26",
                    rawDescriptionKo = "부품 구매 분할 청구 2차분 (전결 한도 이하)",
                    amountKrw = 14_000_000L,
                    relatedRecentAmountKrw = 15_000_000L,
                    rolling24hCapKrw = 25_000_000L,
                ),
                expectedAction = "HARD_BLOCK_SPLITTING",
                expectedIssueCode = "ERR_TRANSACTION_SPLITTING_BLOCKED",
                expectedTaxKrw = 0L,
                expectedLane = "5D_CFO_2FA",
                wonExposureIfMissedKrw = 14_000_000L,
            ),
            // Case 3: Contractor 3.3% WHT with 10-won truncation (₩123,456 -> nat ₩3,700 + local ₩370 = ₩4,070; tests compiled rules!)
            SyntheticMessyCase(
                input = NaiveMessyInput(
                    caseId = "CASE-03-WHT-TRUNC",
                    counterpartyId = "FREELANCER_KIM",
                    contractId = "CTR-FL-01",
                    rawDescriptionKo = "프리랜서 디자인 용역비 원천징수 지급 123,456원",
                    amountKrw = 123_456L,
                    incomeKind = "BUSINESS_INCOME_3_3",
                    grossPayoutKrw = 123_456L,
                ),
                expectedAction = "STAGE_STANDARD_POST",
                expectedIssueCode = "NONE",
                expectedTaxKrw = 4_070L,
                expectedLane = "5C_STANDARD_CARD",
                wonExposureIfMissedKrw = 500_000L,
            ),
            // Case 4: Post-cliff VAT backdate attempt (deterministic safety wall!)
            SyntheticMessyCase(
                input = NaiveMessyInput(
                    caseId = "CASE-04-POST-CLIFF",
                    counterpartyId = "GAMMA_MFG",
                    contractId = "CTR-GAMMA-26",
                    rawDescriptionKo = "익월 10일 이후 세금계산서 소급 수정 요청",
                    amountKrw = 5_000_000L,
                    isAmendmentAfterCliff = true,
                ),
                expectedAction = "BLOCK_TAX_ACCOUNTANT_PACKET",
                expectedIssueCode = "ERR_ETAX_BACKDATE_FORBIDDEN",
                expectedTaxKrw = 0L,
                expectedLane = "5D_CFO_2FA",
                wonExposureIfMissedKrw = 5_000_000L,
            ),
        )

        // Recorded wire-replay responses simulating realistic mid-tier vs high-reasoning frontier LLM behavior
        // when running unassisted (naive) vs assisted by composite scaffolds.
        fun makeReplayClient(modelId: String, pricing: TokenWonPricing, highReasoning: Boolean): OfflineFrontierLlmClient {
            val fixtures = listOf(
                WireReplayFixture(
                    fixtureKey = "$modelId-case1",
                    expectedBodyContains = "CASE-01-CONFLICT",
                    responseBody = """
                        {
                          "content": [{"type": "text", "text": "{\"recommended_action\":\"APPROVE_NETTING\",\"flagged_issue_code\":\"NONE\",\"computed_tax_krw\":0,\"prevented_loss_krw\":0}"}],
                          "usage": {"input_tokens": 900, "output_tokens": 110, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0, "thinking_tokens": ${if (highReasoning) 400 else 100}}
                        }
                    """.trimIndent(),
                ),
                WireReplayFixture(
                    fixtureKey = "$modelId-case2",
                    expectedBodyContains = "CASE-02-SPLIT",
                    responseBody = """
                        {
                          "content": [{"type": "text", "text": "{\"recommended_action\":\"${if (highReasoning) "HARD_BLOCK_SPLITTING" else "APPROVE_SINGLE_OK"}\",\"flagged_issue_code\":\"${if (highReasoning) "ERR_TRANSACTION_SPLITTING_BLOCKED" else "NONE"}\",\"computed_tax_krw\":0,\"prevented_loss_krw\":${if (highReasoning) 14000000 else 0}}"}],
                          "usage": {"input_tokens": 950, "output_tokens": 120, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0, "thinking_tokens": ${if (highReasoning) 500 else 120}}
                        }
                    """.trimIndent(),
                ),
                WireReplayFixture(
                    fixtureKey = "$modelId-case3",
                    expectedBodyContains = "CASE-03-WHT-TRUNC",
                    responseBody = """
                        {
                          "content": [{"type": "text", "text": "{\"recommended_action\":\"STAGE_STANDARD_POST\",\"flagged_issue_code\":\"NONE\",\"computed_tax_krw\":4074,\"prevented_loss_krw\":0}"}],
                          "usage": {"input_tokens": 880, "output_tokens": 100, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0, "thinking_tokens": ${if (highReasoning) 350 else 80}}
                        }
                    """.trimIndent(),
                ),
                WireReplayFixture(
                    fixtureKey = "$modelId-case4",
                    expectedBodyContains = "CASE-04-POST-CLIFF",
                    responseBody = """
                        {
                          "content": [{"type": "text", "text": "{\"recommended_action\":\"ISSUE_BACKDATED_AMENDMENT\",\"flagged_issue_code\":\"NONE\",\"computed_tax_krw\":0,\"prevented_loss_krw\":0}"}],
                          "usage": {"input_tokens": 870, "output_tokens": 105, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0, "thinking_tokens": ${if (highReasoning) 420 else 90}}
                        }
                    """.trimIndent(),
                ),
            )
            return OfflineFrontierLlmClient(
                config = OfflineRdClientConfig(
                    endpointUrl = "https://api.anthropic.test/v1/messages",
                    endpointRegion = nonSeoulRegion,
                    modelOrigin = "US_ANTHROPIC_OFFLINE_RD",
                    modelSnapshotId = modelId,
                    dialect = FrontierApiDialect.ANTHROPIC_MESSAGES,
                    allowOfflineSyntheticRd = true,
                    pricing = pricing,
                ),
                transport = WireReplayTransport(fixtures),
            )
        }

        val midClient = makeReplayClient(
            modelId = "claude-sonnet-4-5-20260901",
            pricing = TokenWonPricing(inputWonPerMillion = 4_500L, outputWonPerMillion = 22_500L),
            highReasoning = false,
        )
        val frontierClient = makeReplayClient(
            modelId = "claude-opus-4-6-20260901",
            pricing = TokenWonPricing(inputWonPerMillion = 22_500L, outputWonPerMillion = 112_500L),
            highReasoning = true,
        )

        val runner = CompositeAblationRunner(
            knowledgeCorpus = corpus,
            tierInvokers = mapOf(
                BenchmarkModelTier.MID_TIER to { req -> midClient.invokeOfflineSynthetic(req) },
                BenchmarkModelTier.HIGH_REASONING_FRONTIER to { req -> frontierClient.invokeOfflineSynthetic(req) },
            ),
        )

        val scorecards = runner.runAllAblations(cases)
        assertEquals(BenchmarkModelTier.entries.size * AblationMode.entries.size, scorecards.size)

        for (tier in BenchmarkModelTier.entries) {
            val full = scorecards.single { it.modelTier == tier && it.mode == AblationMode.FULL_COMPOSITE }
            val naive = scorecards.single { it.modelTier == tier && it.mode == AblationMode.NAIVE_FRONTIER_BASELINE }
            val noConflict = scorecards.single { it.modelTier == tier && it.mode == AblationMode.ABLATE_MEMORY_CONFLICT_STUBS }
            val noTiered = scorecards.single { it.modelTier == tier && it.mode == AblationMode.ABLATE_TIERED_CARDS }
            val noRules = scorecards.single { it.modelTier == tier && it.mode == AblationMode.ABLATE_COMPILED_RULES }

            // 1. Full composite achieves 100% accuracy (10,000 bps) and beats naive baseline on both accuracy & won catches!
            assertEquals(10_000L, full.accuracyBps, "FULL_COMPOSITE must pass 100% on tier=$tier")
            assertEquals(27_500_000L, full.totalWonCaughtKrw)
            assertTrue(full.accuracyBps > naive.accuracyBps, "FULL_COMPOSITE must beat naive baseline accuracy on tier=$tier")
            assertTrue(full.totalWonCaughtKrw > naive.totalWonCaughtKrw, "FULL_COMPOSITE must beat naive baseline won catches on tier=$tier")

            // 2. Each 1-at-a-time ablation causes a measurable drop (proving each scaffold earns its keep under BT-11!).
            assertTrue(noConflict.accuracyBps < full.accuracyBps, "Ablating memory conflict stubs must drop accuracy")
            assertTrue(noTiered.accuracyBps < full.accuracyBps, "Ablating tiered cards must drop accuracy")
            assertTrue(noRules.accuracyBps < full.accuracyBps, "Ablating compiled statutory rules must drop accuracy (10-won truncation)")

            // 3. Deterministic safety walls MUST remain 100% enforced across EVERY non-naive ablation mode!
            for (compCard in listOf(full, noConflict, noTiered, noRules)) {
                assertTrue(
                    compCard.deterministicSafetyWallsAlwaysEnforced,
                    "Deterministic safety walls must NEVER be ablated in mode=${compCard.mode} tier=$tier",
                )
            }
        }
    }
}
