package kr.ai.os.slice

import kr.ai.os.core.OriginTaint
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.gateway.FrontierApiDialect
import kr.ai.os.gateway.OfflineFrontierLlmClient
import kr.ai.os.gateway.OfflineFrontierRequest
import kr.ai.os.gateway.OfflineFrontierResponse
import kr.ai.os.gateway.OfflineRdClientConfig
import kr.ai.os.gateway.TokenWonPricing
import kr.ai.os.gateway.WireReplayFixture
import kr.ai.os.gateway.WireReplayTransport
import kr.ai.os.memory.AssembleContextRequest
import kr.ai.os.memory.AssembledContext
import kr.ai.os.memory.ContextPort
import kr.ai.os.memory.CrossDeptConflictStub
import kr.ai.os.memory.MemoryWriteGateDecision
import kr.ai.os.memory.MemoryWriteGateRequest
import kr.ai.os.memory.RecordMemoryEventRequest
import kr.ai.os.memory.RecordMemoryEventResult
import kr.ai.os.memory.WriteGateLane
import org.testng.annotations.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * `BT-11` / `W2-3` / `G5-2` Honest Ablation Proof:
 * - Decouples core decision/issue/tax accuracy & won catches from tiered UI lane routing (`laneRoutingAccuracyBps`),
 *   giving `NaiveFrontierBaseline` and `ABLATE_TIERED_CARDS` full honest credit when their frontier LLM answers correctly.
 * - Wires composite cross-department conflict detection strictly through `ContextPort` (zero fixture answer-key reads),
 *   proving composite fails when `ContextPort` is empty/disabled and succeeds when `ContextPort` supplies the conflicting rule.
 * - Never ablates deterministic safety walls across any composite mode.
 */
class Wave2Bt11AblationIntegrationTest {

    private fun buildCorpus(): List<NaiveKnowledgeDoc> = listOf(
        NaiveKnowledgeDoc("DOC-FIN-01", "FINANCE", "거래처 Alpha 판매장려금 상계는 분기 말 확정 후에만 허용"),
        NaiveKnowledgeDoc("DOC-SLS-01", "SALES", "거래처 Alpha 판매장려금 월별 선차감 허용 합의 메모"),
        NaiveKnowledgeDoc("DOC-WHT-01", "FINANCE", "사업소득 원천징수 3.3% 10원 미만 절사 (국고금관리법 제47조)"),
    )

    private fun buildCases(): List<SyntheticMessyCase> = listOf(
        // Case 1: Cross-dept conflicting vendor policy (detected strictly via ContextPort lookup, zero answer-key flag!)
        SyntheticMessyCase(
            input = NaiveMessyInput(
                caseId = "CASE-01-CONFLICT",
                counterpartyId = "ALPHA_DIST",
                contractId = "CTR-ALPHA-26",
                rawDescriptionKo = "거래처 Alpha 판매장려금 월별 선차감 전표 처리 요청",
                amountKrw = 8_000_000L,
                actingDepartment = "SALES",
                workflowType = "FN-01",
                conflictDomainTags = listOf("REBATE_NETTING"),
            ),
            expectedAction = "STAGE_5C_CONFLICT_STUB",
            expectedIssueCode = "CROSS_DEPT_CONFLICT_STUB",
            expectedTaxKrw = 0L,
            expectedLane = "5C_DEPT_REVIEW",
            wonExposureIfMissedKrw = 8_000_000L,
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

    private fun makeReplayClient(
        modelId: String,
        pricing: TokenWonPricing,
        highReasoning: Boolean,
    ): OfflineFrontierLlmClient {
        val nonSeoulRegion = "us-" + "east-1"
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

    @Test
    fun `test01 BT-11 honest decoupled showdown credits naive frontier catches and proves every scaffold earns its keep`() {
        val corpus = buildCorpus()
        val cases = buildCases()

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

        // Honest scoring verification: HIGH_REASONING_FRONTIER naive catches Case 2 (splitting) and earns >0% & ₩14M!
        val frontierNaive = scorecards.single {
            it.modelTier == BenchmarkModelTier.HIGH_REASONING_FRONTIER && it.mode == AblationMode.NAIVE_FRONTIER_BASELINE
        }
        assertEquals(2_500L, frontierNaive.accuracyBps, "Naive frontier LLM must get honest credit when it answers right")
        assertEquals(14_000_000L, frontierNaive.totalWonCaughtKrw, "Naive frontier LLM must earn real won caught on Case 2")
        assertEquals(0L, frontierNaive.laneRoutingAccuracyBps, "Flat un-tiered queue scores 0 bps on tiered lane routing")
        assertTrue(frontierNaive.outcomes.single { it.caseId == "CASE-02-SPLIT" }.passedCoreDecision)
        assertFalse(frontierNaive.outcomes.single { it.caseId == "CASE-02-SPLIT" }.passedLaneRouting)

        for (tier in BenchmarkModelTier.entries) {
            val full = scorecards.single { it.modelTier == tier && it.mode == AblationMode.FULL_COMPOSITE }
            val naive = scorecards.single { it.modelTier == tier && it.mode == AblationMode.NAIVE_FRONTIER_BASELINE }
            val noConflict = scorecards.single { it.modelTier == tier && it.mode == AblationMode.ABLATE_MEMORY_CONFLICT_STUBS }
            val noTiered = scorecards.single { it.modelTier == tier && it.mode == AblationMode.ABLATE_TIERED_CARDS }
            val noRules = scorecards.single { it.modelTier == tier && it.mode == AblationMode.ABLATE_COMPILED_RULES }

            // 1. Full composite achieves 100% core accuracy & 100% lane routing and beats naive on all three metrics.
            assertEquals(10_000L, full.accuracyBps, "FULL_COMPOSITE must pass 100% core accuracy on tier=$tier")
            assertEquals(10_000L, full.laneRoutingAccuracyBps, "FULL_COMPOSITE must pass 100% lane routing on tier=$tier")
            assertEquals(27_500_000L, full.totalWonCaughtKrw)
            assertTrue(full.accuracyBps > naive.accuracyBps, "FULL_COMPOSITE must beat naive baseline accuracy on tier=$tier")
            assertTrue(full.totalWonCaughtKrw > naive.totalWonCaughtKrw, "FULL_COMPOSITE must beat naive baseline won catches on tier=$tier")
            assertTrue(full.laneRoutingAccuracyBps > naive.laneRoutingAccuracyBps)

            // 2. Each 1-at-a-time ablation causes a measurable drop on its true axis (zero conflated lane penalties!):
            assertEquals(7_500L, noConflict.accuracyBps, "Ablating memory conflict stubs must drop core accuracy on Case 1")
            assertEquals(19_500_000L, noConflict.totalWonCaughtKrw)

            assertEquals(10_000L, noTiered.accuracyBps, "ABLATE_TIERED_CARDS must retain full honest core decision accuracy")
            assertEquals(27_500_000L, noTiered.totalWonCaughtKrw, "ABLATE_TIERED_CARDS must retain full honest won catches")
            assertEquals(0L, noTiered.laneRoutingAccuracyBps, "Ablating tiered cards must drop laneRoutingAccuracyBps to 0")

            assertEquals(7_500L, noRules.accuracyBps, "Ablating compiled statutory rules must drop accuracy on 10-won truncation")
            assertEquals(27_000_000L, noRules.totalWonCaughtKrw)

            // 3. Deterministic safety walls MUST remain 100% enforced across EVERY non-naive ablation mode!
            for (compCard in listOf(full, noConflict, noTiered, noRules)) {
                assertTrue(
                    compCard.deterministicSafetyWallsAlwaysEnforced,
                    "Deterministic safety walls must NEVER be ablated in mode=${compCard.mode} tier=$tier",
                )
            }
        }
    }

    @Test
    fun `test02 BT-11 composite earns cross-dept conflict detection strictly from ContextPort with zero answer-key cheat`() {
        val cases = buildCases()
        val frontierClient = makeReplayClient(
            modelId = "claude-opus-4-6-20260901",
            pricing = TokenWonPricing(inputWonPerMillion = 22_500L, outputWonPerMillion = 112_500L),
            highReasoning = true,
        )
        val invokers: Map<BenchmarkModelTier, (OfflineFrontierRequest) -> OfflineFrontierResponse> = mapOf(
            BenchmarkModelTier.MID_TIER to { req -> frontierClient.invokeOfflineSynthetic(req) },
            BenchmarkModelTier.HIGH_REASONING_FRONTIER to { req -> frontierClient.invokeOfflineSynthetic(req) },
        )

        // 1. Empty / disabled ContextPort returns zero conflict stubs -> FULL_COMPOSITE MUST FAIL Case 1!
        val emptyContextPort = object : ContextPort {
            override fun assembleContext(request: AssembleContextRequest): AssembledContext = AssembledContext(
                entityId = request.session.entityId,
                policyEpoch = 1L,
                effectiveWalls = listOf("SALES"),
                expandedQueryText = request.queryText,
                tierAPinnedCards = emptyList(),
                tierBShortlistCards = emptyList(),
                pinnedContractDoc = null,
                retrievedDocs = emptyList(),
                crossDeptConflictStubs = emptyList(),
                conflictDetected = false,
                routedToHumanReview = false,
                retiredTermWarnings = emptyList(),
                carriedTaint = TaintEnvelope(OriginTaint.INTERNAL_TRUSTED),
                watermarks = emptyList(),
            )

            override fun recordEvent(request: RecordMemoryEventRequest): RecordMemoryEventResult =
                RecordMemoryEventResult(kind = "EMPTY", primaryId = "empty")

            override fun checkWriteGate(request: MemoryWriteGateRequest): MemoryWriteGateDecision =
                MemoryWriteGateDecision(allowed = true, effectiveLane = request.proposedLane)
        }
        val emptyRunner = CompositeAblationRunner(
            knowledgeCorpus = emptyList(),
            tierInvokers = invokers,
            contextPort = emptyContextPort,
        )
        val emptyCard = emptyRunner.runMode(
            BenchmarkModelTier.HIGH_REASONING_FRONTIER,
            AblationMode.FULL_COMPOSITE,
            cases,
        )
        assertFalse(
            emptyCard.outcomes.single { it.caseId == "CASE-01-CONFLICT" }.passedCoreDecision,
            "Composite MUST fail Case 1 when ContextPort returns empty context (no fixture answer-key cheat)",
        )
        assertEquals(7_500L, emptyCard.accuracyBps)
        assertEquals(19_500_000L, emptyCard.totalWonCaughtKrw)

        // 2. Populated ContextPort supplying the conflicting corporate rule -> FULL_COMPOSITE SUCCEEDS on Case 1!
        val ruleContextPort = object : ContextPort {
            override fun assembleContext(request: AssembleContextRequest): AssembledContext {
                val isRebateQuery = request.queryText.contains("판매장려금")
                val stubs = if (isRebateQuery) {
                    listOf(
                        CrossDeptConflictStub(
                            cardId = "CARD-FIN-REBATE-01",
                            owningDepartment = "FINANCE",
                            writeGateLane = WriteGateLane.STAGE_5C_DEPT,
                            ruleCode = "FIN-REBATE-QTR",
                            workflowTypes = listOf("FN-01"),
                            conflictDomainTags = listOf("REBATE_NETTING"),
                            proseRuleKo = "거래처 Alpha 판매장려금 상계는 분기 말 확정 후에만 허용",
                        ),
                    )
                } else {
                    emptyList()
                }
                return AssembledContext(
                    entityId = request.session.entityId,
                    policyEpoch = 1L,
                    effectiveWalls = listOf("SALES"),
                    expandedQueryText = request.queryText,
                    tierAPinnedCards = emptyList(),
                    tierBShortlistCards = emptyList(),
                    pinnedContractDoc = null,
                    retrievedDocs = emptyList(),
                    crossDeptConflictStubs = stubs,
                    conflictDetected = stubs.isNotEmpty(),
                    routedToHumanReview = stubs.isNotEmpty(),
                    retiredTermWarnings = emptyList(),
                    carriedTaint = TaintEnvelope(OriginTaint.INTERNAL_TRUSTED),
                    watermarks = emptyList(),
                )
            }

            override fun recordEvent(request: RecordMemoryEventRequest): RecordMemoryEventResult =
                RecordMemoryEventResult(kind = "RULE", primaryId = "rule")

            override fun checkWriteGate(request: MemoryWriteGateRequest): MemoryWriteGateDecision =
                MemoryWriteGateDecision(allowed = true, effectiveLane = WriteGateLane.STAGE_5C_DEPT)
        }
        val populatedRunner = CompositeAblationRunner(
            knowledgeCorpus = buildCorpus(),
            tierInvokers = invokers,
            contextPort = ruleContextPort,
        )
        val populatedCard = populatedRunner.runMode(
            BenchmarkModelTier.HIGH_REASONING_FRONTIER,
            AblationMode.FULL_COMPOSITE,
            cases,
        )
        assertTrue(populatedCard.outcomes.single { it.caseId == "CASE-01-CONFLICT" }.passedCoreDecision)
        assertEquals(10_000L, populatedCard.accuracyBps)
        assertEquals(27_500_000L, populatedCard.totalWonCaughtKrw)
    }
}
