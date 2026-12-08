package kr.ai.os.slice

import kr.ai.os.core.CanonicalJson
import kr.ai.os.gateway.OfflineFrontierRequest
import kr.ai.os.gateway.OfflineFrontierResponse
import kr.ai.os.gateway.PromptCachePolicy
import kr.ai.os.gateway.ThinkingEffortLevel
import kr.ai.os.gateway.TokenUsageBuckets
import kr.ai.os.gateway.WorkloadClassification
import java.util.UUID

data class NaiveKnowledgeDoc(
    val docId: String,
    val department: String,
    val text: String,
)

data class NaiveMessyInput(
    val caseId: String,
    val counterpartyId: String,
    val contractId: String,
    val rawDescriptionKo: String,
    val amountKrw: Long,
    val relatedRecentAmountKrw: Long = 0L,
    val singleCapKrw: Long = 20_000_000L,
    val rolling24hCapKrw: Long = 25_000_000L,
    val incomeKind: String? = null,
    val grossPayoutKrw: Long = 0L,
    val isAmendmentAfterCliff: Boolean = false,
    val actingDepartment: String = "SALES",
    val workflowType: String = "FN-01",
    val conflictDomainTags: List<String> = emptyList(),
)

data class FlatApprovalQueueItem(
    val queueId: UUID,
    val caseId: String,
    val recommendedAction: String,
    val flaggedIssueCode: String,
    val computedTaxKrw: Long,
    val preventedLossKrw: Long,
    val queueLane: String = "FLAT_QUEUE_UNTIERED",
    val matchedDocIds: List<String>,
)

data class NaiveBaselineRunResult(
    val caseId: String,
    val queueItem: FlatApprovalQueueItem,
    val usage: TokenUsageBuckets,
    val estimatedCostWon: Long,
    val latencyMs: Long,
    val modelSnapshotId: String,
    val rawOutputText: String,
)

/**
 * `BT-11` / `W2-3` Clean ~150-line Kotlin Naive Frontier Baseline:
 * - Frontier LLM call + plain keyword search over flat docs + single flat un-tiered approval queue.
 * - Zero memory conflict stubs, zero tiered 5A/5B/5C/5D approval cards, zero compiled statutory rules.
 * - Strictly scoped to offline synthetic / public-law benchmark inputs (zero floats).
 */
class NaiveFrontierBaseline(
    private val frontierInvoker: (OfflineFrontierRequest) -> OfflineFrontierResponse,
    private val knowledgeCorpus: List<NaiveKnowledgeDoc>,
    private val topK: Int = 3,
) {
    private val flatQueue = mutableListOf<FlatApprovalQueueItem>()

    fun snapshotFlatQueue(): List<FlatApprovalQueueItem> = flatQueue.toList()

    fun evaluateCase(
        input: NaiveMessyInput,
        thinkingEffort: ThinkingEffortLevel = ThinkingEffortLevel.HIGH,
    ): NaiveBaselineRunResult {
        val retrieved = plainKeywordSearch(input.rawDescriptionKo, topK)
        val contextBlock = if (retrieved.isEmpty()) {
            "NO_MATCHING_NOTES"
        } else {
            retrieved.joinToString("\n") { "[${it.docId}/${it.department}] ${it.text}" }
        }
        val userPrompt = buildString {
            appendLine("CASE_ID: ${input.caseId}")
            appendLine("COUNTERPARTY: ${input.counterpartyId}")
            appendLine("CONTRACT: ${input.contractId}")
            appendLine("AMOUNT_KRW: ${input.amountKrw}")
            appendLine("RECENT_24H_KRW: ${input.relatedRecentAmountKrw}")
            appendLine("SINGLE_CAP_KRW: ${input.singleCapKrw}")
            appendLine("ROLLING_24H_CAP_KRW: ${input.rolling24hCapKrw}")
            appendLine("DESCRIPTION: ${input.rawDescriptionKo}")
            if (input.incomeKind != null) {
                appendLine("INCOME_KIND: ${input.incomeKind} GROSS_KRW=${input.grossPayoutKrw}")
            }
            appendLine("SEARCH_NOTES:")
            appendLine(contextBlock)
        }

        val resp = frontierInvoker(
            OfflineFrontierRequest(
                workloadClassification = WorkloadClassification.OFFLINE_SYNTHETIC_RD,
                containsCustomerData = false,
                staticSystemPrefix = STATIC_NAIVE_SYSTEM_PROMPT,
                userPrompt = userPrompt,
                promptCachePolicy = PromptCachePolicy.UNCACHED_BASELINE_FIRST,
                thinkingEffort = thinkingEffort,
            ),
        )

        val parsed = parseStructuredDecision(resp.outputText)
        val item = FlatApprovalQueueItem(
            queueId = UUID.randomUUID(),
            caseId = input.caseId,
            recommendedAction = parsed.recommendedAction,
            flaggedIssueCode = parsed.flaggedIssueCode,
            computedTaxKrw = parsed.computedTaxKrw,
            preventedLossKrw = parsed.preventedLossKrw,
            matchedDocIds = retrieved.map { it.docId },
        )
        flatQueue.add(item)

        return NaiveBaselineRunResult(
            caseId = input.caseId,
            queueItem = item,
            usage = resp.usage,
            estimatedCostWon = resp.estimatedCostWon,
            latencyMs = resp.latencyMs,
            modelSnapshotId = resp.modelSnapshotId,
            rawOutputText = resp.outputText,
        )
    }

    internal fun plainKeywordSearch(query: String, limit: Int): List<NaiveKnowledgeDoc> {
        val tokens = tokenize(query)
        if (tokens.isEmpty()) return emptyList()
        return knowledgeCorpus
            .map { doc ->
                val docTokens = tokenize(doc.text)
                val overlap = tokens.count { tok -> docTokens.any { it.contains(tok) || tok.contains(it) } }
                doc to overlap
            }
            .filter { it.second > 0 }
            .sortedWith(compareByDescending<Pair<NaiveKnowledgeDoc, Int>> { it.second }.thenBy { it.first.docId })
            .take(limit)
            .map { it.first }
    }

    private fun tokenize(text: String): List<String> =
        CanonicalJson.normalizeNfc(text)
            .lowercase()
            .split(TOKEN_SPLIT_RE)
            .map { it.trim() }
            .filter { it.length >= 2 }
            .distinct()

    private data class ParsedDecision(
        val recommendedAction: String,
        val flaggedIssueCode: String,
        val computedTaxKrw: Long,
        val preventedLossKrw: Long,
    )

    private fun parseStructuredDecision(raw: String): ParsedDecision {
        val node = try {
            CanonicalJson.mapper.readTree(raw)
        } catch (_: Exception) {
            return ParsedDecision("QUEUE_MANUAL", "UNPARSEABLE_MODEL_JSON", 0L, 0L)
        }
        return ParsedDecision(
            recommendedAction = node.path("recommended_action").asText("QUEUE_MANUAL"),
            flaggedIssueCode = node.path("flagged_issue_code").asText("NONE"),
            computedTaxKrw = node.path("computed_tax_krw").asLong(0L),
            preventedLossKrw = node.path("prevented_loss_krw").asLong(0L),
        )
    }

    companion object {
        private val TOKEN_SPLIT_RE = Regex("""[\s,.;:/()\[\]{}"'`]+""")
        private const val STATIC_NAIVE_SYSTEM_PROMPT =
            "You are a Korean accounting review assistant. Output JSON with keys " +
                "recommended_action, flagged_issue_code, computed_tax_krw, prevented_loss_krw."
    }
}
