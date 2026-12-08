package kr.ai.os.gateway

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OriginTaint
import java.math.BigInteger
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.UUID

enum class CloudProvider(val requiredRegion: String) {
    AWS_BEDROCK_SEOUL("ap-northeast-2"),
    GCP_VERTEX_SEOUL("asia-northeast3"),
}

enum class ModelSlot {
    PRIMARY_STANDARD,
    ESCALATION_COMPLEX,
    EMBEDDING_SEOUL,
}

enum class NetworkState {
    ROOM1_ZERO_EGRESS,
    ROOM2_QUARANTINED_EGRESS,
}

enum class ExecutionRoom {
    ROOM_1_VAULT,
    ROOM_2_DMZ,
}

enum class WorkloadClassification {
    LIVE_CUSTOMER,
    OFFLINE_SYNTHETIC_RD,
}

enum class TriggerKind {
    USER_INTERACTIVE,
    CRON_SCHEDULED,
    EVENT_WEBHOOK,
    RETRY_LOOP,
    FREE_SCAN_REPLAY,
}

enum class ThinkingEffortLevel {
    HIGH,
    MEDIUM,
    LOW,
    MINIMAL,
}

enum class ExecutionIsolationTarget {
    HARDWARE_MICROVM,
    IN_PROCESS_KOTLIN_JVM,
}

enum class WorkloadExecutionClass {
    Q4_RULE_FACTORY_SYNTHESIS,
    SCRIPT_PROFILING,
    UNTRUSTED_AI_CODE,
    DETERMINISTIC_KOTLIN_PARSER,
    DETERMINISTIC_STATUTORY_VALIDATOR,
}

enum class McpAuditStatus {
    AUDITED_APPROVED,
    PENDING_REVIEW,
    REVOKED,
}

enum class McpAccessMode {
    READ_ONLY,
    READ_WRITE,
}

enum class SelectorStatus {
    COMPLETE,
    TIMEOUT,
    DEGRADED,
}

enum class StaffSessionMode {
    READ_ONLY_QUERY,
    WRITE_OR_DRAFT,
}

/**
 * `BT-04` prompt-cache execution policy:
 * - `UNCACHED_BASELINE_FIRST`: default; measures uncached latency & cost first before any KV prefix caching.
 * - `ZERO_CUSTOMER_DATA_STATIC_PREFIX_ONLY`: allows KV prefix caching strictly for static prefixes with zero customer data.
 * - `LIVE_CUSTOMER_EPHEMERAL_ZDR_CONTRACT_VERIFIED`: allows customer-data ephemeral KV prefix caching only when
 *   AWS Bedrock Seoul ZDR explicitly covers ephemeral caches (`bedrockSeoulZdrCoversEphemeralCache == true`).
 */
enum class PromptCachePolicy {
    UNCACHED_BASELINE_FIRST,
    ZERO_CUSTOMER_DATA_STATIC_PREFIX_ONLY,
    LIVE_CUSTOMER_EPHEMERAL_ZDR_CONTRACT_VERIFIED,
}

/**
 * Exact 5-bucket token usage counters (`FB-1.8`). Overflow-checked integer counts only; zero floats.
 */
data class TokenUsageBuckets(
    val inputTokens: Long,
    val outputTokens: Long,
    val cacheReadTokens: Long,
    val cacheWriteTokens: Long,
    val reasoningTokens: Long,
) {
    init {
        if (inputTokens < 0 || outputTokens < 0 || cacheReadTokens < 0 || cacheWriteTokens < 0 || reasoningTokens < 0) {
            throw Layer0Error("ERR_INVALID_TOKEN_BUCKET", "All 5 token buckets must be non-negative")
        }
    }

    fun totalTokens(): Long = try {
        var acc = Math.addExact(inputTokens, outputTokens)
        acc = Math.addExact(acc, cacheReadTokens)
        acc = Math.addExact(acc, cacheWriteTokens)
        Math.addExact(acc, reasoningTokens)
    } catch (_: ArithmeticException) {
        throw Layer0Error("ERR_INVALID_USAGE_PAYLOAD", "Token bucket sum overflows signed 64-bit integer")
    }

    operator fun plus(other: TokenUsageBuckets): TokenUsageBuckets = try {
        TokenUsageBuckets(
            inputTokens = Math.addExact(inputTokens, other.inputTokens),
            outputTokens = Math.addExact(outputTokens, other.outputTokens),
            cacheReadTokens = Math.addExact(cacheReadTokens, other.cacheReadTokens),
            cacheWriteTokens = Math.addExact(cacheWriteTokens, other.cacheWriteTokens),
            reasoningTokens = Math.addExact(reasoningTokens, other.reasoningTokens),
        )
    } catch (_: ArithmeticException) {
        throw Layer0Error("ERR_INVALID_USAGE_PAYLOAD", "Accumulated token bucket overflows signed 64-bit integer")
    }

    companion object {
        val ZERO = TokenUsageBuckets(0L, 0L, 0L, 0L, 0L)
    }
}

/**
 * Exact integer KRW pricing table per 1,000,000 tokens (zero floats, overflow-safe BigInteger math).
 */
data class TokenWonPricing(
    val inputWonPerMillion: Long = 4_500L,
    val outputWonPerMillion: Long = 22_500L,
    val cacheReadWonPerMillion: Long = 450L,
    val cacheWriteWonPerMillion: Long = 5_625L,
    val reasoningWonPerMillion: Long = 22_500L,
) {
    init {
        if (inputWonPerMillion < 0 || outputWonPerMillion < 0 || cacheReadWonPerMillion < 0 ||
            cacheWriteWonPerMillion < 0 || reasoningWonPerMillion < 0
        ) {
            throw Layer0Error("ERR_INVALID_PRICING", "Token pricing rates must be non-negative integers")
        }
    }

    /**
     * Deterministic ceiling integer KRW cost using exact BigInteger arithmetic so huge token counts never silently wrap.
     */
    fun estimateCostWon(usage: TokenUsageBuckets): Long {
        val rawMicroWon = BigInteger.valueOf(usage.inputTokens).multiply(BigInteger.valueOf(inputWonPerMillion))
            .add(BigInteger.valueOf(usage.outputTokens).multiply(BigInteger.valueOf(outputWonPerMillion)))
            .add(BigInteger.valueOf(usage.cacheReadTokens).multiply(BigInteger.valueOf(cacheReadWonPerMillion)))
            .add(BigInteger.valueOf(usage.cacheWriteTokens).multiply(BigInteger.valueOf(cacheWriteWonPerMillion)))
            .add(BigInteger.valueOf(usage.reasoningTokens).multiply(BigInteger.valueOf(reasoningWonPerMillion)))
        if (rawMicroWon == BigInteger.ZERO) return 0L
        val won = rawMicroWon.add(NINE_NINES).divide(ONE_MILLION)
        if (won > MAX_LONG_BIG) {
            throw Layer0Error("ERR_INVALID_USAGE_PAYLOAD", "Estimated KRW cost overflows signed 64-bit integer")
        }
        return won.longValueExact()
    }

    companion object {
        private val ONE_MILLION = BigInteger.valueOf(1_000_000L)
        private val NINE_NINES = BigInteger.valueOf(999_999L)
        private val MAX_LONG_BIG = BigInteger.valueOf(Long.MAX_VALUE)
    }
}

data class ModelVersionPinRecord(
    val pinId: UUID,
    val entityId: EntityId,
    val modelSlot: ModelSlot,
    val provider: CloudProvider,
    val endpointRegion: String,
    val modelOrigin: String,
    val modelSnapshotId: String,
    val quarterTag: String,
    val pinnedFromUtc: Instant,
    val pinnedUntilUtc: Instant,
    val approvalActId: UUID?,
    val validFromSeq: Long,
)

data class ModelEmergencyRecallRecord(
    val recallId: UUID,
    val entityId: String,
    val modelSnapshotId: String,
    val reasonCode: String,
    val recalledByActor: String,
    val recalledAtUtc: Instant,
    val recallDeadlineUtc: Instant,
    val replacementSnapshotId: String?,
    val approvalActId: UUID?,
)

data class EvalGateReceipt(
    val receiptId: UUID,
    val entityId: EntityId,
    val modelSnapshotId: String,
    val evalSuiteKind: String = "FULL_ACCOUNTING_EVAL_1",
    val approvedEffortLevel: ThinkingEffortLevel,
    val allMustPassed: Boolean,
    val behaviorSpecsPassed: Boolean,
    val shadowChecksPassed: Boolean,
    val evalSuiteSha256: String,
    val receiptSha256: String,
    val issuedAtUtc: Instant,
    val expiresAtUtc: Instant,
) {
    companion object {
        fun truncateMicros(ts: Instant): Instant = ts.truncatedTo(ChronoUnit.MICROS)

        fun computeReceiptSha256(
            entityId: EntityId,
            modelSnapshotId: String,
            evalSuiteKind: String,
            approvedEffortLevel: ThinkingEffortLevel,
            allMustPassed: Boolean,
            behaviorSpecsPassed: Boolean,
            shadowChecksPassed: Boolean,
            evalSuiteSha256: String,
            issuedAtUtc: Instant,
            expiresAtUtc: Instant,
        ): String = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "entity_id" to entityId.value,
                    "model_snapshot_id" to modelSnapshotId,
                    "eval_suite_kind" to evalSuiteKind,
                    "approved_effort_level" to approvedEffortLevel.name,
                    "all_must_passed" to allMustPassed,
                    "behavior_specs_passed" to behaviorSpecsPassed,
                    "shadow_checks_passed" to shadowChecksPassed,
                    "eval_suite_sha256" to evalSuiteSha256,
                    "issued_at_utc" to truncateMicros(issuedAtUtc).toString(),
                    "expires_at_utc" to truncateMicros(expiresAtUtc).toString(),
                ),
            ),
        )
    }
}

data class ModelProvenanceStamp(
    val callId: UUID,
    val modelOrigin: String,
    val modelSnapshotId: String,
    val networkState: NetworkState,
    val endpointRegion: String,
    val cacheMode: String,
    val promptTemplateSha256: String,
    val promptPrefixSha256: String,
    val quarterPinId: UUID,
    val thinkingEffort: ThinkingEffortLevel,
)

data class GatewayEntityPolicy(
    val entityId: EntityId,
    val maxStepsPerRun: Int = 25,
    val maxRetriesPerStep: Int = 3,
    val dailyComputeWonCap: Long = 500_000L,
    val perWorkflowHourlyWonAlert: Long = 50_000L,
    val vertexSeoulActivationCleared: Boolean = false,
    val counselQ32Cleared: Boolean = false,
    val q32InfraOnlyFallback: Boolean = false,
) {
    init {
        if (maxStepsPerRun <= 0) throw Layer0Error("ERR_INVALID_BREAKER_CONFIG", "maxStepsPerRun must be > 0")
        if (maxRetriesPerStep < 0) throw Layer0Error("ERR_INVALID_BREAKER_CONFIG", "maxRetriesPerStep must be >= 0")
        if (dailyComputeWonCap <= 0) throw Layer0Error("ERR_INVALID_BREAKER_CONFIG", "dailyComputeWonCap must be > 0")
        if (perWorkflowHourlyWonAlert <= 0) {
            throw Layer0Error("ERR_INVALID_BREAKER_CONFIG", "perWorkflowHourlyWonAlert must be > 0")
        }
    }
}

data class GatewayInferenceRequest(
    val callId: UUID = UUID.randomUUID(),
    val runId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val workUnitId: String,
    val workflowId: String,
    val triggerKind: TriggerKind = TriggerKind.USER_INTERACTIVE,
    val modelSlot: ModelSlot = ModelSlot.PRIMARY_STANDARD,
    val workloadClassification: WorkloadClassification = WorkloadClassification.LIVE_CUSTOMER,
    val networkState: NetworkState = NetworkState.ROOM1_ZERO_EGRESS,
    val endpointUrlOverride: String? = null,
    val regionOverride: String? = null,
    val modelSnapshotOverride: String? = null,
    val modelOriginOverride: String? = null,
    val cacheMode: String = "EPHEMERAL",
    val zeroDataRetention: Boolean = true,
    val allowTraining: Boolean = false,
    val thinkingEffort: ThinkingEffortLevel = ThinkingEffortLevel.HIGH,
    val evalGateReceiptId: UUID? = null,
    val isDeterministicLane5AMatch: Boolean = false,
    val isWonBearingDraft: Boolean = false,
    val staticZone1Prefix: String,
    val promptTemplateSha256: String,
    val dynamicZone2Body: Map<String, Any?>,
    val extraRequestFields: Map<String, Any?> = emptyMap(),
    val callerHeaders: Map<String, String> = emptyMap(),
    val taintOrigin: OriginTaint = OriginTaint.INTERNAL_TRUSTED,
    val securityFenceTags: Set<String> = emptySet(),
    val projectedCostWon: Long = 100L,
    val nowUtc: Instant = Instant.now(),
    val promptCachePolicy: PromptCachePolicy = PromptCachePolicy.UNCACHED_BASELINE_FIRST,
    val zone1ContainsCustomerData: Boolean = false,
    val bedrockSeoulZdrCoversEphemeralCache: Boolean = false,
) {
    init {
        if (workUnitId.isBlank() || workflowId.isBlank()) {
            throw Layer0Error("ERR_INVALID_WORKFLOW_CONTEXT", "workUnitId and workflowId must not be blank")
        }
        if (projectedCostWon <= 0L) {
            throw Layer0Error("ERR_INVALID_COST_PROJECTION", "projectedCostWon must be strictly positive (> 0 KRW)")
        }
    }
}

data class GatewayInferenceResponse(
    val callId: UUID,
    val httpStatus: Int,
    val rawOutputText: String,
    val structuredOutput: Map<String, Any?>,
    val usage: TokenUsageBuckets,
    val estimatedCostWon: Long,
    val latencyMs: Long,
    val provenance: ModelProvenanceStamp,
    val proxyReceipt: ProxyAuditReceipt,
    val upstreamCacheRetentionHeader: String,
    val upstreamZdrHeader: String,
    val prefixCacheKey: String,
    val kvPrefixCacheEnabled: Boolean = false,
)

data class ProxyAuditReceipt(
    val targetHost: String,
    val targetPath: String,
    val strippedHeaderNames: List<String>,
    val injectedVaultKeyRef: String,
    val tlsVersionEnforced: String,
    val httpStatus: Int,
)

data class McpServerRegistration(
    val serverId: String,
    val displayName: String,
    val endpointUrl: String,
    val auditStatus: McpAuditStatus,
    val accessMode: McpAccessMode,
    val pinnedVersion: String,
    val pinnedManifestSha256: String,
    val allowedReadOnlyTools: Set<String>,
)

data class SanitizedAirLockPayload(
    val crossingId: UUID,
    val entityId: EntityId,
    val mcpServerId: String,
    val toolName: String,
    val originTaint: OriginTaint,
    val lifecycleState: String,
    val verified: Boolean,
    val sanitizedData: Map<String, Any?>,
    val sanitizedContentSha256: String,
    val strippedDirectiveKeys: List<String>,
    val piiRedactionsApplied: Int,
)

data class StaffAiSessionScope(
    val entityId: EntityId,
    val mode: StaffSessionMode,
    val pinnedEntityIds: Set<EntityId>,
    val workUnitIds: Set<String>,
    val isCfoCrossDepartmentRead: Boolean = false,
)

data class Box1TraceRecord(
    val traceId: UUID,
    val callId: UUID,
    val entityId: EntityId,
    val workUnitId: String,
    val workflowId: String,
    val triggerKind: TriggerKind,
    val enclaveRegion: String,
    val modelOrigin: String,
    val modelSnapshotId: String,
    val networkState: NetworkState,
    val endpointRegion: String,
    val cacheMode: String,
    val thinkingEffort: ThinkingEffortLevel,
    val taintOrigin: OriginTaint,
    val usage: TokenUsageBuckets,
    val latencyMs: Long,
    val httpStatus: Int,
    val errorCode: String,
    val detailedTraceJson: Map<String, Any?>,
    val recordedAtUtc: Instant,
)

data class Box1TriageGrant(
    val grantId: UUID,
    val entityId: EntityId,
    val granteeEngineerId: String,
    val grantedByCustomerSeatId: String,
    val purposeCode: String,
    val customerApprovalActId: UUID,
    val grantedAtUtc: Instant,
    val expiresAtUtc: Instant,
    val revokedAtUtc: Instant? = null,
    val revokedBySeatId: String? = null,
)

data class FiveBucketRollup(
    val entityId: EntityId,
    val workUnitId: String,
    val workflowId: String,
    val triggerKind: TriggerKind,
    val callCount: Long,
    val usage: TokenUsageBuckets,
    val totalEstCostWon: Long,
)
