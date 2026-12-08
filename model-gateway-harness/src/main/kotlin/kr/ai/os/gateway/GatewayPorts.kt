package kr.ai.os.gateway

import kr.ai.os.core.EntityId
import java.time.Duration
import java.time.Instant
import java.util.UUID

/**
 * Thin compiled Kotlin port for stateless single-call model invocation, quarterly pinning,
 * emergency recall, and eval-gate receipt registration (`BT-12`, `W2-4`).
 * Intentionally non-sealed so neighboring modules depend strictly on this thin boundary.
 */
interface ModelGatewayPort {
    fun invokeStateless(req: GatewayInferenceRequest): GatewayInferenceResponse

    fun pinQuarterlyModelVersion(
        entityId: EntityId,
        modelSlot: ModelSlot,
        provider: CloudProvider,
        endpointRegion: String,
        modelOrigin: String,
        modelSnapshotId: String,
        quarterTag: String,
        pinnedFromUtc: Instant,
        pinnedUntilUtc: Instant,
        approvalActId: UUID? = null,
    ): ModelVersionPinRecord

    fun issueEmergencyRecall(
        entityScope: String,
        modelSnapshotId: String,
        reasonCode: String,
        recalledByActor: String,
        recalledAtUtc: Instant = Instant.now(),
        recallDeadlineUtc: Instant = recalledAtUtc.plus(Duration.ofHours(24)),
        replacementSnapshotId: String? = null,
        approvalActId: UUID? = null,
    ): ModelEmergencyRecallRecord

    fun registerEvalGateReceipt(
        entityId: EntityId,
        modelSnapshotId: String,
        approvedEffortLevel: ThinkingEffortLevel,
        allMustPassed: Boolean,
        behaviorSpecsPassed: Boolean,
        shadowChecksPassed: Boolean,
        evalSuiteSha256: String,
        issuedAtUtc: Instant,
        expiresAtUtc: Instant,
    ): EvalGateReceipt
}

/**
 * Thin compiled Kotlin port for Two-Box telemetry (Box 1 Seoul PG18 traces + Box 2 Store 3 numbers-only),
 * 5-bucket spend rollups, customer-granted triage access, and enclave freeze state (`BT-08`, `BT-12`).
 */
interface TelemetryPort {
    fun persistBox1TraceAndSpend(
        req: GatewayInferenceRequest,
        resp: GatewayInferenceResponse,
        detailedTracePayload: Map<String, Any?>,
        errorCode: String = "NONE",
        reservationId: UUID? = null,
        updateRunBreakerSpend: Boolean = false,
    ): UUID

    fun persistFailedBox1Trace(
        req: GatewayInferenceRequest,
        modelOrigin: String,
        modelSnapshotId: String,
        endpointRegion: String,
        httpStatus: Int,
        errorCode: String,
        errorSummary: String,
        reservationId: UUID? = null,
    ): UUID

    fun queryFiveBucketRollup(
        entityId: EntityId,
        workUnitId: String? = null,
        workflowId: String? = null,
        triggerKind: TriggerKind? = null,
    ): List<FiveBucketRollup>

    fun grantTriageAccess(
        entityId: EntityId,
        granteeEngineerId: String,
        grantedByCustomerSeatId: String,
        purposeCode: String,
        customerApprovalActId: UUID,
        duration: Duration,
        nowUtc: Instant = Instant.now(),
    ): Box1TriageGrant

    fun revokeTriageAccess(
        entityId: EntityId,
        grantId: UUID,
        revokedBySeatId: String,
        nowUtc: Instant = Instant.now(),
    )

    fun readDetailedBox1Trace(
        entityId: EntityId,
        traceId: UUID,
        accessorEngineerId: String,
        grantId: UUID?,
        nowUtc: Instant = Instant.now(),
    ): Box1TraceRecord

    fun exportToStore3(
        entityId: EntityId,
        destinationUrl: String,
        envelope: Map<String, Any?>,
        nowUtc: Instant = Instant.now(),
    ): Box2ExportReceipt

    fun triggerEnclaveFreeze(
        entityId: EntityId,
        reasonCode: String,
        actor: String,
        nowUtc: Instant = Instant.now(),
    )

    fun isEnclaveFrozen(entityId: EntityId): Boolean

    fun recordStandaloneAlert(
        entityId: EntityId,
        alertKind: String,
        severity: String,
        workflowId: String?,
        errorCode: String,
        metadata: Map<String, Any?>,
        nowUtc: Instant = Instant.now(),
    )

    fun upsertEntityPolicy(policy: GatewayEntityPolicy, nowUtc: Instant = Instant.now())

    fun loadEntityPolicy(entityId: EntityId): GatewayEntityPolicy
}
