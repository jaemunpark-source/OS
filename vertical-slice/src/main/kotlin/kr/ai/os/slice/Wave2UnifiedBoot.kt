package kr.ai.os.slice

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.accounting.CascadeUnwindEngine
import kr.ai.os.accounting.CascadeUnwindResult
import kr.ai.os.accounting.ForeignApInvoiceRequest
import kr.ai.os.accounting.ForeignApInvoiceResult
import kr.ai.os.accounting.FxAccountingService
import kr.ai.os.accounting.KoreanAccountingCoreService
import kr.ai.os.accounting.Layer1AccountingModule
import kr.ai.os.accounting.Layer1AccountingSchema
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import kr.ai.os.cpa.CpaAuditSchemaBootstrap
import kr.ai.os.cpa.CpaAuditorPgConfig
import kr.ai.os.gateway.Box1TriageGrant
import kr.ai.os.gateway.CloudProvider
import kr.ai.os.gateway.GatewayDatabaseBootstrap
import kr.ai.os.gateway.GatewayInferenceRequest
import kr.ai.os.gateway.GatewayInferenceResponse
import kr.ai.os.gateway.ModelGatewayPort
import kr.ai.os.gateway.ModelSlot
import kr.ai.os.gateway.ModelVersionPinRecord
import kr.ai.os.gateway.PromptCachePolicy
import kr.ai.os.gateway.TelemetryPort
import kr.ai.os.memory.AssembleContextRequest
import kr.ai.os.memory.AssembledContext
import kr.ai.os.memory.ContextPort
import kr.ai.os.memory.MemoryDatabaseBootstrap
import kr.ai.os.memory.MemoryPurgePort
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.util.UUID

data class GoldenThreadApOutcome(
    val contextResult: AssembledContext,
    val gatewayResponse: GatewayInferenceResponse,
    val box1TraceId: UUID,
    val apResult: ForeignApInvoiceResult,
)

data class GoldenThreadUnwindOutcome(
    val cascadeResult: CascadeUnwindResult,
    val purgedMemoryDocs: Int,
)

/**
 * `VS-08` Unified 5-Schema Boot & `BT-12` Thin-Interface Golden Thread Composite:
 * - Boots `:core-layer0` (`public`/`t3`/`pii_vault`), `:memory-engine` (`core_memory`/`brain`),
 *   `:layer1-accounting` (`l1_acct`), `:model-gateway-harness` (`gateway`), and `:cpa-verifier` (`audit_ro`).
 * - Links `gateway.model_version_pin` and `gateway.box1_triage_grant` directly to real `t3.sealed_act` records.
 * - Depends strictly on thin compiled ports (`ContextPort`, `MemoryPurgePort`, `ModelGatewayPort`, `TelemetryPort`)
 *   so `:memory-engine` internals can be swapped cleanly behind `ContextPort` with `0` edits to neighboring modules (`BT-12`).
 */
object Wave2UnifiedBoot {
    fun bootstrapAllFiveSchemas(
        cfg: PgConfig,
        periods: List<PeriodId>,
        reset: Boolean = true,
    ) {
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = reset)
        DatabasePool.preProvisionPeriods(cfg, periods)
        MemoryDatabaseBootstrap.bootstrapMemorySchema(cfg, resetMemorySchemas = reset)
        Layer1AccountingSchema.bootstrap(cfg, resetLayer1 = reset)
        GatewayDatabaseBootstrap.bootstrapGatewaySchema(cfg, resetGatewaySchema = reset)
        CpaAuditSchemaBootstrap.applyMigration(CpaAuditorPgConfig(base = cfg))
        MemoryDatabaseBootstrap.reapplyMemoryExtensionLockdown(cfg)
    }
}

class Wave2GoldenThreadComposite(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate,
    private val contextPort: ContextPort,
    private val memoryPurgePort: MemoryPurgePort,
    private val gatewayPort: ModelGatewayPort,
    private val telemetryPort: TelemetryPort,
    private val fxService: FxAccountingService,
    private val unwindEngine: CascadeUnwindEngine,
) {
    /**
     * Commits a real `t3.sealed_act` governance approval via `WriteGate` and persists
     * `gateway.model_version_pin.approval_act_id -> t3.sealed_act(act_id)` (`VS-08`).
     */
    fun pinGatewayModelLinkedToSealedAct(
        entityId: EntityId,
        cfoActor: ActorRef,
        period: PeriodId,
        modelSlot: ModelSlot,
        provider: CloudProvider,
        endpointRegion: String,
        modelOrigin: String,
        modelSnapshotId: String,
        quarterTag: String,
        pinnedFromUtc: Instant,
        pinnedUntilUtc: Instant,
        nowUtc: Instant = Instant.now(),
    ): Pair<UUID, ModelVersionPinRecord> {
        val approvalRes = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = cfoActor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "gw.quarterly_model_pin_approval",
                occurredOn = LocalDate.ofInstant(nowUtc, java.time.ZoneOffset.UTC),
                attributedPeriod = period,
                compartmentId = "FINANCE",
                uiLaneLabel = "5D",
                payload = mapOf(
                    "model_slot" to modelSlot.name,
                    "provider" to provider.name,
                    "endpoint_region" to endpointRegion,
                    "model_snapshot_id" to modelSnapshotId,
                    "quarter_tag" to quarterTag,
                ),
                nowUtc = nowUtc,
            ),
        )
        val pin = gatewayPort.pinQuarterlyModelVersion(
            entityId = entityId,
            modelSlot = modelSlot,
            provider = provider,
            endpointRegion = endpointRegion,
            modelOrigin = modelOrigin,
            modelSnapshotId = modelSnapshotId,
            quarterTag = quarterTag,
            pinnedFromUtc = pinnedFromUtc,
            pinnedUntilUtc = pinnedUntilUtc,
            approvalActId = approvalRes.t3ActId,
        )
        return approvalRes.t3ActId to pin
    }

    /**
     * Commits a real `t3.sealed_act` HUMAN approval via `WriteGate` and grants time-bound
     * Box 1 triage access linked via `gateway.box1_triage_grant.customer_approval_act_id -> t3.sealed_act(act_id)` (`VS-08`).
     */
    fun grantBox1TriageLinkedToSealedAct(
        entityId: EntityId,
        customerSeatActor: ActorRef,
        period: PeriodId,
        granteeEngineerId: String,
        purposeCode: String,
        duration: Duration,
        nowUtc: Instant = Instant.now(),
    ): Pair<UUID, Box1TriageGrant> {
        val approvalRes = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = customerSeatActor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "gw.box1_triage_grant_approval",
                occurredOn = LocalDate.ofInstant(nowUtc, java.time.ZoneOffset.UTC),
                attributedPeriod = period,
                compartmentId = "FINANCE",
                uiLaneLabel = "5D",
                payload = mapOf(
                    "grantee_engineer_id" to granteeEngineerId,
                    "purpose_code" to purposeCode,
                    "duration_seconds" to duration.seconds,
                ),
                nowUtc = nowUtc,
            ),
        )
        val grant = telemetryPort.grantTriageAccess(
            entityId = entityId,
            granteeEngineerId = granteeEngineerId,
            grantedByCustomerSeatId = requireNotNull(customerSeatActor.seatId) { "Customer actor must hold a seatId" },
            purposeCode = purposeCode,
            customerApprovalActId = approvalRes.t3ActId,
            duration = duration,
            nowUtc = nowUtc,
        )
        return approvalRes.t3ActId to grant
    }

    /**
     * Executes the full Golden Thread across `:memory-engine` (`ContextPort`) -> `:model-gateway-harness`
     * (`ModelGatewayPort` + `TelemetryPort`) -> `:layer1-accounting` (`FxAccountingService` + `WriteGate`).
     */
    fun executeGoldenThreadForeignAp(
        contextReq: AssembleContextRequest,
        apReq: ForeignApInvoiceRequest,
        workUnitId: String = "WU_FINANCE",
        workflowId: String = "FN-01",
        promptCachePolicy: PromptCachePolicy = PromptCachePolicy.UNCACHED_BASELINE_FIRST,
    ): GoldenThreadApOutcome {
        val ctx = contextPort.assembleContext(contextReq)
        val contextHash = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "entity_id" to ctx.entityId.value,
                    "policy_epoch" to ctx.policyEpoch,
                    "doc_ids" to ctx.retrievedDocs.map { it.docId.toString() },
                    "conflict_card_ids" to ctx.crossDeptConflictStubs.map { it.cardId },
                ),
            ),
        )
        val gwReq = GatewayInferenceRequest(
            entityId = apReq.entityId,
            workUnitId = workUnitId,
            workflowId = workflowId,
            staticZone1Prefix = "K-GAAP STATUTORY AP REVIEW STATIC PREFIX",
            promptTemplateSha256 = CanonicalJson.sha256Tagged("golden-thread-ap-v2"),
            dynamicZone2Body = mapOf(
                "counterparty_id" to apReq.counterpartyId,
                "currency" to apReq.foreignAmount.unitCode,
                "amount_minor" to apReq.foreignAmount.amountMinor,
                "context_doc_count" to ctx.retrievedDocs.size,
                "context_conflict_count" to ctx.crossDeptConflictStubs.size,
                "context_hash" to contextHash,
            ),
            nowUtc = apReq.nowUtc,
            promptCachePolicy = promptCachePolicy,
        )
        val gwResp = gatewayPort.invokeStateless(gwReq)
        val traceId = telemetryPort.persistBox1TraceAndSpend(
            req = gwReq,
            resp = gwResp,
            detailedTracePayload = mapOf(
                "golden_thread_stage" to "AP_FX_DRAFT_ASSIST",
                "context_hash" to contextHash,
                "context_doc_ids" to ctx.retrievedDocs.map { it.docId.toString() },
                "output_text" to gwResp.rawOutputText,
            ),
        )
        val apRes = fxService.postForeignApInvoice(apReq)
        return GoldenThreadApOutcome(
            contextResult = ctx,
            gatewayResponse = gwResp,
            box1TraceId = traceId,
            apResult = apRes,
        )
    }

    /**
     * Executes `r2d` cascade unwind across GL + all 3 Layer-1 side tables AND purges derived
     * memory lineage through the thin `MemoryPurgePort` on the caller's DB connection (`0` separate pool connections).
     */
    fun executeGoldenThreadUnwindWithMemoryPurge(
        entityId: EntityId,
        rootEventId: UUID,
        rootEventPeriod: PeriodId,
        actor: ActorRef,
        unwindPeriod: PeriodId,
        unwindReasonCode: String,
        taintedCardIds: List<String> = emptyList(),
        nowUtc: Instant = Instant.now(),
    ): GoldenThreadUnwindOutcome {
        val cascade = unwindEngine.executePreVatCascadeUnwind(
            entityId = entityId,
            rootEventId = rootEventId,
            rootEventPeriod = rootEventPeriod,
            actor = actor,
            unwindPeriod = unwindPeriod,
            unwindReasonCode = unwindReasonCode,
            nowUtc = nowUtc,
            inTxMemoryPurgeHook = { conn, entId, lineageEventIds ->
                memoryPurgePort.purgeForUnwindInTx(
                    conn = conn,
                    entityId = entId,
                    impactedEventIds = lineageEventIds,
                    taintedCardIds = taintedCardIds,
                )
            },
        )
        return GoldenThreadUnwindOutcome(cascadeResult = cascade, purgedMemoryDocs = cascade.purgedMemoryDocsCount)
    }

    companion object {
        fun createDefaultCoreService(writerPool: HikariDataSource, writeGate: WriteGate): KoreanAccountingCoreService =
            KoreanAccountingCoreService(writerPool, writeGate)
    }
}
