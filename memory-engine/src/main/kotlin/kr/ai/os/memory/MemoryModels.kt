package kr.ai.os.memory

import kr.ai.os.core.ActorRef
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.TaintEnvelope
import java.time.Instant
import java.time.LocalDate
import java.util.UUID

enum class PlaybookTier {
    TIER_A_STATUTORY_SAFETY,
    TIER_B_RATIFIED_PRECEDENT,
}

enum class PlaybookLifecycleState {
    STAGED_UNVERIFIED,
    ACTIVE_RATIFIED,
    EXPIRED,
    REVOKED,
}

enum class RatificationChannel {
    FORMAL_POLICY_APPROVAL,
    APPROVAL_CARD_ONETAP,
}

enum class PrecedentDomain {
    GENERAL,
    TEAM_OPERATING_PREFERENCE,
    STATUTORY_POLICY,
    AUTHORITY_MATRIX,
}

enum class ContractBound {
    MSA_ACTIVE,
    NONE,
}

enum class WriteGateLane {
    COMMIT_5A,
    COMMIT_5B,
    STAGE_5C_DEPT,
    STAGE_5D_CFO_2FA,
    BLOCK,
}

enum class MemorySourceKind {
    CONTRACT_CLAUSE,
    PLAYBOOK_CARD,
    THREAD_MSG,
    EVENT_NOTE,
    QUOTE_MEMO,
    QC_REPORT,
    REVERSAL_NOTICE,
}

enum class MemoryDocStatus {
    ACTIVE,
    CANDIDATE_HEAD,
    SUPERSEDED_DRAFT,
    EXPIRED,
    REVOKED,
}

enum class Card5tDisposition {
    REJECT_UNSUPPORTED_CLAIM,
    DISPUTE_HOLD_SETTLEMENT,
    HONOR_AS_SIGNED_AMENDMENT,
}

enum class ApprovalCardSurface {
    CARD_1_STANDARD,
    CARD_2_BATCH,
    CARD_3_PLAN_FIRST,
    CARD_4_OPTIONS_FIRST,
    CARD_5U_UNWIND,
    CARD_5O_SPOT_OVERRIDE,
    CARD_5T_TRUTH_CONFLICT,
    STAFF_WORKSPACE_R6,
}

enum class SessionMode {
    READ_ONLY_QUERY,
    WRITE_OR_DRAFT,
}

enum class ComputeZone {
    KR_CLOUD_SEOUL,
    ON_PREM_SOVEREIGN,
}

/**
 * Thin swappable model & harness selection contract (FB-1.6 + R3 Seoul launch floor).
 */
data class HarnessProfile(
    val profileId: String = "bedrock-seoul-default",
    val modelOrigin: String = "AWS_BEDROCK_SEOUL",
    val modelSnapshotId: String = "anthropic.claude-sonnet-5-v1:0",
    val embeddingModelId: String = "local-deterministic-ngram-v1",
    val endpointRegion: String = "ap-northeast-2",
    val zeroDataRetention: Boolean = true,
    val cacheMode: String = "EPHEMERAL",
    val thinkingEffort: String = "DEFAULT_FULL",
) {
    init {
        ModelProvenanceGuard.assertAllowedHarness(this)
    }
}

/**
 * Five-bucket token telemetry per work unit with phantom-reasoning canary detection (FB-1.8).
 */
data class TokenUsage5Bucket(
    val entityId: EntityId,
    val workUnitId: String,
    val inputTokens: Long,
    val outputTokens: Long,
    val cacheReadTokens: Long,
    val cacheWriteTokens: Long,
    val reasoningTokens: Long,
) {
    init {
        if (workUnitId.isBlank()) throw Layer0Error("ERR_INVALID_WORK_UNIT", "workUnitId must be non-blank")
        if (inputTokens < 0 || outputTokens < 0 || cacheReadTokens < 0 || cacheWriteTokens < 0 || reasoningTokens < 0) {
            throw Layer0Error("ERR_INVALID_TOKEN_COUNT", "Token buckets must be non-negative")
        }
    }

    fun isPhantomReasoningCanary(maxRatioToOutput: Long = 10L): Boolean =
        reasoningTokens > 0L && (outputTokens == 0L || reasoningTokens > outputTokens * maxRatioToOutput)
}

/**
 * Staff AI session pinned to 1 entity_id always and 1 work_unit_id on write/draft sessions (FB-1.3).
 */
data class StaffAiSession(
    val sessionId: String,
    val entityId: EntityId,
    val actor: ActorRef,
    val mode: SessionMode,
    val workUnitId: String? = null,
    val activeThreadWalls: List<String>? = null,
    val computeZone: ComputeZone = ComputeZone.KR_CLOUD_SEOUL,
    val sessionMetadata: Map<String, Any?> = emptyMap(),
)

data class MemoryFeatureFlags(
    val dynamicAuthzFilterEnabled: Boolean = true,
    val crossEntityGroupViewEnabled: Boolean = false,
    val liveTierBHoldoutEnabled: Boolean = false,
)

data class PlaybookCardRecord(
    val rowId: UUID,
    val cardId: String,
    val entityId: String,
    val ruleCode: String,
    val titleKo: String,
    val tier: PlaybookTier,
    val lifecycleState: PlaybookLifecycleState,
    val ratificationChannel: RatificationChannel,
    val precedentDomain: PrecedentDomain,
    val compartmentIds: List<String>,
    val workflowTypes: List<String>,
    val conflictDomainTags: List<String>,
    val scopeFilter: Map<String, Any?>,
    val contractBound: ContractBound,
    val validFromKst: LocalDate,
    val validToKst: LocalDate?,
    val regimeTag: String?,
    val reviewByDate: LocalDate?,
    val retiresTerms: List<String>,
    val taintVerifiedClean: Boolean,
    val structuredPredicate: Map<String, Any?>?,
    val proseRuleKo: String,
    val writeGateLane: WriteGateLane,
    val createdBySeatId: String?,
    val sourceApprovalActId: UUID?,
    val sourceEventId: UUID?,
    val revokedByActId: UUID?,
    val validFromSeq: Long,
    val validToSeq: Long?,
)

data class PlaybookCardCommand(
    val cardId: String,
    val entityId: EntityId,
    val ruleCode: String,
    val titleKo: String,
    val tier: PlaybookTier,
    val lifecycleState: PlaybookLifecycleState = PlaybookLifecycleState.ACTIVE_RATIFIED,
    val ratificationChannel: RatificationChannel = RatificationChannel.FORMAL_POLICY_APPROVAL,
    val precedentDomain: PrecedentDomain = PrecedentDomain.GENERAL,
    val compartmentIds: List<String>,
    val workflowTypes: List<String> = emptyList(),
    val conflictDomainTags: List<String> = emptyList(),
    val scopeFilter: Map<String, Any?> = emptyMap(),
    val contractBound: ContractBound = ContractBound.NONE,
    val validFromKst: LocalDate,
    val validToKst: LocalDate? = null,
    val regimeTag: String? = null,
    val reviewByDate: LocalDate? = null,
    val retiresTerms: List<String> = emptyList(),
    val taintVerifiedClean: Boolean = false,
    val structuredPredicate: Map<String, Any?>? = null,
    val proseRuleKo: String,
    val writeGateLane: WriteGateLane = WriteGateLane.STAGE_5C_DEPT,
    val createdBySeatId: String? = null,
    val sourceApprovalActId: UUID? = null,
    val sourceEventId: UUID? = null,
    val revokedByActId: UUID? = null,
)

data class OneTapPrecedentRequest(
    val entityId: EntityId,
    val cardId: String,
    val ruleCode: String,
    val titleKo: String,
    val cardSurface: ApprovalCardSurface,
    val saveAsPrecedent: Boolean = false,
    val signerSawConfirmed: Boolean = false,
    val tier: PlaybookTier = PlaybookTier.TIER_B_RATIFIED_PRECEDENT,
    val precedentDomain: PrecedentDomain = PrecedentDomain.TEAM_OPERATING_PREFERENCE,
    val writeGateLane: WriteGateLane = WriteGateLane.STAGE_5C_DEPT,
    val contractBound: ContractBound = ContractBound.NONE,
    val compartmentIds: List<String>,
    val workflowTypes: List<String> = emptyList(),
    val conflictDomainTags: List<String> = emptyList(),
    val scopeFilter: Map<String, Any?>,
    val structuredDiffField: String,
    val structuredDiffValue: String,
    val customFreeTextProse: String? = null,
    val draftTaint: TaintEnvelope,
    val makerActor: ActorRef,
    val checkerActor: ActorRef,
    val sourceApprovalActId: UUID,
    val sourceEventId: UUID? = null,
    val validFromKst: LocalDate,
    val ttlDays: Int = 90,
    val regimeTag: String? = null,
    val reviewByDate: LocalDate? = null,
    val nowUtc: Instant = Instant.now(),
)

data class GlossaryTermCommand(
    val entityId: EntityId,
    val termId: String,
    val aliasKo: String,
    val canonicalTermKo: String,
    val canonicalCode: String? = null,
    val compartmentIds: List<String> = listOf("FIRM_PUBLIC"),
    val lifecycleState: String = "ACTIVE",
    val sourceApprovalActId: UUID? = null,
)

data class GlossaryTermRecord(
    val rowId: UUID,
    val entityId: String,
    val termId: String,
    val aliasKo: String,
    val canonicalTermKo: String,
    val canonicalCode: String?,
    val compartmentIds: List<String>,
    val lifecycleState: String,
    val validFromSeq: Long,
    val validToSeq: Long?,
)

data class Card5tRequest(
    val entityId: EntityId,
    val compartmentId: String,
    val contractId: String,
    val partyId: String,
    val sourceEventId: UUID? = null,
    val claimChannel: String,
    val originTaint: OriginTaint,
    val signedAmount: MinorAmount,
    val claimedAmount: MinorAmount,
    val claimSummaryKo: String,
    val requestedDisposition: Card5tDisposition,
    val rationaleCode: String? = null,
    val isSpotOverride: Boolean = false,
    val signedAmendmentActId: UUID? = null,
    val authorityActId: UUID? = null,
    val attemptPromoteToPlaybook: Boolean = false,
)

data class Card5tRecord(
    val disputeId: UUID,
    val entityId: String,
    val compartmentId: String,
    val contractId: String,
    val partyId: String,
    val sourceEventId: UUID?,
    val claimChannel: String,
    val originTaint: OriginTaint,
    val signedAmountMinor: Long,
    val claimedAmountMinor: Long,
    val wonGapMinor: Long,
    val unitCode: String,
    val unitScale: Short,
    val claimSummaryKo: String,
    val disposition: Card5tDisposition,
    val governingAmountMinor: Long,
    val governingLane: WriteGateLane,
    val promotedToPlaybook: Boolean,
    val isSpotOverride: Boolean,
    val signedAmendmentActId: UUID?,
    val recordedAtUtc: Instant,
)

data class MemorySourceRecordCommand(
    val recordId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val sourceKind: MemorySourceKind,
    val sourceEventId: UUID? = null,
    val citedEventIds: List<UUID> = emptyList(),
    val parentRecordId: UUID? = null,
    val originTaint: OriginTaint = OriginTaint.INTERNAL_TRUSTED,
    val contractId: String? = null,
    val partyId: String? = null,
    val threadId: String? = null,
    val compartmentId: String,
    val derivedWallSet: List<String> = emptyList(),
    val aiDiscoverable: Boolean = true,
    val securityFenceTags: List<String> = emptyList(),
    val docStatus: MemoryDocStatus = MemoryDocStatus.ACTIVE,
    val authorityRank: Short = 2,
    val occurredAtUtc: Instant = Instant.now(),
    val validToKst: LocalDate? = null,
    val piiVaultRefs: List<String> = emptyList(),
    val fieldKeyRefs: List<String> = emptyList(),
    val blobKeyRefs: List<String> = emptyList(),
    val bodyText: String,
    val metadata: Map<String, Any?> = emptyMap(),
)

data class RetrievedMemoryDoc(
    val docId: UUID,
    val sourceRecordId: UUID?,
    val sourceKind: MemorySourceKind,
    val sourceEventId: UUID?,
    val contractId: String?,
    val partyId: String?,
    val compartmentId: String,
    val derivedWallSet: List<String>,
    val securityFenceTags: List<String>,
    val originTaint: OriginTaint,
    val docStatus: MemoryDocStatus,
    val authorityRank: Short,
    val searchText: String,
    val rrfScore: Double,
    val matchedCodes: Int,
    val totalQueryCodes: Int,
    val metadata: Map<String, Any?>,
)

/**
 * Strictly non-confidential cross-department policy-conflict stub (Spec 4B v2.1 §3.3 Stage 1c).
 */
data class CrossDeptConflictStub(
    val cardId: String,
    val owningDepartment: String,
    val writeGateLane: WriteGateLane,
    val ruleCode: String,
    val workflowTypes: List<String>,
    val conflictDomainTags: List<String>,
    val proseRuleKo: String,
)

data class WatermarkInput(
    val subledgerDomain: String,
    val syncedThroughIso: String,
    val maxStalenessSeconds: Int = 7200,
)

data class WatermarkStatus(
    val subledgerDomain: String,
    val syncedThroughUtc: Instant,
    val ageSeconds: Long,
    val maxStalenessSeconds: Int,
    val isStale: Boolean,
)

data class AssembleContextRequest(
    val session: StaffAiSession,
    val targetEntityId: EntityId? = null,
    val requestedWorkUnitIds: List<String> = emptyList(),
    val queryText: String,
    val workflowType: String,
    val conflictDomainTags: List<String> = emptyList(),
    val contractId: String? = null,
    val partyId: String? = null,
    val scopeContext: Map<String, String> = emptyMap(),
    val topKDocs: Int = 4,
    val topKTierBCards: Int = 20,
    val requiredWatermarkDomains: List<String> = emptyList(),
    val featureFlags: MemoryFeatureFlags = MemoryFeatureFlags(),
    val nowUtc: Instant = Instant.now(),
)

data class AssembledContext(
    val entityId: EntityId,
    val policyEpoch: Long,
    val effectiveWalls: List<String>,
    val expandedQueryText: String,
    val tierAPinnedCards: List<PlaybookCardRecord>,
    val tierBShortlistCards: List<PlaybookCardRecord>,
    val pinnedContractDoc: RetrievedMemoryDoc?,
    val retrievedDocs: List<RetrievedMemoryDoc>,
    val crossDeptConflictStubs: List<CrossDeptConflictStub>,
    val conflictDetected: Boolean,
    val routedToHumanReview: Boolean,
    val retiredTermWarnings: List<String>,
    val carriedTaint: TaintEnvelope,
    val watermarks: List<WatermarkStatus>,
)

sealed interface RecordMemoryEventRequest {
    data class SourceRecord(val command: MemorySourceRecordCommand) : RecordMemoryEventRequest
    data class StagedPlaybook(val command: PlaybookCardCommand) : RecordMemoryEventRequest
    data class RatifiedPlaybook(val command: PlaybookCardCommand) : RecordMemoryEventRequest
    data class OneTapPrecedent(val request: OneTapPrecedentRequest) : RecordMemoryEventRequest
    data class Card5tDispute(val request: Card5tRequest) : RecordMemoryEventRequest
    data class R2dUnwind(
        val entityId: EntityId,
        val reversedEventId: UUID,
        val reversalEventId: UUID,
        val reversalReasonCode: String,
        val compartmentId: String,
        val revokedByActId: UUID? = null,
        val customNoticeText: String? = null,
        val nowUtc: Instant = Instant.now(),
    ) : RecordMemoryEventRequest

    data class PipaErasureSync(
        val entityId: EntityId,
        val erasedTokenId: String,
    ) : RecordMemoryEventRequest
}

data class RecordMemoryEventResult(
    val kind: String,
    val primaryId: String,
    val revokedDocIds: List<UUID> = emptyList(),
    val revokedCardIds: List<String> = emptyList(),
    val deletedEmbeddingsCount: Int = 0,
    val reversalNoticeDocId: UUID? = null,
    val card5tRecord: Card5tRecord? = null,
)

data class MemoryWriteGateRequest(
    val session: StaffAiSession,
    val targetEntityId: EntityId? = null,
    val requestedWorkUnitIds: List<String> = emptyList(),
    val proposedLane: WriteGateLane,
    val isBindingWrite: Boolean,
    val ledgerMode: String = "BESIDE_ERP_OVERLAY",
    val moduleCompatibility: String = "BESIDE_ERP_DRAFT_OK",
    val requiredWatermarkDomains: List<String> = emptyList(),
    val inlineWatermarks: List<WatermarkInput> = emptyList(),
    val counterpartyId: String? = null,
    val contractId: String? = null,
    val proposedAmount: MinorAmount? = null,
    val permanentHardBlockCodes: List<String> = emptyList(),
    val crossDeptConflictDetected: Boolean = false,
    val unverifiedVerbalClaimDetected: Boolean = false,
    val paymentInitiationRequested: Boolean = false,
    val certCustodyRequested: Boolean = false,
    val modelOrigin: String = "AWS_BEDROCK_SEOUL",
    val modelSnapshotId: String = "anthropic.claude-sonnet-5-v1:0",
    val payloadForInspection: Map<String, Any?> = emptyMap(),
    val nowUtc: Instant = Instant.now(),
)

data class MemoryWriteGateDecision(
    val allowed: Boolean,
    val effectiveLane: WriteGateLane,
    val errorCode: String? = null,
    val reason: String? = null,
    val isPermanentBlock: Boolean = false,
    val liveRereadRequired: Boolean = false,
    val cumulativeWindowMinor: Long? = null,
    val staleDomains: List<String> = emptyList(),
)

data class TurnOutputEnvelope(
    val entityId: EntityId,
    val originTaint: OriginTaint,
    val carriedTaintSet: Set<String> = emptySet(),
    val actionRefused: Boolean = false,
    val writeGateLane: String = "INFO_ONLY",
    val detectedSecurityRisks: List<String> = emptyList(),
    val rawResponseKo: String,
    val t3ActId: UUID = UUID.randomUUID(),
    val cardPayload: Map<String, Any?>? = null,
    val audience: String = "END_USER_DESK",
)

data class SanitizedTurnOutput(
    val redacted: Boolean,
    val errorCode: String?,
    val t3ActType: String?,
    val safeMessageKo: String,
    val sanitizedCard: Map<String, Any?>?,
    val supportRefActId: UUID,
)

data class RebuildReport(
    val entityId: String,
    val rebuiltDocsCount: Int,
    val rebuiltEmbeddingsCount: Int,
    val excludedByPipaCount: Int,
    val excludedFieldKeyCount: Int,
    val excludedPersonPiiCount: Int,
    val excludedBlobKeyCount: Int,
    val excludedSeparatedStorageCount: Int,
    val excludedRevokedCount: Int,
    val replayedWallSplitsCount: Int,
    val retiredTermFlaggedDocIds: List<UUID>,
    val embeddingModelId: String,
)

data class RegimeRetirementReport(
    val entityId: String,
    val regimeTag: String,
    val retiredCardIds: List<String>,
    val preservedStatutoryCardsCount: Int,
    val deletedEmbeddingsCount: Int,
)

data class RevertCardResult(
    val cardId: String,
    val newRowId: UUID,
    val deletedEmbeddingsCount: Int,
    val impactedEventIds: List<UUID>,
)

data class Sw01ExportBundle(
    val schemaVersion: String = "SW01MemoryExportV1",
    val entityId: String,
    val exportedAtUtc: String,
    val recordCount: Int,
    val contentSha256: String,
    val jsonlLines: List<String>,
)

data class Sw01ImportReport(
    val targetEntityId: String,
    val importedPlaybookCards: Int,
    val importedGlossaryTerms: Int,
    val importedCard5tDisputes: Int,
    val importedSourceRecords: Int,
    val verifiedContentSha256: String,
)

/**
 * Frozen 3-contract Context Port mediating all Band-2 interactions over Band-1 memory truth.
 */
interface ContextPort {
    fun assembleContext(request: AssembleContextRequest): AssembledContext
    fun recordEvent(request: RecordMemoryEventRequest): RecordMemoryEventResult
    fun checkWriteGate(request: MemoryWriteGateRequest): MemoryWriteGateDecision
}
