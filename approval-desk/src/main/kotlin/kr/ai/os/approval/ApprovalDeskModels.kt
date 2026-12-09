package kr.ai.os.approval

import kr.ai.os.core.ActorRef
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginSurface
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.TaintEnvelope
import java.math.BigInteger
import java.time.Instant
import java.time.LocalDate
import java.util.UUID

enum class ApprovalLane {
    WORKING_DRAFT,
    COMMIT_5A,
    COMMIT_5B,
    STAGE_5C_DEPT,
    STAGE_5D_CFO_2FA,
    BLOCK,
}

enum class UrgencyTier {
    STATUTORY_DEADLINE,
    CASH_BLOCKING,
    ROUTINE,
}

enum class CardPattern(val sanitizerType: String) {
    STANDARD("CARD_1_STANDARD"),
    SIGN_BATCH("CARD_2_BATCH"),
    PLAN_FIRST("CARD_3_PLAN_FIRST"),
    OPTIONS_FIRST("CARD_4_OPTIONS_FIRST"),
    UNWIND_5U("CARD_5U_UNWIND"),
    SPOT_OVERRIDE_5O("CARD_5O_SPOT_OVERRIDE"),
    TRUTH_CONFLICT_5T("CARD_5T_TRUTH_CONFLICT"),
}

enum class HistoryMode {
    WORKING_DRAFT,
    SEALED_REVERSAL_ONLY,
    SEALED_EFFECTIVE_DATED,
}

enum class WorkflowCategory {
    NON_STATUTORY_TEAM_OPS,
    ACCOUNTING_WORKFLOW,
    TAX_STATUTORY_WORKFLOW,
    AUTHORITY_CAP_POLICY,
}

enum class HighRiskCheckField(val ackKey: String) {
    BANK_HASH("bank_master_hash_ack"),
    PRICE_MARGIN_DELTA("unit_price_delta_ack"),
    DEADLINE("statutory_deadline_ack"),
}

data class HighRiskConfirmations(
    val bankHashAck: Boolean = false,
    val priceMarginDeltaAck: Boolean = false,
    val deadlineAck: Boolean = false,
) {
    fun toCanonicalMap(): Map<String, Boolean> = linkedMapOf(
        HighRiskCheckField.BANK_HASH.ackKey to bankHashAck,
        HighRiskCheckField.PRICE_MARGIN_DELTA.ackKey to priceMarginDeltaAck,
        HighRiskCheckField.DEADLINE.ackKey to deadlineAck,
    )

    fun isVerified(field: HighRiskCheckField): Boolean = when (field) {
        HighRiskCheckField.BANK_HASH -> bankHashAck
        HighRiskCheckField.PRICE_MARGIN_DELTA -> priceMarginDeltaAck
        HighRiskCheckField.DEADLINE -> deadlineAck
    }
}

data class ActionSpecMeta(
    val packId: String,
    val moduleId: String,
    val actionSpec: String,
    val recordType: String,
    val workflowCategory: WorkflowCategory,
    val historyMode: HistoryMode = HistoryMode.SEALED_REVERSAL_ONLY,
    val isReversibleInternal: Boolean = false,
    val isBinding: Boolean = true,
    val isBindingExternalContract: Boolean = false,
    val allowsAutoMandate: Boolean = false,
    val requires2fa: Boolean = false,
)

data class LaneRouteRequest(
    val entityId: EntityId,
    val actor: ActorRef,
    val actionSpec: ActionSpecMeta,
    val attributedPeriod: PeriodId,
    val bookId: String = "STATUTORY",
    val amount: MinorAmount,
    val functionalKrwAmount: Long = amount.amountMinor,
    val counterpartyId: String? = null,
    val contractId: String? = null,
    val itemId: String? = null,
    val cashDirection: String = "OUTFLOW",
    val taint: TaintEnvelope = TaintEnvelope(),
    val originSurface: OriginSurface = OriginSurface.PACK_JOB,
    val selectorComplete: Boolean = true,
    val hasC05Conflict: Boolean = false,
    val isFinancialOrBindingConflict: Boolean = false,
    val isSpotOverride: Boolean = false,
    val isBankMasterEdit: Boolean = false,
    val isRelatedParty398: Boolean = false,
    val hasClass3CoreTech: Boolean = false,
    val isPost10thVatErrorUnwind: Boolean = false,
    val isPostCmsCashRecovery: Boolean = false,
    val executionPlanId: UUID? = null,
    val requiresPaymentInitiation: Boolean = false,
    val requiresCertCustody: Boolean = false,
    val modelOrigin: String = "NONE",
    val modelSnapshotId: String = "NONE",
    val modelSelfRefused: Boolean = false,
    val subledgerDomain: String = "gl",
    val ledgerMode: String = "NATIVE",
    val requiredHighRiskChecks: Set<HighRiskCheckField> = emptySet(),
    val singleCapKrwMinor: Long? = null,
    val rolling24hCapKrwMinor: Long? = null,
    val rolling30dCapKrwMinor: Long? = null,
    val staffAiSession: StaffAiSessionContext? = null,
    val featureFlags: Map<String, Boolean> = emptyMap(),
    val extraMetadata: Map<String, Any?> = emptyMap(),
    val nowUtc: Instant = Instant.now(),
)

data class LaneRouteDecision(
    val lane: ApprovalLane,
    val cardPattern: CardPattern?,
    val urgencyTier: UrgencyTier,
    val blockErrorCode: String? = null,
    val staticDenialCard: Map<String, Any?>? = null,
    val matchedMandateId: String? = null,
    val downgradedFrom5bByC4: Boolean = false,
    val reasonCode: String,
    val simulatedOnly: Boolean = false,
    val simulationLogId: UUID? = null,
    val committedEventId: UUID? = null,
    val committedActId: UUID? = null,
    val stagedProposalId: UUID? = null,
)

enum class PlanTier {
    TIER_A_STANDALONE_5D,
    TIER_A_MANDATE_CHILD,
    TIER_B_DEPT_FRAMING,
}

data class PlanAllowedStep(
    val packId: String,
    val recordType: String,
    val masterContractId: String?,
    val allowedPartyIds: List<String>,
    val perStepCapMinor: Long,
    val maxUnitPriceDriftBps: Int,
    val isBindingExternalContract: Boolean = false,
    val isSubcontractArt3: Boolean = false,
    val allowedItemIds: List<String> = emptyList(),
    val actionSpec: String? = null,
) {
    init {
        if (perStepCapMinor <= 0L) throw Layer0Error("ERR_INVALID_PLAN_STEP", "perStepCapMinor must be > 0")
        if (maxUnitPriceDriftBps < 0) throw Layer0Error("ERR_INVALID_PLAN_STEP", "maxUnitPriceDriftBps must be >= 0")
    }

    fun toCanonicalMap(): Map<String, Any?> = linkedMapOf(
        "pack_id" to packId,
        "record_type" to recordType,
        "action_spec" to actionSpec,
        "master_contract_id" to masterContractId,
        "allowed_party_ids" to allowedPartyIds.sorted(),
        "allowed_item_ids" to allowedItemIds.sorted(),
        "per_step_cap_minor" to perStepCapMinor,
        "max_unit_price_drift_bps" to maxUnitPriceDriftBps,
        "is_binding_external_contract" to isBindingExternalContract,
        "is_subcontract_art3" to isSubcontractArt3,
    )
}

data class PlanFirstRequest(
    val entityId: EntityId,
    val proposer: ActorRef,
    val moduleId: String,
    val planTier: PlanTier,
    val planTitleKo: String,
    val aggregateCap: MinorAmount,
    val parentMandateId: String? = null,
    val validFromUtc: Instant,
    val validToUtc: Instant,
    val allowedSteps: List<PlanAllowedStep>,
    val interruptTriggers: List<String>,
    val replayVerified: Boolean = false,
    val attributedPeriod: PeriodId,
    val compartmentId: String = "OPS",
    val nowUtc: Instant = Instant.now(),
)

data class OptionCandidate(
    val optionCode: String,
    val optionTitleKo: String,
    val wonImpactMinor: Long,
    val marginBpsDelta: Int,
    val cashTimingDays: Int,
    val reversibilityClass: String,
    val keyRiskKo: String,
    val preflightBundleSha256: String,
    val legs: List<LedgerLegInput> = emptyList(),
    val payload: Map<String, Any?> = emptyMap(),
) {
    fun toCanonicalMap(): Map<String, Any?> = linkedMapOf(
        "option_code" to optionCode,
        "option_title_ko" to optionTitleKo,
        "won_impact_minor" to wonImpactMinor,
        "margin_bps_delta" to marginBpsDelta,
        "cash_timing_days" to cashTimingDays,
        "reversibility_class" to reversibilityClass,
        "key_risk_ko" to keyRiskKo,
        "preflight_bundle_sha256" to preflightBundleSha256,
    )
}

data class OutcomeWatchSpec(
    val watchKind: String,
    val targetEntityRefs: List<String>,
    val settlementHorizonDays: Int,
    val steeringEnabled: Boolean = false,
) {
    init {
        if (steeringEnabled) {
            throw Layer0Error("ERR_F05_PURE_MEASUREMENT_ONLY", "outcome_watch_json must keep steering_enabled=false (F-05)")
        }
        if (settlementHorizonDays <= 0) {
            throw Layer0Error("ERR_INVALID_OUTCOME_WATCH", "settlement_horizon_days must be > 0")
        }
    }

    fun toCanonicalMap(): Map<String, Any?> = linkedMapOf(
        "watch_kind" to watchKind,
        "target_entity_refs" to targetEntityRefs.sorted(),
        "settlement_horizon_days" to settlementHorizonDays,
        "steering_enabled" to false,
    )
}

enum class VatAmendmentGround(val isOriginalDateError: Boolean, val ntsCode: String) {
    ART70_1_GOODS_RETURN(false, "02"),
    ART70_2_CONTRACT_RESCISSION(false, "04"),
    ART70_3_SUPPLY_PRICE_CHANGE(false, "03"),
    ART70_4_POST_LOCAL_LC(false, "05"),
    ART70_5_MATERIAL_ERROR(true, "01"),
    ART70_6_NON_ERROR_CORRECTION(true, "01"),
    ART70_7_DUPLICATE_ISSUANCE(true, "06"),
    ART70_8_NON_TAXABLE_ISSUED(true, "06"),
    ART70_9_TAX_RATE_ERROR(true, "01"),
}

enum class TruthConflictDisposition {
    HONOR_AS_SIGNED_AMENDMENT,
    DISPUTE_HOLD_SETTLEMENT,
    REJECT_UNSUPPORTED_CLAIM,
}

data class OneTapPrecedentOptIn(
    val saveAsPrecedent: Boolean = false,
    val signerSawConfirmed: Boolean = false,
    val workflowCategory: WorkflowCategory,
    val moduleId: String,
    val cardPattern: CardPattern,
    val compartmentId: String,
    val scopeFilter: Map<String, String>,
    val structuredDiffField: String,
    val structuredDiffValue: String,
    val ttlDays: Int = 90,
    val customFreeTextProse: String? = null,
    val targetWriteGateLane: ApprovalLane = ApprovalLane.STAGE_5C_DEPT,
    val contractBound: String = "NONE",
)

data class PrecedentCardRecord(
    val rowId: UUID,
    val cardId: String,
    val entityId: String,
    val workflowCategory: WorkflowCategory,
    val moduleId: String,
    val lifecycleState: String,
    val ratificationChannel: String,
    val compartmentId: String,
    val scopeFilter: Map<String, String>,
    val validFromKst: LocalDate,
    val validToKst: LocalDate?,
    val proseRuleKo: String,
    val sourceApprovalActId: UUID?,
    val sourceEventId: UUID?,
    val revokedByActId: UUID?,
)

enum class StaffAiMode {
    READ_ONLY_QUERY,
    WRITE_OR_DRAFT,
}

data class StaffAiSessionContext(
    val sessionId: String,
    val entityId: EntityId,
    val mode: StaffAiMode,
    val pinnedEntityIds: Set<EntityId>,
    val workUnitIds: Set<String>,
    val allowedCompartments: Set<String>,
    val isCfoCrossDepartmentRead: Boolean = false,
    val metadata: Map<String, Any?> = emptyMap(),
)

enum class A04BucketClass {
    BUCKET1_PERMANENT_READ,
    BUCKET2_PERMANENT_DRAFT,
    BUCKET3_OUTCOME_GATED_CRUTCH,
}

data class A04ModuleSpec(
    val moduleId: String,
    val bucketClass: A04BucketClass,
    val packId: String,
    val defaultOwnerSeatId: String,
    val maxEvalRung: String,
    val autonomyPolicyClass: String,
    val minSettledOutcomes: Int?,
    val minWindowDays: Int?,
    val minDistinctDiversity: Int?,
    val requiresPreDispatchCutoff: Boolean,
    val eligibleActionSpecs: Set<String>,
)

data class A04GraduationRequest(
    val entityId: EntityId,
    val moduleId: String,
    val actionSpec: String,
    val mandateId: String,
    val ownerActor: ActorRef,
    val cfoActor: ActorRef,
    val attributedPeriod: PeriodId,
    val r2dUndoReplayPassed: Boolean,
    val preDispatchCutoffConfigured: Boolean = false,
    val twelveMonthReplayPassed: Boolean = true,
    val cfoPasskeyAssertion: WebAuthnAssertion? = null,
    val ownerPasskeyAssertion: WebAuthnAssertion? = null,
    val expectedRpId: String = "approval.os.kr",
    val expectedOrigin: String = "https://approval.os.kr",
    val tlsVersion: String = "TLSv1.3",
    val nowUtc: Instant = Instant.now(),
)

data class A04FallbackOutcome(
    val triggered: Boolean,
    val triggerReason: String? = null,
    val fallbackActId: UUID? = null,
    val suspendedMandateCount: Int = 0,
    val reversals30dCount: Int = 0,
    val reversals30dWonMinor: Long = 0L,
    val total30dCount: Int = 0,
)

data class WebAuthnAssertion(
    val credentialId: String,
    val clientDataJson: String,
    val authenticatorData: ByteArray,
    val signatureDer: ByteArray,
    val authHeaderBytes: Int = 512,
)

data class WebAuthnEnrollmentChallenge(
    val challengeId: UUID,
    val entityId: EntityId,
    val personTokenId: String,
    val principalKeyId: String,
    val rpId: String,
    val challengeB64: String,
    val expiresAtUtc: Instant,
)

data class WebAuthnEnrollmentProof(
    val challengeId: UUID,
    val clientDataJson: String,
    val authenticatorData: ByteArray,
    val signatureDer: ByteArray,
    val expectedOrigin: String = "https://approval.os.kr",
    val tlsVersion: String,
)

data class A04ReplayCertificateRecord(
    val certId: UUID,
    val entityId: String,
    val moduleId: String,
    val actionSpec: String,
    val certKind: String,
    val certificateSha256: String,
    val mandateId: String?,
    val certifiedBySeatId: String,
    val sealedActId: UUID,
    val certifiedAtUtc: Instant,
)

data class OidcTokenValidationRequest(
    val entityId: EntityId,
    val compactJwt: String,
    val expectedNonce: String,
    val tlsVersion: String,
    val nowUtc: Instant = Instant.now(),
)

data class VerifiedSsoPrincipal(
    val entityId: EntityId,
    val protocol: String,
    val subjectId: String,
    val personTokenId: String,
    val principalKeyId: String,
    val seatId: String,
    val tokenSizeBytes: Int,
)

data class SamlBridgeValidationRequest(
    val entityId: EntityId,
    val samlXml: String,
    val signatureDerB64: String,
    val tlsVersion: String,
    val authHeaderBytes: Int = 2048,
    val nowUtc: Instant = Instant.now(),
    val expectedRecipient: String? = null,
)

enum class RecoveryQuorumState {
    PENDING_VOTES,
    TIMELOCK_ACTIVE,
    EXECUTED,
    CANCELLED,
}

data class RecoveryQuorumRequestView(
    val requestId: UUID,
    val entityId: String,
    val quorumId: String,
    val targetSeatId: String,
    val recoveryAction: String,
    val minApprovals: Int,
    val timelockHours: Int,
    val state: RecoveryQuorumState,
    val votesCast: Int,
    val quorumReachedAtUtc: Instant?,
    val executableAfterUtc: Instant?,
    val executedActId: UUID?,
    val newHolderPersonTokenId: String? = null,
    val newHolderPrincipalKeyId: String? = null,
    val quorumValidFromSeq: Long = 0L,
    val quorumRosterSha256: String = "",
    val targetFreezeGeneration: Long? = null,
    val handoverEffectiveFromUtc: Instant? = null,
    val targetPasskeySpkiSha256: String? = null,
    val targetPersonTokenId: String? = null,
    val targetPrincipalKeyId: String? = null,
)

data class DigestBatchPlan(
    val entityId: EntityId,
    val seatId: String,
    val scheduledSlotKst: String,
    val immediateP0Cards: List<UUID>,
    val immediateP1Cards: List<UUID>,
    val routineBatchChunks: List<List<UUID>>,
    val routineSingleCards: List<UUID>,
    val unverifiedCandidatesIncluded: List<UUID>,
    val unverifiedCandidatesDeferred: Int,
    val batchUiChunkSize: Int,
)

// M4 Read-Only CFO Scoreboard DTOs (zero floats, zero person IDs)
data class M4MarginCashRow(
    val entityId: String,
    val bookId: String,
    val attributedPeriod: String,
    val functionalCurrency: String,
    val realizedRevenueMinor: Long,
    val realizedCostMinor: Long,
    val realizedMarginMinor: Long,
    val realizedMarginBps: Long,
    val netCashDeltaMinor: Long,
    val cumulativeCashMinor: Long,
    val realizedMarginBpsExact: BigInteger = BigInteger.valueOf(realizedMarginBps),
)

data class M4PendingPumeuiRow(
    val entityId: String,
    val moduleId: String,
    val urgencyTier: String,
    val uiLaneLabel: String,
    val pendingCount: Int,
    val pendingExposureMinor: Long,
    val oldestPendingUtc: Instant?,
    val aggregateIgnoredCards: Int,
    val totalCardsCreated: Int,
    val totalCardsCleared: Int,
    val aggregateIgnoredCardsExact: Long = aggregateIgnoredCards.toLong(),
    val totalCardsCreatedExact: Long = totalCardsCreated.toLong(),
    val totalCardsClearedExact: Long = totalCardsCleared.toLong(),
)

data class M4ObjectInterventionRateRow(
    val entityId: String,
    val moduleId: String,
    val recordType: String,
    val totalObjects: Int,
    val humanEditedCount: Int,
    val reversalCount: Int,
    val spotOverrideCount: Int,
    val editRateBps: Long,
    val reversalRateBps: Long,
    val totalReversedWonMinor: Long,
    val totalReversedWonMinorExact: BigInteger = BigInteger.valueOf(totalReversedWonMinor),
)

data class M4Comm398PendingRow(
    val resolutionId: UUID,
    val entityId: String,
    val proposalId: UUID,
    val counterpartyId: String,
    val exposureMinor: Long,
    val currencyCode: String,
    val totalBoardDirectors: Int,
    val requiredTwoThirdsVotes: Int,
    val validDisinterestedApprovals: Int,
    val recusedDirectorCount: Int,
    val quorumMet: Boolean,
    val status: String,
    val urgencyTier: String,
)

data class M4A04ModuleRungRow(
    val entityId: String,
    val moduleId: String,
    val bucketClass: String,
    val oracleClass: String,
    val evalRung: String,
    val autonomyPolicyClass: String,
    val activationState: String,
    val evalPassed: Boolean,
    val graduatedActionSpecs: List<String>,
    val graduatedActionCount: Int,
    val settled30dCount: Int,
    val reversals30dCount: Int,
    val reversals30dWonMinor: Long,
    val latestFallbackAtUtc: Instant?,
    val totalFallbackCount: Int,
    val reversals30dWonMinorExact: BigInteger = BigInteger.valueOf(reversals30dWonMinor),
)

enum class CoaAccountClass {
    REVENUE,
    COGS,
    OPEX_SGA,
    NON_OPERATING_INCOME,
    NON_OPERATING_EXPENSE,
    CASH,
    BALANCE_SHEET,
}

data class EntityShadowPolicy(
    val entityId: String,
    val shadowYear5aSimulate: Boolean = false,
    val bt03DiffReviewEnabled: Boolean = false,
    val applicationFrozen: Boolean = false,
    val freezeReasonCode: String? = null,
    val disabledBranches: Set<String> = Bt05DisabledBranchGuard.DEFAULT_DISABLED_BRANCHES,
    val coaPackId: String? = null,
    val freezeGeneration: Long = 0L,
)

data class Bt03DiffReviewRequest(
    val entityId: EntityId,
    val attributedPeriod: PeriodId,
    val reviewKind: String,
    val erpReferenceId: String,
    val diffWonMinor: Long,
    val exceptionCode: String? = null,
    val reviewer: ActorRef,
    val nowUtc: Instant = Instant.now(),
)

data class Bt03DiffReviewReceipt(
    val reviewId: UUID,
    val entityId: String,
    val attributedPeriod: String,
    val reviewKind: String,
    val authorityActId: UUID,
    val reviewedAtUtc: Instant,
)

data class Lane5aSimulationReceipt(
    val simId: UUID,
    val matchedMandateId: String,
    val liveLedgerRowsWritten: Int = 0,
    val reasonCode: String = "SHADOW_YEAR_5A_SIMULATION_ONLY",
)

data class SplittingCapPolicy(
    val rolling24hCapMinor: Long,
    val rolling30dCapMinor: Long,
    val source: String,
)

