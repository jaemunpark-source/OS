package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.BatchItemDecision
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.CardRenderSanitizer
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginSurface
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PiiVault
import kr.ai.os.core.SignBatchResult
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.core.WriteGate
import java.sql.Connection
import java.sql.Timestamp
import java.time.DayOfWeek
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.ZonedDateTime
import java.util.UUID
import kotlin.math.abs

data class SingleItemSignRequest(
    val entityId: EntityId,
    val proposalId: UUID,
    val actor: ActorRef,
    val originSurface: OriginSurface = OriginSurface.APPROVAL_DESK_R5,
    val expectedContentSha256: String,
    val attributedPeriod: PeriodId,
    val bookId: String = "STATUTORY",
    val workflowCategory: WorkflowCategory,
    val cardPattern: CardPattern = CardPattern.STANDARD,
    val requiredHighRiskChecks: Set<HighRiskCheckField> = emptySet(),
    val highRiskConfirmations: HighRiskConfirmations = HighRiskConfirmations(),
    val humanEditedPayload: Map<String, Any?>? = null,
    val rationaleCode: String? = null,
    val counterpartyId: String? = null,
    val contractId: String? = null,
    val rolling24hCapMinor: Long? = null,
    val rolling30dCapMinor: Long? = null,
    val precedentOptIn: OneTapPrecedentOptIn? = null,
    val passkeyAssertion: WebAuthnAssertion? = null,
    val expectedRpId: String = "approval.os.kr",
    val expectedOrigin: String = "https://approval.os.kr",
    val tlsVersion: String = "TLSv1.3",
    val extraMetadata: Map<String, Any?> = emptyMap(),
    val nowUtc: Instant = Instant.now(),
)

data class SingleItemSignResult(
    val t3ActId: UUID,
    val eventId: UUID,
    val interventionTag: String,
    val wysiwysSha256: String,
    val createdPrecedentCardId: String?,
)

data class OptionsFirstSignRequest(
    val entityId: EntityId,
    val proposalId: UUID,
    val actor: ActorRef,
    val expectedContentSha256: String,
    val originSurface: OriginSurface = OriginSurface.APPROVAL_DESK_R5,
    val attributedPeriod: PeriodId,
    val bookId: String = "STATUTORY",
    val moduleId: String,
    val packId: String,
    val recordType: String,
    val compartmentId: String,
    val options: List<OptionCandidate>,
    val chosenOptionCode: String,
    val outcomeWatch: OutcomeWatchSpec,
    val rationaleCode: String,
    val counterpartyId: String? = null,
    val contractId: String? = null,
    val rolling24hCapMinor: Long? = null,
    val rolling30dCapMinor: Long? = null,
    val requiredHighRiskChecks: Set<HighRiskCheckField> = emptySet(),
    val highRiskConfirmations: HighRiskConfirmations = HighRiskConfirmations(),
    val passkeyAssertion: WebAuthnAssertion? = null,
    val expectedRpId: String = "approval.os.kr",
    val expectedOrigin: String = "https://approval.os.kr",
    val tlsVersion: String = "TLSv1.3",
    val nowUtc: Instant = Instant.now(),
)

data class OptionsFirstSignResult(
    val t3ActId: UUID,
    val eventId: UUID,
    val chosenOptionCode: String,
    val declinedOptionCodes: List<String>,
    val wysiwysSha256: String,
)

data class R2dUnwindRequest(
    val entityId: EntityId,
    val rootEventId: UUID,
    val actor: ActorRef,
    val originSurface: OriginSurface = OriginSurface.APPROVAL_DESK_R5,
    val originalOccurredOn: LocalDate? = null,
    val originalAttributedPeriod: PeriodId? = null,
    val bookId: String? = null,
    val reasonCode: String,
    val vatAmendmentGround: VatAmendmentGround? = null,
    val vatQuarterFiledLocked: Boolean = false,
    val statutoryFilingDeadlineKst: LocalDate? = null,
    val holidaysKst: Set<LocalDate> = emptySet(),
    val forcePostCmsRecoveryMode: Boolean = false,
    val memoryPurgeHook: ((Connection, EntityId, List<UUID>) -> Int)? = null,
    val passkeyAssertion: WebAuthnAssertion? = null,
    val expectedRpId: String = "approval.os.kr",
    val expectedOrigin: String = "https://approval.os.kr",
    val tlsVersion: String = "TLSv1.3",
    val nowUtc: Instant = Instant.now(),
)

data class R2dUnwindResult(
    val unwindId: UUID,
    val cardMode: String,
    val urgencyTier: UrgencyTier,
    val targetPostingPeriod: PeriodId,
    val affectedEventIds: List<UUID>,
    val secondOrderEventIds: List<UUID>,
    val heldProposalIds: List<UUID>,
    val heldOutboxIds: List<UUID>,
    val dispatchedOutboxIds: List<UUID>,
    val revokedPrecedentCardIds: List<String>,
    val reversalEventIds: List<UUID>,
    val reversedNonCashAllocIds: List<UUID> = emptyList(),
    val purgedMemoryDocCount: Int = 0,
    val cashBoundaryCrossed: Boolean,
    val requiresTaxAccountantPacket: Boolean,
    val etaxBackdateBlocked: Boolean,
    val bankRecallAlertIssued: Boolean,
    val authorityActId: UUID?,
)

data class Comm398VoteResult(
    val resolutionId: UUID,
    val validDisinterestedApprovals: Int,
    val totalBoardDirectors: Int,
    val quorumMet: Boolean,
    val status: String,
    val voteActId: UUID,
)

/**
 * Spec 4C v1 Approval & Attention Desk Engine:
 * - 5A-5D Lane Router (with C4 Weeks 1-4 Lane 5B OFF gate, A-04 graduated action gate, WR-01 closed-month lock, FB-1.3 splitting).
 * - All 5 canonical card patterns (Standard, sign_batch C5 15/25, Plan-First, Options-First, Card 5U/5O/5T).
 * - C2 09:00/15:00 KST digest batcher & P0/P1/P2 priority isolation.
 * - C1 90d/180d WR-01+B-07 team preferences (hard-blocked on ALL accounting workflows) + 1-click temporal revert.
 */
class ApprovalDeskEngine(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate,
    private val authService: T1AuthAndRecoveryService,
) {
    companion object {
        const val C5_UI_DEFAULT_BATCH_SIZE = 15
        const val C5_HARD_CORE_BATCH_CAP = 25
        const val C5_MIN_BATCH_SIZE = 5
        const val C2_DEFAULT_MAX_UNVERIFIED_PER_DIGEST = 3
        const val D4_02_STATUTORY_DEADLINE_BUSINESS_DAYS = 5
        const val PAPER_ORIGINAL_BANNER_KO = "원본 서류 별도 보관 필요 (전자문서법 §5(2))"
        private val KST = ZoneId.of("Asia/Seoul")
        private val EXTRA_BANNED_DERIVATIVES = listOf("joey-1", "joey1", "clef", "swe-1.7", "swe1.7", "swe-2", "swe2", "upstage")

        init {
            CardRenderSanitizer.registerDenialTemplate(
                "ERR_TAINTED_SECURITY_RISK_REDACTED",
                "외부 입력에서 보안 위험 신호가 감지되어 응답 내용이 안전 정책에 따라 차단되었습니다. 지원 참조번호와 함께 관리자에게 문의해 주세요.",
            )
            CardRenderSanitizer.registerDenialTemplate(
                "LIVE_REREAD_REQUIRED",
                "기존 ERP 동기화 기준 시각이 경과되어 최신 데이터 재조회 후 다시 진행해야 합니다.",
            )
        }

        fun assertAllowedModelProvenance(modelOrigin: String, modelSnapshotId: String) {
            CanonicalJson.assertNotBannedModel(modelOrigin, modelSnapshotId)
            val combined = "${modelOrigin.lowercase()}|${modelSnapshotId.lowercase()}"
            if (EXTRA_BANNED_DERIVATIVES.any { combined.contains(it) }) {
                throw Layer0Error("ERR_CN_MODEL_BANNED", "Banned Chinese/derivative model rejected: $modelOrigin/$modelSnapshotId")
            }
        }

        fun businessDaysBetweenKst(
            fromDate: LocalDate,
            toDate: LocalDate,
            holidaysKst: Set<LocalDate> = emptySet(),
        ): Int {
            if (!toDate.isAfter(fromDate)) return 0
            var d = fromDate
            var count = 0
            while (d.isBefore(toDate)) {
                d = d.plusDays(1)
                if (d.dayOfWeek != DayOfWeek.SATURDAY && d.dayOfWeek != DayOfWeek.SUNDAY && d !in holidaysKst) {
                    count++
                }
            }
            return count
        }
    }

    // =========================================================================
    // C4 Lane 5B Rollout Gate (OFF Weeks 1-4 until exact undo replay + CFO 5D)
    // =========================================================================

    fun configureLane5bRolloutGate(
        entityId: EntityId,
        moduleId: String,
        rolloutWeek: Int,
        exactUndoReplayPassed: Boolean,
        replayCertificateSha256: String?,
        cfoUnlockActId: UUID?,
        enableLane5b: Boolean,
        nowUtc: Instant = Instant.now(),
    ) {
        if (enableLane5b && (rolloutWeek < 5 || !exactUndoReplayPassed || replayCertificateSha256.isNullOrBlank() || cfoUnlockActId == null)) {
            throw Layer0Error(
                "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
                "C4 requires rollout_week >= 5, passing exact undo replay, and signed CFO 5D unlock act before enabling Lane 5B",
            )
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = T3AtomicHelper.lockChainHead(conn, entityId.value)
                val effNow = T3AtomicHelper.clampMonotonicNow(nowUtc, T3AtomicHelper.dbClockNow(conn), head.lastRecordedAt)

                // C4: Verify cfoUnlockActId in t3.sealed_act is a real committed 5D human CFO SIGN act for this entity.
                if (enableLane5b) {
                    val actOk = conn.prepareStatement(
                        """
                        SELECT sa.entity_id, sa.ui_lane_label, sa.outcome, sa.act_kind,
                               sa.actor_ref_json->>'actor_kind' AS actor_kind,
                               sa.actor_ref_json->>'seat_id' AS seat_id,
                               sa.signer_saw_sha256,
                               sp.primary_pack_id, sp.record_type, sp.module_id
                        FROM t3.sealed_act sa
                        JOIN public.staged_proposal sp
                          ON sp.entity_id = sa.entity_id AND sp.proposal_id = sa.staged_proposal_id
                        WHERE sa.act_id = ?
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, cfoUnlockActId!!)
                        ps.executeQuery().use { rs ->
                            if (!rs.next()) {
                                false
                            } else {
                                rs.getString("entity_id") == entityId.value &&
                                    rs.getString("ui_lane_label") == "5D" &&
                                    rs.getString("outcome") == "COMMITTED" &&
                                    rs.getString("act_kind").startsWith("SIGN:") &&
                                    rs.getString("actor_kind") == "HUMAN" &&
                                    rs.getString("seat_id") == "SEAT_CFO" &&
                                    !rs.getString("signer_saw_sha256").isNullOrBlank() &&
                                    rs.getString("primary_pack_id") == "sys.core" &&
                                    rs.getString("record_type") == "sys.c4_lane5b_unlock" &&
                                    rs.getString("module_id") == moduleId
                            }
                        }
                    }
                    if (!actOk) {
                        throw Layer0Error(
                            "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
                            "C4 unlock act '$cfoUnlockActId' is not a committed 5D SEAT_CFO SIGN act for sys.c4_lane5b_unlock on ($entityId/$moduleId)",
                        )
                    }
                }

                val metaSha = CanonicalJson.sha256Tagged(
                    CanonicalJson.serialize(
                        mapOf(
                            "module_id" to moduleId,
                            "rollout_week" to rolloutWeek,
                            "replay_passed" to exactUndoReplayPassed,
                            "enabled" to enableLane5b,
                        ),
                    ),
                )
                val (_, recSeq, _) = T3AtomicHelper.insertSealedAct(
                    conn = conn,
                    head = head,
                    bundleSha256 = metaSha,
                    actKind = "SYS:C4_LANE5B_GATE_UPDATE",
                    outcome = "SEALED",
                    uiLaneLabel = if (enableLane5b) "5D" else "DIRECT",
                    committedIds = listOf(moduleId),
                    authorityBasis = "C4_ROLLOUT_GATE",
                    actor = ActorRef(ActorKind.SYSTEM_SCHEDULER, "system:c4_rollout_gate"),
                    actPayloadSha256 = metaSha,
                    effNow = effNow,
                    bumpRecordedSeq = true,
                )
                val seq = recSeq!!
                conn.prepareStatement(
                    "UPDATE approval_desk.lane_5b_rollout_gate SET valid_to_seq = ? WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL",
                ).use { ps ->
                    ps.setLong(1, seq)
                    ps.setString(2, entityId.value)
                    ps.setString(3, moduleId)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.lane_5b_rollout_gate
                        (row_id, entity_id, module_id, rollout_week, exact_undo_replay_passed,
                         replay_certificate_sha256, cfo_unlock_act_id, lane_5b_enabled, valid_from_seq)
                    VALUES (?,?,?,?,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, moduleId)
                    ps.setShort(4, rolloutWeek.toShort())
                    ps.setBoolean(5, exactUndoReplayPassed)
                    ps.setString(6, replayCertificateSha256)
                    if (cfoUnlockActId != null) ps.setObject(7, cfoUnlockActId) else ps.setNull(7, java.sql.Types.OTHER)
                    ps.setBoolean(8, enableLane5b)
                    ps.setLong(9, seq)
                    ps.executeUpdate()
                }
                T3AtomicHelper.persistChainHead(conn, head)
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    // =========================================================================
    // 1. Spec 4C v1 Deterministic 5A-5D Lane Router
    // =========================================================================

    fun routeAction(req: LaneRouteRequest): LaneRouteDecision {
        // Hard Precedence-1 static red-line checks (always preempt transient C-13 mirror staleness).
        CanonicalJson.assertNoFloats(req.extraMetadata)
        AntiSurveillanceAndF12Guard.assertNoSurveillanceOrPhase1HeldTelemetry(req.extraMetadata, "route.metadata")

        if (req.requiresPaymentInitiation) {
            return blockDecision("ERR_PAYMENT_INITIATION_FORBIDDEN", "POLICY_VIOLATION", "PAYMENT_INITIATION_FORBIDDEN")
        }
        if (req.requiresCertCustody) {
            return blockDecision("ERR_CERT_CUSTODY_FORBIDDEN", "POLICY_VIOLATION", "CERT_CUSTODY_FORBIDDEN")
        }
        try {
            assertAllowedModelProvenance(req.modelOrigin, req.modelSnapshotId)
        } catch (_: Layer0Error) {
            return blockDecision("ERR_CN_MODEL_BANNED", "SAFETY_BLOCK", "BANNED_MODEL_PROVENANCE")
        }
        if (req.modelSelfRefused) {
            return blockDecision("MODEL_REFUSAL_BLOCK", "SAFETY_BLOCK", "MODEL_SELF_REFUSAL")
        }

        // Non-binding WORKING_DRAFT scratch zone (zero approval cards).
        if (req.actionSpec.historyMode == HistoryMode.WORKING_DRAFT && !req.actionSpec.isBinding) {
            return LaneRouteDecision(
                lane = ApprovalLane.WORKING_DRAFT,
                cardPattern = null,
                urgencyTier = UrgencyTier.ROUTINE,
                reasonCode = "WORKING_DRAFT_SCRATCH",
            )
        }

        writerPool.connection.use { conn ->
            conn.autoCommit = true

            // Precedence 1 (FB-1.3): Staff AI session scope pinning (1 entity always; 1 work_unit on write/draft).
            if (req.originSurface == OriginSurface.STAFF_WORKSPACE_R6 || req.staffAiSession != null) {
                val sess = req.staffAiSession
                    ?: return blockDecision("ERR_AUTHZ_EMPTY_FILTER", "ACCESS_DENIED", "FB13_STAFF_AI_SESSION_REQUIRED")
                try {
                    StaffAiAndSplittingGuard.assertStaffAiSessionScopeWithDb(
                        conn = conn,
                        session = sess,
                        actor = req.actor,
                        targetEntityId = req.entityId,
                        featureFlags = req.featureFlags,
                        nowUtc = req.nowUtc,
                    )
                } catch (e: Layer0Error) {
                    return blockDecision(e.code, "ACCESS_DENIED", "FB13_STAFF_AI_SCOPE_DENIED")
                }
                if (sess.mode == StaffAiMode.READ_ONLY_QUERY) {
                    return blockDecision(
                        "ERR_STAFF_AI_READ_ONLY_WRITE_FORBIDDEN",
                        "ACCESS_DENIED",
                        "FB13_READ_ONLY_SESSION_CANNOT_ROUTE_WRITE",
                    )
                }
            }

            // Precedence 1: WR-01 hard-locked closed month blocks ANY direct write/approval into closed period.
            val periodState = Wr01ClosedPeriodGuard.queryPeriodState(conn, req.entityId, req.bookId, req.attributedPeriod)
            if (periodState != "OPEN") {
                return blockDecision("ERR_CLOSED_PERIOD_LOCKED", "POLICY_VIOLATION", "WR01_CLOSED_PERIOD_$periodState")
            }

            // Precedence 1: Locked 2-year rule (B-11) — uncommitted Plan-First plan_id hard-blocks child calls.
            var committedPlanTier: PlanTier? = null
            if (req.executionPlanId != null) {
                val planInfo = loadExecutionPlanState(conn, req.entityId, req.executionPlanId)
                if (planInfo == null || planInfo.second != "ACTIVE_COMMITTED") {
                    return blockDecision("ERR_PLAN_NOT_COMMITTED", "POLICY_VIOLATION", "UNCOMMITTED_EXECUTION_PLAN")
                }
                committedPlanTier = PlanTier.valueOf(planInfo.first)
            }

            // Precedence 1: Agent/seat active check.
            val activeSeatOk = isActorOrSponsorSeatActive(conn, req.entityId, req.actor)
            if (!activeSeatOk) {
                return blockDecision("ERR_SEAT_ABOLISHED_OR_INACTIVE", "ACCESS_DENIED", "SEAT_ABOLISHED_OR_INACTIVE")
            }

            // Precedence 1: Rolling 24h-30d (counterparty, contract) splitting block (FB-1.3).
            if (req.counterpartyId != null && req.rolling24hCapKrwMinor != null && req.rolling30dCapKrwMinor != null) {
                try {
                    StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                        conn = conn,
                        entityId = req.entityId,
                        counterpartyId = req.counterpartyId,
                        contractId = req.contractId,
                        functionalKrwMinor = req.functionalKrwAmount,
                        rolling24hCapMinor = req.rolling24hCapKrwMinor,
                        rolling30dCapMinor = req.rolling30dCapKrwMinor,
                        actor = req.actor,
                        nowUtc = req.nowUtc,
                    )
                } catch (e: Layer0Error) {
                    return blockDecision(e.code, "POLICY_VIOLATION", "FB13_SPLITTING_HARD_BLOCK")
                } catch (_: ArithmeticException) {
                    return blockDecision("ERR_TRANSACTION_SPLITTING_BLOCKED", "POLICY_VIOLATION", "FB13_SPLITTING_OVERFLOW_BLOCK")
                }
            }

            // Precedence 1: Entitlement check (`LIVE` + `eval_passed` + `RUNG_1_READ` block).
            val ent = loadEntitlementForRouter(conn, req.entityId, req.actionSpec.moduleId)
                ?: return blockDecision("ERR_MODULE_NOT_LIVE", "ACCESS_DENIED", "MODULE_NOT_PROVISIONED")
            if (ent.activationState != "LIVE" || !ent.evalPassed) {
                return blockDecision("ERR_MODULE_NOT_LIVE", "ACCESS_DENIED", "MODULE_NOT_LIVE")
            }
            if (ent.evalRung == "RUNG_1_READ") {
                return blockDecision("ERR_RUNG1_READ_ONLY_MODULE", "ACCESS_DENIED", "A04_RUNG1_READ_ONLY")
            }

            // Precedence 2 (Transient C-13): Mirror staleness (> max_staleness_seconds in BESIDE_ERP_OVERLAY).
            if (req.ledgerMode == "BESIDE_ERP_OVERLAY") {
                if (isMirrorStale(conn, req.entityId, req.subledgerDomain, req.nowUtc)) {
                    val denial = CardRenderSanitizer.renderHardBlockDenial("LIVE_REREAD_REQUIRED", UUID.randomUUID().toString())
                    return LaneRouteDecision(
                        lane = ApprovalLane.BLOCK,
                        cardPattern = null,
                        urgencyTier = UrgencyTier.CASH_BLOCKING,
                        blockErrorCode = "LIVE_REREAD_REQUIRED",
                        staticDenialCard = denial,
                        reasonCode = "C13_MIRROR_STALE",
                    )
                }
            }

            // Related-party Commercial Act Art. 398 check.
            val rp398 = req.isRelatedParty398 ||
                CommercialAct398Guard.lookupRelatedPartyInterest(conn, req.entityId, req.counterpartyId).isRelatedParty

            // Determine mandatory STAGE_5D_CFO_2FA triggers.
            val overSingleCap = req.singleCapKrwMinor != null && req.functionalKrwAmount > req.singleCapKrwMinor
            val mustBe5D = req.actionSpec.requires2fa ||
                overSingleCap ||
                req.isSpotOverride ||
                req.isBankMasterEdit ||
                rp398 ||
                req.hasClass3CoreTech ||
                req.isPost10thVatErrorUnwind ||
                req.isPostCmsCashRecovery ||
                req.actionSpec.recordType.startsWith("sys.policy") ||
                (req.hasC05Conflict && req.isFinancialOrBindingConflict)

            if (mustBe5D) {
                val pattern = when {
                    req.isSpotOverride -> CardPattern.SPOT_OVERRIDE_5O
                    req.isPost10thVatErrorUnwind || req.isPostCmsCashRecovery -> CardPattern.UNWIND_5U
                    else -> CardPattern.STANDARD
                }
                val urgency = when {
                    req.isPost10thVatErrorUnwind || req.isPostCmsCashRecovery -> UrgencyTier.STATUTORY_DEADLINE
                    req.isSpotOverride || req.isBankMasterEdit || rp398 || req.hasC05Conflict -> UrgencyTier.CASH_BLOCKING
                    else -> UrgencyTier.ROUTINE
                }
                return LaneRouteDecision(
                    lane = ApprovalLane.STAGE_5D_CFO_2FA,
                    cardPattern = pattern,
                    urgencyTier = urgency,
                    reasonCode = if (rp398) "COMM398_RELATED_PARTY_5D" else "MANDATORY_5D_ESCALATION",
                )
            }

            // Staff AI Workspace R6 drafts ALWAYS stage onto Approval Desk (never auto-commit 5A/5B).
            if (req.originSurface == OriginSurface.STAFF_WORKSPACE_R6) {
                return LaneRouteDecision(
                    lane = ApprovalLane.STAGE_5C_DEPT,
                    cardPattern = CardPattern.STANDARD,
                    urgencyTier = UrgencyTier.ROUTINE,
                    reasonCode = "R6_WORKSPACE_MUST_STAGE",
                )
            }

            // Tier-B Plan-First plans are hard-blocked from unlocking COMMIT_5A.
            if (committedPlanTier == PlanTier.TIER_B_DEPT_FRAMING) {
                return LaneRouteDecision(
                    lane = ApprovalLane.STAGE_5C_DEPT,
                    cardPattern = if (req.requiredHighRiskChecks.isEmpty() && !req.hasC05Conflict && req.taint.origin != OriginTaint.EXTERNAL_UNTRUSTED) {
                        CardPattern.SIGN_BATCH
                    } else {
                        CardPattern.STANDARD
                    },
                    urgencyTier = UrgencyTier.ROUTINE,
                    reasonCode = "TIER_B_PLAN_STAYS_5C",
                )
            }

            val a04CrutchPermitted = when (ent.autonomyPolicyClass) {
                "ORACLE_ELIGIBLE" -> true
                "LAW_PHYSICS_PERMANENT" -> false
                "OUTCOME_GATED_CRUTCH" -> req.actionSpec.actionSpec in ent.graduatedActionSpecs
                else -> false
            }

            val cleanForAuto = req.taint.origin != OriginTaint.EXTERNAL_UNTRUSTED &&
                req.selectorComplete &&
                !req.hasC05Conflict &&
                !req.actionSpec.isBindingExternalContract &&
                req.requiredHighRiskChecks.isEmpty() &&
                a04CrutchPermitted

            // Lane 5A: Standing 5D blanket mandate match (enforcing per-tx AND rolling/velocity caps).
            if (cleanForAuto && req.actionSpec.allowsAutoMandate) {
                val matchedMandate = findMatchingBlanketMandate(
                    conn = conn,
                    entityId = req.entityId,
                    packId = req.actionSpec.packId,
                    moduleId = req.actionSpec.moduleId,
                    recordType = req.actionSpec.recordType,
                    cashDirection = req.cashDirection,
                    counterpartyId = req.counterpartyId,
                    itemId = req.itemId,
                    amountMinor = req.amount.amountMinor,
                    currencyCode = req.amount.unitCode,
                    nowUtc = req.nowUtc,
                )
                if (matchedMandate != null) {
                    return LaneRouteDecision(
                        lane = ApprovalLane.COMMIT_5A,
                        cardPattern = null,
                        urgencyTier = UrgencyTier.ROUTINE,
                        matchedMandateId = matchedMandate,
                        reasonCode = "MANDATE_AUTO_5A",
                    )
                }
            }

            // Lane 5B: Reversible internal auto-commit (gated by C4 + velocity cap).
            if (cleanForAuto && req.actionSpec.isReversibleInternal && !req.actionSpec.isBinding) {
                val c4Unlocked = isLane5bUnlockedC4(conn, req.entityId, req.actionSpec.moduleId)
                if (c4Unlocked) {
                    if (isWithinQuotaPolicy(conn, req.entityId, "LANE_5B_VELOCITY", req.actionSpec.moduleId, req.amount.unitCode, req.amount.amountMinor, req.nowUtc)) {
                        return LaneRouteDecision(
                            lane = ApprovalLane.COMMIT_5B,
                            cardPattern = null,
                            urgencyTier = UrgencyTier.ROUTINE,
                            reasonCode = "REVERSIBLE_INTERNAL_5B",
                        )
                    }
                    return LaneRouteDecision(
                        lane = ApprovalLane.STAGE_5C_DEPT,
                        cardPattern = CardPattern.STANDARD,
                        urgencyTier = UrgencyTier.CASH_BLOCKING,
                        reasonCode = "LANE5B_VELOCITY_CAP_EXCEEDED_STAGE_5C",
                    )
                }
                return LaneRouteDecision(
                    lane = ApprovalLane.STAGE_5C_DEPT,
                    cardPattern = CardPattern.SIGN_BATCH,
                    urgencyTier = UrgencyTier.ROUTINE,
                    downgradedFrom5bByC4 = true,
                    reasonCode = "C4_LANE5B_OFF_WKS1_4_DOWNGRADE_5C",
                )
            }

            // Lane 5C: Department-level verification (Batch if clean & zero high-risk acks; Standard otherwise).
            val batchEligible = !req.hasC05Conflict &&
                req.requiredHighRiskChecks.isEmpty() &&
                !req.actionSpec.isBindingExternalContract &&
                req.taint.origin != OriginTaint.EXTERNAL_UNTRUSTED
            return LaneRouteDecision(
                lane = ApprovalLane.STAGE_5C_DEPT,
                cardPattern = if (batchEligible) CardPattern.SIGN_BATCH else CardPattern.STANDARD,
                urgencyTier = if (req.hasC05Conflict) UrgencyTier.CASH_BLOCKING else UrgencyTier.ROUTINE,
                reasonCode = if (batchEligible) "STAGE_5C_BATCH_ELIGIBLE" else "STAGE_5C_SINGLE_ITEM",
            )
        }
    }

    // =========================================================================
    // 2. Turn-21 Sanitized Card & Messenger Mirror Renderers
    // =========================================================================

    fun renderSanitizedCard(
        cardPattern: CardPattern,
        payload: Map<String, Any?>,
        paperOriginalRetained: Boolean = false,
        audience: String = "END_USER_DESK",
        originTaint: OriginTaint = OriginTaint.INTERNAL_TRUSTED,
        detectedSecurityRisks: List<String> = emptyList(),
        supportRefActId: String = UUID.randomUUID().toString(),
    ): Map<String, Any?> {
        // CS-001: Externally tainted turn with ANY detected security risk (including INFO_ONLY) emits static redacted template.
        if (originTaint == OriginTaint.EXTERNAL_UNTRUSTED && detectedSecurityRisks.isNotEmpty()) {
            return CardRenderSanitizer.renderHardBlockDenial("ERR_TAINTED_SECURITY_RISK_REDACTED", supportRefActId)
        }
        CanonicalJson.assertNoFloats(payload)
        AntiSurveillanceAndF12Guard.assertNoSurveillanceOrPhase1HeldTelemetry(payload, "card.render")
        val enriched = LinkedHashMap<String, Any?>(payload)
        enriched["card_type"] = cardPattern.sanitizerType
        if (paperOriginalRetained) {
            enriched["paper_original_banner_ko"] = PAPER_ORIGINAL_BANNER_KO
        }
        return CardRenderSanitizer.sanitizeCard(enriched, audience = audience)
    }

    fun renderMessengerMirror(
        summaryKo: String,
        amount: MinorAmount,
        urgencyTier: UrgencyTier,
        deepLinkPath: String,
        deadlineKst: String? = null,
        extraFields: Map<String, Any?> = emptyMap(),
    ): Map<String, Any?> {
        CanonicalJson.assertNoFloats(extraFields)
        val payload = LinkedHashMap<String, Any?>(extraFields)
        payload["card_type"] = "MESSENGER_MIRROR"
        payload["summary_ko"] = summaryKo
        payload["amount_minor"] = amount.amountMinor
        payload["currency_code"] = amount.unitCode
        payload["unit_scale"] = amount.unitScale.toInt()
        payload["urgency_label"] = urgencyTier.name
        payload["deep_link_path"] = deepLinkPath
        if (deadlineKst != null) payload["deadline_kst"] = deadlineKst
        return CardRenderSanitizer.sanitizeCard(payload, audience = "MESSENGER_MIRROR")
    }

    // =========================================================================
    // 3. Card Type 1 (Standard) & Card Type 5O (SPOT_OVERRIDE) Atomic Sign
    // =========================================================================

    fun signSingleItemCard(req: SingleItemSignRequest): SingleItemSignResult {
        StaffAiAndSplittingGuard.assertNoDirectWorkspaceCommitOrSign(req.originSurface, "SIGN")
        CanonicalJson.assertNoFloats(req.extraMetadata)
        AntiSurveillanceAndF12Guard.assertNoSurveillanceOrPhase1HeldTelemetry(req.extraMetadata, "sign.metadata")
        if (req.humanEditedPayload != null) {
            CanonicalJson.assertNoFloats(req.humanEditedPayload)
            AntiSurveillanceAndF12Guard.assertNoSurveillanceOrPhase1HeldTelemetry(req.humanEditedPayload, "sign.edit")
            CanonicalJson.assertStructuredPayloadOnly(req.humanEditedPayload, "sign.edit")
        }

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = T3AtomicHelper.lockChainHead(conn, req.entityId.value)
                val effNow = T3AtomicHelper.clampMonotonicNow(req.nowUtc, T3AtomicHelper.dbClockNow(conn), head.lastRecordedAt)
                val seatInfo = T3AtomicHelper.verifyActiveHumanSeatInfo(conn, req.entityId, req.actor, effNow)
                val verifiedPrincipal = seatInfo.principalKeyId
                val managerCompartments = seatInfo.compartments

                // Load and lock staged_proposal row first so DB flags/period/counterparties are authoritative.
                val sp = loadProposalForUpdate(conn, req.entityId, req.proposalId)
                if (sp.status != "PENDING_APPROVAL") {
                    throw Layer0Error("ERR_PROPOSAL_NOT_PENDING", "Proposal ${req.proposalId} status=${sp.status}")
                }
                if (sp.proposalContentSha256 != req.expectedContentSha256) {
                    throw Layer0Error("ERR_WYSIWYS_MISMATCH", "Stale UI content digest for proposal ${req.proposalId}")
                }

                // Derive SPOT_OVERRIDE authoritatively from DB staged_proposal OR caller cardPattern.
                val effectiveSpotOverride = sp.isSpotOverride || req.cardPattern == CardPattern.SPOT_OVERRIDE_5O
                val effectiveCardPattern = if (effectiveSpotOverride) CardPattern.SPOT_OVERRIDE_5O else req.cardPattern
                if (effectiveSpotOverride) {
                    if (req.rationaleCode.isNullOrBlank()) {
                        throw Layer0Error("ERR_SPOT_OVERRIDE_RATIONALE_REQUIRED", "Card 5O SPOT_OVERRIDE requires structured non-PII rationale_code")
                    }
                    if (req.precedentOptIn?.saveAsPrecedent == true) {
                        throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "Card 5O SPOT_OVERRIDE permanently forbids B-07 precedent saving")
                    }
                }

                val rootNode = CanonicalJson.mapper.readTree(sp.bundlePayloadJson)
                val stagedPeriodStr = rootNode.get("attributed_period")?.asText()
                val stagedBookId = rootNode.get("book_id")?.asText() ?: req.bookId
                val effectivePeriod = if (stagedPeriodStr != null) PeriodId(stagedPeriodStr) else req.attributedPeriod
                val effectiveBookId = stagedBookId

                // WR-01: Hard-locked closed months on BOTH caller period/book and DB staged period/book.
                Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(conn, req.entityId, req.bookId, req.attributedPeriod)
                Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(conn, req.entityId, effectiveBookId, effectivePeriod)
                T3AtomicHelper.assertPeriodProvisioned(conn, effectivePeriod)

                // maker != checker on BOTH person_token_id and principal_key_id.
                if (sp.proposerPersonTokenId != null && sp.proposerPersonTokenId == req.actor.personTokenId) {
                    throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "maker == checker on person_token_id")
                }
                if (sp.proposerPrincipalKeyId != null && sp.proposerPrincipalKeyId == verifiedPrincipal) {
                    throw Layer0Error("ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER", "maker == checker on principal_key_id")
                }

                val parsedLegs = parseStagedLegs(rootNode.get("legs"))
                T3AtomicHelper.assertBalancedLegs(parsedLegs)
                val compartmentId = rootNode.get("compartment_id")?.asText() ?: "DEFAULT"
                if (compartmentId != "DEFAULT" && compartmentId !in managerCompartments) {
                    throw Layer0Error(
                        "ERR_COMPARTMENT_ACCESS_DENIED",
                        "Actor seat '${req.actor.seatId}' lacks compartment '$compartmentId' (allowed=$managerCompartments)",
                    )
                }

                // Verify module entitlement (`LIVE` + `eval_passed`) and `b3a_authority_matrix` single + 24h caps.
                val effectiveExposure = maxOf(sp.exposureMinor, sumPositiveCurrencyExposure(parsedLegs))
                verifyEntitlementAndAuthorityMatrixInTx(
                    conn = conn,
                    entityId = req.entityId,
                    moduleId = sp.moduleId,
                    packId = sp.primaryPackId,
                    recordType = sp.recordType,
                    currencyCode = sp.currencyCode,
                    exposureMinor = effectiveExposure,
                    actor = req.actor,
                    seatInfo = seatInfo,
                    effNow = effNow,
                )

                // Optimistic CAS check on public.record_head FOR UPDATE (invalidates proposal & scrubs FIELD_KEY on drift).
                if (checkCasDriftAndInvalidateInTx(conn, head, req.entityId, sp, req.actor.copy(principalKeyId = verifiedPrincipal), effNow)) {
                    T3AtomicHelper.persistChainHead(conn, head)
                    conn.commit()
                    throw Layer0Error(
                        "ERR_CAS_RECORD_HEAD_MUTATED",
                        "record_head mutated concurrently for proposal ${req.proposalId}; proposal marked SUPERSEDED_INVALIDATED",
                    )
                }

                // Extract authoritative counterparties from DB bundlePayloadJson + legs + humanEditedPayload + caller input.
                val counterparties = extractAuthoritativeCounterparties(
                    rootNode = rootNode,
                    legs = parsedLegs,
                    callerCounterpartyId = req.counterpartyId,
                    extraPayload = req.humanEditedPayload,
                )
                for (cp in counterparties) {
                    val rpInterest = CommercialAct398Guard.lookupRelatedPartyInterest(conn, req.entityId, cp)
                    if (rpInterest.isRelatedParty) {
                        CommercialAct398Guard.assertNotRecused(rpInterest, req.actor, verifiedPrincipal)
                        assertComm398QuorumApprovedInTx(conn, req.entityId, req.proposalId, cp)
                    }
                }

                // F-12 mandatory 3-field high-risk UI verification checks.
                val combinedRequiredAcks = LinkedHashSet<HighRiskCheckField>(req.requiredHighRiskChecks)
                for (ackKey in sp.requiredHighRiskAcks) {
                    HighRiskCheckField.entries.firstOrNull { it.ackKey == ackKey || it.name == ackKey }?.let { combinedRequiredAcks.add(it) }
                }
                AntiSurveillanceAndF12Guard.assertHighRiskChecksSatisfied(combinedRequiredAcks, req.highRiskConfirmations)

                // FB-1.3 rolling 24h-30d splitting guard (with contract_id fallback from edited/staged payload).
                val primaryCounterparty = req.counterpartyId ?: counterparties.firstOrNull()
                val effectiveContractId = req.contractId
                    ?: req.humanEditedPayload?.get("contract_id")?.toString()?.trim()?.takeIf { it.isNotEmpty() }
                    ?: rootNode.get("payload")?.get("contract_id")?.asText()?.trim()?.takeIf { it.isNotEmpty() }
                if (primaryCounterparty != null && req.rolling24hCapMinor != null && req.rolling30dCapMinor != null && effectiveExposure > 0L) {
                    StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                        conn = conn,
                        entityId = req.entityId,
                        counterpartyId = primaryCounterparty,
                        contractId = effectiveContractId,
                        functionalKrwMinor = effectiveExposure,
                        rolling24hCapMinor = req.rolling24hCapMinor,
                        rolling30dCapMinor = req.rolling30dCapMinor,
                        actor = req.actor,
                        nowUtc = effNow,
                    )
                }

                val occurredOn = LocalDate.parse(rootNode.get("occurred_on")?.asText() ?: effNow.atZone(KST).toLocalDate().toString())
                val draftTaint = parseTaintEnvelope(sp.taintEnvelopeJson)

                // Validate WR-01 + B-07 precedent opt-in BEFORE sealing T3 (requires actual inline edit matching structuredDiffField/Value, PRIMARY/ACTING holding, and exact DB module match).
                val synthesizedPrecedent = req.precedentOptIn?.let { optIn ->
                    if (optIn.saveAsPrecedent) {
                        val edited = req.humanEditedPayload
                            ?: throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "B-07 one-tap precedent requires an inline human edit on the approval card")
                        val editedFieldVal = edited[optIn.structuredDiffField]?.toString()
                            ?.let { CanonicalJson.normalizeNfc(it).trim() }
                        val targetDiffVal = CanonicalJson.normalizeNfc(optIn.structuredDiffValue).trim()
                        val stagedFieldVal = rootNode.get("payload")?.get(optIn.structuredDiffField)?.asText()
                            ?.let { CanonicalJson.normalizeNfc(it).trim() }
                        if (editedFieldVal != targetDiffVal || stagedFieldVal == targetDiffVal) {
                            throw Layer0Error(
                                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                                "B-07 one-tap precedent requires inline edit setting '${optIn.structuredDiffField}' to '${optIn.structuredDiffValue}' (differing from staged value)",
                            )
                        }
                        if (sp.moduleId != null && optIn.moduleId != sp.moduleId) {
                            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "B-07 precedent module '${optIn.moduleId}' mismatches staged proposal module '${sp.moduleId}'")
                        }
                        if (optIn.workflowCategory != req.workflowCategory) {
                            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "B-07 workflowCategory mismatch between card and precedent opt-in")
                        }
                        if (seatInfo.holdingType.uppercase() !in setOf("PRIMARY", "ACTING")) {
                            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "B-07 one-tap precedent requires PRIMARY or ACTING seat holding (got '${seatInfo.holdingType}')")
                        }
                    }
                    Wr01B07PrecedentGuard.validateAndSynthesize(
                        optIn = optIn,
                        packId = sp.primaryPackId,
                        recordType = sp.recordType,
                        draftTaint = draftTaint,
                        originSurface = req.originSurface,
                        checkerActor = req.actor.copy(principalKeyId = verifiedPrincipal),
                        makerPersonTokenId = sp.proposerPersonTokenId,
                        makerPrincipalKeyId = sp.proposerPrincipalKeyId,
                        managerCompartments = managerCompartments,
                        validFromKst = effNow.atZone(KST).toLocalDate(),
                    )
                }

                val editedPayloadSha = req.humanEditedPayload?.let { CanonicalJson.sha256Tagged(CanonicalJson.serialize(it)) }

                // Build canonical SignerSawCanonicalDoc_V1 (binding inline edits!) and verify WebAuthn P-256 Passkey.
                val signerSawMap = linkedMapOf<String, Any?>(
                    "schema" to "SignerSawCanonicalDoc_V1",
                    "entity_id" to req.entityId.value,
                    "proposal_id" to req.proposalId.toString(),
                    "proposal_content_sha256" to sp.proposalContentSha256,
                    "edited_payload_sha256" to editedPayloadSha,
                    "card_pattern" to effectiveCardPattern.sanitizerType,
                    "exposure_minor" to sp.exposureMinor,
                    "currency_code" to sp.currencyCode,
                    "high_risk_confirmations" to req.highRiskConfirmations.toCanonicalMap(),
                    "rationale_code" to req.rationaleCode,
                    "precedent_rule_ko" to synthesizedPrecedent?.proseRuleKo,
                    "precedent_valid_to_kst" to synthesizedPrecedent?.validToKst?.toString(),
                )
                val signerSawDoc = CanonicalJson.serialize(signerSawMap)
                val wysiwysSha = CanonicalJson.sha256Tagged(signerSawDoc)

                val needsHardware2fa = sp.requires2fa || sp.uiLaneLabel == "5D" || effectiveSpotOverride
                if (needsHardware2fa) {
                    if (req.passkeyAssertion != null) {
                        authService.verifyWebAuthnWysiwysInTx(
                            conn, req.entityId, req.actor, verifiedPrincipal, wysiwysSha, req.passkeyAssertion,
                            req.expectedRpId, req.expectedOrigin, req.tlsVersion,
                        )
                    } else if (!req.actor.hw2faVerified) {
                        throw Layer0Error("ERR_2FA_REQUIRED", "Lane 5D / Card 5O requires WebAuthn P-256 Passkey WYSIWYS verification")
                    }
                } else if (req.passkeyAssertion != null) {
                    authService.verifyWebAuthnWysiwysInTx(
                        conn, req.entityId, req.actor, verifiedPrincipal, wysiwysSha, req.passkeyAssertion,
                        req.expectedRpId, req.expectedOrigin, req.tlsVersion,
                    )
                }

                val interventionTag = when {
                    effectiveSpotOverride -> "SPOT_OVERRIDE"
                    req.humanEditedPayload != null -> "HUMAN_EDITED_DRAFT"
                    else -> "STANDARD"
                }

                val finalPayloadJson = if (req.humanEditedPayload != null) {
                    CanonicalJson.serialize(req.humanEditedPayload)
                } else {
                    rootNode.get("payload")?.let { CanonicalJson.mapper.writeValueAsString(it) } ?: "{}"
                }
                val envelopesJson = rootNode.get("staged_text_envelopes")?.let { CanonicalJson.mapper.writeValueAsString(it) } ?: "{}"
                val recId = sp.recordId ?: UUID.randomUUID()
                val nextVer = T3AtomicHelper.lookupRecordVersion(conn, req.entityId.value, sp.recordType, recId) + 1
                val eventId = UUID.randomUUID()
                val legIds = parsedLegs.map { UUID.randomUUID() }
                val contentSha = CanonicalJson.sha256Tagged("$finalPayloadJson:$eventId:$nextVer")
                val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to eventId.toString(), "sha256" to contentSha)))

                val (actId, recSeq, _) = T3AtomicHelper.insertSealedAct(
                    conn = conn,
                    head = head,
                    bundleSha256 = sp.proposalContentSha256,
                    actKind = if (interventionTag == "SPOT_OVERRIDE") "SIGN:SPOT_OVERRIDE" else "SIGN:SINGLE_ITEM",
                    outcome = "COMMITTED",
                    uiLaneLabel = if (needsHardware2fa) "5D" else sp.uiLaneLabel,
                    committedIds = listOf(eventId.toString()) + legIds.map { it.toString() },
                    stagedProposalId = req.proposalId,
                    signatureScope = "SINGLE_ITEM",
                    authorityBasis = if (interventionTag == "SPOT_OVERRIDE") "SPOT_OVERRIDE_5D" else "B3A_AUTHORITY_MATRIX",
                    signerSawText = signerSawDoc,
                    signerSawSha256 = wysiwysSha,
                    highRiskAcksJson = CanonicalJson.serialize(req.highRiskConfirmations.toCanonicalMap()),
                    actor = req.actor.copy(principalKeyId = verifiedPrincipal, hw2faVerified = needsHardware2fa || req.actor.hw2faVerified),
                    actPayloadSha256 = contentSha,
                    b1RowHashesJson = b1Hashes,
                    effNow = effNow,
                    bumpRecordedSeq = true,
                )
                val seq = recSeq!!

                T3AtomicHelper.insertEventAndLegs(
                    conn = conn,
                    entityId = req.entityId.value,
                    recordedSeq = seq,
                    recordedAt = effNow,
                    occurredOn = occurredOn,
                    attributedPeriod = effectivePeriod.value,
                    bookId = effectiveBookId,
                    packId = sp.primaryPackId,
                    recordType = sp.recordType,
                    recordId = recId,
                    versionNo = nextVer,
                    status = "APPROVED_COMMITTED",
                    compartmentId = compartmentId,
                    interventionTag = interventionTag,
                    payloadJson = finalPayloadJson,
                    textEnvelopesJson = envelopesJson,
                    contentSha256 = contentSha,
                    actor = req.actor.copy(principalKeyId = verifiedPrincipal),
                    taint = draftTaint,
                    authorityActId = actId,
                    eventId = eventId,
                    legs = parsedLegs,
                    legIds = legIds,
                )
                PiiVault.rebindStagedFieldKeysInTx(conn, req.entityId, req.proposalId, eventId)

                conn.prepareStatement("UPDATE public.staged_proposal SET status = 'APPROVED_COMMITTED', updated_at_utc = ? WHERE proposal_id = ?").use { ps ->
                    ps.setTimestamp(1, Timestamp.from(effNow))
                    ps.setObject(2, req.proposalId)
                    ps.executeUpdate()
                }

                if (primaryCounterparty != null && effectiveExposure > 0L) {
                    StaffAiAndSplittingGuard.recordSpendInTx(
                        conn = conn,
                        entityId = req.entityId,
                        counterpartyId = primaryCounterparty,
                        contractId = effectiveContractId,
                        recordType = sp.recordType,
                        functionalKrwMinor = effectiveExposure,
                        recordedAtUtc = effNow,
                        eventId = eventId,
                        stagedProposalId = req.proposalId,
                        authorityActId = actId,
                    )
                }

                // Record object-level intervention log (F-12 / M4 View 3 — ZERO person IDs).
                recordObjectInterventionInTx(
                    conn = conn,
                    entityId = req.entityId,
                    moduleId = sp.moduleId ?: "CORE",
                    recordType = sp.recordType,
                    eventId = eventId,
                    attributedPeriod = effectivePeriod,
                    interventionTag = interventionTag,
                    rationaleCode = req.rationaleCode,
                    wonDeltaMinor = effectiveExposure,
                    currencyCode = sp.currencyCode,
                    verifiedAcks = combinedRequiredAcks.map { it.ackKey },
                    authorityActId = actId,
                    recordedAtUtc = effNow,
                )

                // Atomically commit fenced B-07 non-statutory Tier-1 team preference inside the same T3 transaction.
                var createdCardId: String? = null
                if (synthesizedPrecedent != null) {
                    val optIn = req.precedentOptIn!!
                    val cardId = "prec_${UUID.randomUUID().toString().take(12)}"
                    conn.prepareStatement(
                        """
                        INSERT INTO approval_desk.team_precedent_card (
                            row_id, card_id, entity_id, workflow_category, module_id,
                            tier, lifecycle_state, ratification_channel, precedent_domain,
                            compartment_ids, scope_filter_json, contract_bound,
                            valid_from_kst, valid_to_kst, taint_verified_clean,
                            structured_diff_field, structured_diff_value, prose_rule_ko,
                            write_gate_lane, created_by_seat_id, source_approval_act_id,
                            source_event_id, created_at_utc, valid_from_seq
                        ) VALUES (
                            ?,?,?,?,?,
                            'TIER_B_RATIFIED_PRECEDENT','ACTIVE_RATIFIED','APPROVAL_CARD_ONETAP','TEAM_OPERATING_PREFERENCE',
                            ?,?::jsonb,'NONE',
                            ?,?,TRUE,
                            ?,?,?,
                            ?,?,?,?,?,?
                        )
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, cardId)
                        ps.setString(3, req.entityId.value)
                        ps.setString(4, optIn.workflowCategory.name)
                        ps.setString(5, optIn.moduleId)
                        ps.setArray(6, conn.createArrayOf("text", arrayOf(synthesizedPrecedent.normalizedCompartmentId)))
                        ps.setString(7, CanonicalJson.serialize(synthesizedPrecedent.normalizedScope))
                        ps.setObject(8, effNow.atZone(KST).toLocalDate())
                        ps.setObject(9, synthesizedPrecedent.validToKst)
                        ps.setString(10, synthesizedPrecedent.structuredDiffField)
                        ps.setString(11, synthesizedPrecedent.structuredDiffValue)
                        ps.setString(12, synthesizedPrecedent.proseRuleKo)
                        ps.setString(13, optIn.targetWriteGateLane.name)
                        ps.setString(14, req.actor.seatId!!)
                        ps.setObject(15, actId)
                        ps.setObject(16, eventId)
                        ps.setTimestamp(17, Timestamp.from(effNow))
                        ps.setLong(18, seq)
                        ps.executeUpdate()
                    }
                    createdCardId = cardId
                }

                incrementAggregateCardLoadInTx(
                    conn = conn,
                    entityId = req.entityId,
                    dateKst = effNow.atZone(KST).toLocalDate(),
                    moduleId = sp.moduleId ?: "CORE",
                    urgencyTier = UrgencyTier.valueOf(sp.urgencyTier),
                    cardType = effectiveCardPattern,
                    clearedDelta = 1,
                )

                T3AtomicHelper.persistChainHead(conn, head)
                conn.commit()
                return SingleItemSignResult(
                    t3ActId = actId,
                    eventId = eventId,
                    interventionTag = interventionTag,
                    wysiwysSha256 = wysiwysSha,
                    createdPrecedentCardId = createdCardId,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * B-07 1-click temporal revert (never mutates in place; closes valid_to_seq under fn_t1_temporal_guard
     * and appends a lifecycle_state = 'REVOKED' row bound to a T3 act).
     * Restricted strictly to the creating seat, its parent seat in `t1_org_seat`, `SEAT_ACCT_LEAD`, or `SEAT_CFO`.
     */
    fun revertTeamPrecedent(
        entityId: EntityId,
        cardId: String,
        actor: ActorRef,
        attributedPeriod: PeriodId,
        nowUtc: Instant = Instant.now(),
    ): UUID {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = T3AtomicHelper.lockChainHead(conn, entityId.value)
                val effNow = T3AtomicHelper.clampMonotonicNow(nowUtc, T3AtomicHelper.dbClockNow(conn), head.lastRecordedAt)
                val seatInfo = T3AtomicHelper.verifyActiveHumanSeatInfo(conn, entityId, actor, effNow)
                val verifiedPrincipal = seatInfo.principalKeyId
                Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(conn, entityId, "STATUTORY", attributedPeriod)
                T3AtomicHelper.assertPeriodProvisioned(conn, attributedPeriod)

                val cur = conn.prepareStatement(
                    """
                    SELECT * FROM approval_desk.team_precedent_card
                    WHERE entity_id = ? AND card_id = ? AND valid_to_seq IS NULL
                    FOR UPDATE
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, cardId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) throw Layer0Error("ERR_PRECEDENT_NOT_FOUND", "No active precedent card '$cardId'")
                        if (rs.getString("lifecycle_state") == "REVOKED") {
                            throw Layer0Error("ERR_PRECEDENT_ALREADY_REVOKED", "Precedent '$cardId' already revoked")
                        }
                        @Suppress("UNCHECKED_CAST")
                        val comps = (rs.getArray("compartment_ids").array as Array<String>).toList()
                        mapOf(
                            "row_id" to (rs.getObject("row_id") as UUID),
                            "workflow_category" to rs.getString("workflow_category"),
                            "module_id" to rs.getString("module_id"),
                            "tier" to rs.getString("tier"),
                            "ratification_channel" to rs.getString("ratification_channel"),
                            "precedent_domain" to rs.getString("precedent_domain"),
                            "compartment_ids" to comps,
                            "scope_filter_json" to rs.getString("scope_filter_json"),
                            "contract_bound" to rs.getString("contract_bound"),
                            "valid_from_kst" to rs.getObject("valid_from_kst", LocalDate::class.java),
                            "valid_to_kst" to rs.getObject("valid_to_kst", LocalDate::class.java),
                            "taint_verified_clean" to rs.getBoolean("taint_verified_clean"),
                            "structured_diff_field" to rs.getString("structured_diff_field"),
                            "structured_diff_value" to rs.getString("structured_diff_value"),
                            "prose_rule_ko" to rs.getString("prose_rule_ko"),
                            "write_gate_lane" to rs.getString("write_gate_lane"),
                            "created_by_seat_id" to rs.getString("created_by_seat_id"),
                            "source_approval_act_id" to (rs.getObject("source_approval_act_id") as? UUID),
                            "source_event_id" to (rs.getObject("source_event_id") as? UUID),
                        )
                    }
                }
                val createdBySeat = cur["created_by_seat_id"] as? String
                val callerSeat = actor.seatId!!
                val authorized = callerSeat == createdBySeat ||
                    callerSeat in setOf("SEAT_ACCT_LEAD", "SEAT_CFO") ||
                    seatInfo.seatCode.uppercase() in setOf("CFO", "ACCT_LEAD") ||
                    (createdBySeat != null && isParentSeatInOrgGraph(conn, entityId, childSeatId = createdBySeat, candidateParentSeatId = callerSeat))
                if (!authorized) {
                    throw Layer0Error(
                        "ERR_PRECEDENT_REVERT_UNAUTHORIZED",
                        "Seat '$callerSeat' is not authorized to revert precedent '$cardId' owned by '$createdBySeat'",
                    )
                }

                val eventId = UUID.randomUUID()
                val payloadJson = CanonicalJson.serialize(mapOf("action" to "REVOKE_B07_PRECEDENT", "card_id" to cardId))
                val contentSha = CanonicalJson.sha256Tagged(payloadJson)
                val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to eventId.toString(), "sha256" to contentSha)))

                val (revokeActId, recSeq, _) = T3AtomicHelper.insertSealedAct(
                    conn = conn,
                    head = head,
                    bundleSha256 = contentSha,
                    actKind = "SYS:B07_PRECEDENT_REVOKE",
                    outcome = "COMMITTED",
                    uiLaneLabel = "5C",
                    committedIds = listOf(eventId.toString()),
                    authorityBasis = "B07_ONETAP_REVERT",
                    actor = actor.copy(principalKeyId = verifiedPrincipal),
                    actPayloadSha256 = contentSha,
                    b1RowHashesJson = b1Hashes,
                    effNow = effNow,
                    bumpRecordedSeq = true,
                )
                val seq = recSeq!!

                conn.prepareStatement(
                    "UPDATE approval_desk.team_precedent_card SET valid_to_seq = ? WHERE row_id = ? AND valid_to_seq IS NULL",
                ).use { ps ->
                    ps.setLong(1, seq)
                    ps.setObject(2, cur["row_id"] as UUID)
                    ps.executeUpdate()
                }
                @Suppress("UNCHECKED_CAST")
                val comps = (cur["compartment_ids"] as List<String>).toTypedArray()
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.team_precedent_card (
                        row_id, card_id, entity_id, workflow_category, module_id,
                        tier, lifecycle_state, ratification_channel, precedent_domain,
                        compartment_ids, scope_filter_json, contract_bound,
                        valid_from_kst, valid_to_kst, taint_verified_clean,
                        structured_diff_field, structured_diff_value, prose_rule_ko,
                        write_gate_lane, created_by_seat_id, source_approval_act_id,
                        source_event_id, revoked_by_act_id, created_at_utc, valid_from_seq
                    ) VALUES (
                        ?,?,?,?,?,
                        ?,'REVOKED',?,?,
                        ?,?::jsonb,?,
                        ?,?,?,
                        ?,?,?,
                        ?,?,?,?,?,?,?
                    )
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, cardId)
                    ps.setString(3, entityId.value)
                    ps.setString(4, cur["workflow_category"] as String)
                    ps.setString(5, cur["module_id"] as String)
                    ps.setString(6, cur["tier"] as String)
                    ps.setString(7, cur["ratification_channel"] as String)
                    ps.setString(8, cur["precedent_domain"] as String)
                    ps.setArray(9, conn.createArrayOf("text", comps))
                    ps.setString(10, cur["scope_filter_json"] as String)
                    ps.setString(11, cur["contract_bound"] as String)
                    ps.setObject(12, cur["valid_from_kst"] as LocalDate)
                    val vt = cur["valid_to_kst"] as? LocalDate
                    if (vt != null) ps.setObject(13, vt) else ps.setNull(13, java.sql.Types.DATE)
                    ps.setBoolean(14, cur["taint_verified_clean"] as Boolean)
                    ps.setString(15, cur["structured_diff_field"] as? String)
                    ps.setString(16, cur["structured_diff_value"] as? String)
                    ps.setString(17, cur["prose_rule_ko"] as String)
                    ps.setString(18, cur["write_gate_lane"] as String)
                    ps.setString(19, cur["created_by_seat_id"] as? String)
                    val sa = cur["source_approval_act_id"] as? UUID
                    if (sa != null) ps.setObject(20, sa) else ps.setNull(20, java.sql.Types.OTHER)
                    val se = cur["source_event_id"] as? UUID
                    if (se != null) ps.setObject(21, se) else ps.setNull(21, java.sql.Types.OTHER)
                    ps.setObject(22, revokeActId)
                    ps.setTimestamp(23, Timestamp.from(effNow))
                    ps.setLong(24, seq)
                    ps.executeUpdate()
                }

                val recId = UUID.nameUUIDFromBytes("prec_rev:${entityId.value}:$cardId".toByteArray())
                T3AtomicHelper.insertEventAndLegs(
                    conn = conn,
                    entityId = entityId.value,
                    recordedSeq = seq,
                    recordedAt = effNow,
                    occurredOn = effNow.atZone(KST).toLocalDate(),
                    attributedPeriod = attributedPeriod.value,
                    bookId = "STATUTORY",
                    packId = "sys.core",
                    recordType = "sys.precedent_revoke",
                    recordId = recId,
                    versionNo = T3AtomicHelper.lookupRecordVersion(conn, entityId.value, "sys.precedent_revoke", recId) + 1,
                    status = "REVOKED",
                    compartmentId = comps.firstOrNull() ?: "GOV",
                    payloadJson = payloadJson,
                    contentSha256 = contentSha,
                    actor = actor.copy(principalKeyId = verifiedPrincipal),
                    authorityActId = revokeActId,
                    eventId = eventId,
                )

                T3AtomicHelper.persistChainHead(conn, head)
                conn.commit()
                return revokeActId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * Weekly B-07 one-tap precedent digest (Spec 4C §3.2 Fence 3: Monday 08:30 KST past-7-day audit list).
     */
    fun queryWeeklyPrecedentDigest(entityId: EntityId, nowUtc: Instant = Instant.now()): List<PrecedentCardRecord> {
        val sinceUtc = nowUtc.minusSeconds(7L * 86_400L)
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            return conn.prepareStatement(
                """
                SELECT row_id, card_id, entity_id, workflow_category, module_id, lifecycle_state,
                       ratification_channel, compartment_ids, scope_filter_json::text,
                       valid_from_kst, valid_to_kst, prose_rule_ko,
                       source_approval_act_id, source_event_id, revoked_by_act_id
                FROM approval_desk.team_precedent_card
                WHERE entity_id = ? AND ratification_channel = 'APPROVAL_CARD_ONETAP'
                  AND valid_to_seq IS NULL AND created_at_utc >= ?
                ORDER BY created_at_utc DESC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setTimestamp(2, Timestamp.from(sinceUtc))
                ps.executeQuery().use { rs ->
                    val out = mutableListOf<PrecedentCardRecord>()
                    while (rs.next()) {
                        @Suppress("UNCHECKED_CAST")
                        val comps = (rs.getArray("compartment_ids").array as Array<String>)
                        val scopeNode = CanonicalJson.mapper.readTree(rs.getString("scope_filter_json"))
                        val scopeMap = linkedMapOf<String, String>()
                        scopeNode.fields().forEachRemaining { (k, v) -> scopeMap[k] = v.asText() }
                        out.add(
                            PrecedentCardRecord(
                                rowId = rs.getObject("row_id") as UUID,
                                cardId = rs.getString("card_id"),
                                entityId = rs.getString("entity_id"),
                                workflowCategory = WorkflowCategory.valueOf(rs.getString("workflow_category")),
                                moduleId = rs.getString("module_id"),
                                lifecycleState = rs.getString("lifecycle_state"),
                                ratificationChannel = rs.getString("ratification_channel"),
                                compartmentId = comps.firstOrNull().orEmpty(),
                                scopeFilter = scopeMap,
                                validFromKst = rs.getObject("valid_from_kst", LocalDate::class.java),
                                validToKst = rs.getObject("valid_to_kst", LocalDate::class.java),
                                proseRuleKo = rs.getString("prose_rule_ko"),
                                sourceApprovalActId = rs.getObject("source_approval_act_id") as? UUID,
                                sourceEventId = rs.getObject("source_event_id") as? UUID,
                                revokedByActId = rs.getObject("revoked_by_act_id") as? UUID,
                            ),
                        )
                    }
                    out
                }
            }
        }
    }

    private fun revokePrecedentInTx(
        conn: Connection,
        entityId: EntityId,
        cardId: String,
        revokeSeq: Long,
        revokeActId: UUID,
        effNow: Instant,
    ) {
        val cur = conn.prepareStatement(
            "SELECT * FROM approval_desk.team_precedent_card WHERE entity_id = ? AND card_id = ? AND valid_to_seq IS NULL FOR UPDATE",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, cardId)
            ps.executeQuery().use { rs ->
                if (!rs.next() || rs.getString("lifecycle_state") == "REVOKED") return
                @Suppress("UNCHECKED_CAST")
                val comps = (rs.getArray("compartment_ids").array as Array<String>)
                mapOf(
                    "row_id" to (rs.getObject("row_id") as UUID),
                    "workflow_category" to rs.getString("workflow_category"),
                    "module_id" to rs.getString("module_id"),
                    "tier" to rs.getString("tier"),
                    "ratification_channel" to rs.getString("ratification_channel"),
                    "precedent_domain" to rs.getString("precedent_domain"),
                    "compartment_ids" to comps,
                    "scope_filter_json" to rs.getString("scope_filter_json"),
                    "contract_bound" to rs.getString("contract_bound"),
                    "valid_from_kst" to rs.getObject("valid_from_kst", LocalDate::class.java),
                    "valid_to_kst" to rs.getObject("valid_to_kst", LocalDate::class.java),
                    "taint_verified_clean" to rs.getBoolean("taint_verified_clean"),
                    "structured_diff_field" to rs.getString("structured_diff_field"),
                    "structured_diff_value" to rs.getString("structured_diff_value"),
                    "prose_rule_ko" to rs.getString("prose_rule_ko"),
                    "write_gate_lane" to rs.getString("write_gate_lane"),
                    "created_by_seat_id" to rs.getString("created_by_seat_id"),
                    "source_approval_act_id" to (rs.getObject("source_approval_act_id") as? UUID),
                    "source_event_id" to (rs.getObject("source_event_id") as? UUID),
                )
            }
        }
        conn.prepareStatement(
            "UPDATE approval_desk.team_precedent_card SET valid_to_seq = ? WHERE row_id = ? AND valid_to_seq IS NULL",
        ).use { ps ->
            ps.setLong(1, revokeSeq)
            ps.setObject(2, cur["row_id"] as UUID)
            ps.executeUpdate()
        }
        @Suppress("UNCHECKED_CAST")
        val comps = cur["compartment_ids"] as Array<String>
        conn.prepareStatement(
            """
            INSERT INTO approval_desk.team_precedent_card (
                row_id, card_id, entity_id, workflow_category, module_id,
                tier, lifecycle_state, ratification_channel, precedent_domain,
                compartment_ids, scope_filter_json, contract_bound,
                valid_from_kst, valid_to_kst, taint_verified_clean,
                structured_diff_field, structured_diff_value, prose_rule_ko,
                write_gate_lane, created_by_seat_id, source_approval_act_id,
                source_event_id, revoked_by_act_id, created_at_utc, valid_from_seq
            ) VALUES (
                ?,?,?,?,?,
                ?,'REVOKED',?,?,
                ?,?::jsonb,?,
                ?,?,?,
                ?,?,?,
                ?,?,?,?,?,?,?
            )
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, cardId)
            ps.setString(3, entityId.value)
            ps.setString(4, cur["workflow_category"] as String)
            ps.setString(5, cur["module_id"] as String)
            ps.setString(6, cur["tier"] as String)
            ps.setString(7, cur["ratification_channel"] as String)
            ps.setString(8, cur["precedent_domain"] as String)
            ps.setArray(9, conn.createArrayOf("text", comps))
            ps.setString(10, cur["scope_filter_json"] as String)
            ps.setString(11, cur["contract_bound"] as String)
            ps.setObject(12, cur["valid_from_kst"] as LocalDate)
            val vt = cur["valid_to_kst"] as? LocalDate
            if (vt != null) ps.setObject(13, vt) else ps.setNull(13, java.sql.Types.DATE)
            ps.setBoolean(14, cur["taint_verified_clean"] as Boolean)
            ps.setString(15, cur["structured_diff_field"] as? String)
            ps.setString(16, cur["structured_diff_value"] as? String)
            ps.setString(17, cur["prose_rule_ko"] as String)
            ps.setString(18, cur["write_gate_lane"] as String)
            ps.setString(19, cur["created_by_seat_id"] as? String)
            val sa = cur["source_approval_act_id"] as? UUID
            if (sa != null) ps.setObject(20, sa) else ps.setNull(20, java.sql.Types.OTHER)
            val se = cur["source_event_id"] as? UUID
            if (se != null) ps.setObject(21, se) else ps.setNull(21, java.sql.Types.OTHER)
            ps.setObject(22, revokeActId)
            ps.setTimestamp(23, Timestamp.from(effNow))
            ps.setLong(24, revokeSeq)
            ps.executeUpdate()
        }
    }

    // =========================================================================
    // 4. Card Type 2 (sign_batch with C5 15-item UI default / 25 hard core cap)
    // =========================================================================

    fun signBatchCard(
        entityId: EntityId,
        itemDecisions: List<BatchItemDecision>,
        actor: ActorRef,
        originSurface: OriginSurface = OriginSurface.APPROVAL_DESK_R5,
        uiChunkLimit: Int = C5_UI_DEFAULT_BATCH_SIZE,
        precedentOptIn: Map<String, Any?>? = null,
        itemCounterparties: Map<UUID, String> = emptyMap(),
        nowUtc: Instant = Instant.now(),
    ): SignBatchResult {
        StaffAiAndSplittingGuard.assertNoDirectWorkspaceCommitOrSign(originSurface, "SIGN_BATCH")
        if (precedentOptIn != null || itemDecisions.any { it.saveAsPrecedent }) {
            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "sign_batch permanently forbids B-07 precedent creation")
        }
        if (uiChunkLimit !in C5_MIN_BATCH_SIZE..C5_HARD_CORE_BATCH_CAP) {
            throw Layer0Error("ERR_BATCH_EXCEEDS_CAP", "C5 batch chunk size must be $C5_MIN_BATCH_SIZE..$C5_HARD_CORE_BATCH_CAP, got $uiChunkLimit")
        }
        if (itemDecisions.isEmpty() || itemDecisions.size > uiChunkLimit || itemDecisions.size > C5_HARD_CORE_BATCH_CAP) {
            throw Layer0Error("ERR_BATCH_EXCEEDS_CAP", "Batch size ${itemDecisions.size} exceeds C5 limit $uiChunkLimit (core cap $C5_HARD_CORE_BATCH_CAP)")
        }

        // Pre-check WR-01 closed periods (on APPROVE decisions) & authoritative DB Art. 398 recusal across all batch items.
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val (verifiedPrincipal, _) = T3AtomicHelper.verifyActiveHumanSeat(conn, entityId, actor, nowUtc)
            for (dec in itemDecisions) {
                val propRow = conn.prepareStatement(
                    "SELECT bundle_payload_json::text FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, dec.proposalId)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else null }
                }
                val node = propRow?.let { CanonicalJson.mapper.readTree(it) }
                val legs = parseStagedLegs(node?.get("legs"))
                val counterparties = extractAuthoritativeCounterparties(node, legs, itemCounterparties[dec.proposalId])
                for (cp in counterparties) {
                    val rp = CommercialAct398Guard.lookupRelatedPartyInterest(conn, entityId, cp)
                    if (rp.isRelatedParty) {
                        CommercialAct398Guard.assertNotRecused(rp, actor, verifiedPrincipal)
                        throw Layer0Error("ERR_BATCH_FORBIDDEN_ITEM", "Commercial Act Art. 398 related-party item forbidden in sign_batch")
                    }
                }
                // Allow REJECT / SKIP cleanup on stale items in closed months; hard-block APPROVE into closed months.
                if (dec.decision.equals("APPROVE", ignoreCase = true) && node != null) {
                    val pStr = node.get("attributed_period")?.asText()
                    val bId = node.get("book_id")?.asText() ?: "STATUTORY"
                    if (pStr != null) {
                        val per = PeriodId(pStr)
                        Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(conn, entityId, bId, per)
                        for (legBook in legs.map { it.bookId }.distinct()) {
                            if (legBook != bId) Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(conn, entityId, legBook, per)
                        }
                    }
                }
            }
        }

        val res = writeGate.signBatch(
            entityId = entityId,
            itemDecisions = itemDecisions,
            actor = actor,
            originSurface = originSurface,
            maxBatchSize = uiChunkLimit,
            precedentOptIn = null,
            nowUtc = nowUtc,
        )

        // Record aggregate batch telemetry (by real module_id!), object intervention rows, and splitting spend ledger (0 person IDs).
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val committed = res.outcomes.filter { it.outcome == "COMMITTED" && it.eventId != null }
                val moduleCounts = linkedMapOf<Pair<String, UrgencyTier>, Int>()
                for (item in committed) {
                    val spMeta = conn.prepareStatement(
                        "SELECT module_id, record_type, urgency_tier, exposure_minor, currency_code, bundle_payload_json::text FROM public.staged_proposal WHERE proposal_id = ?",
                    ).use { ps ->
                        ps.setObject(1, item.proposalId)
                        ps.executeQuery().use { rs ->
                            rs.next()
                            listOf(
                                rs.getString("module_id") ?: "CORE",
                                rs.getString("record_type"),
                                rs.getString("urgency_tier"),
                                rs.getLong("exposure_minor").toString(),
                                rs.getString("currency_code"),
                                rs.getString("bundle_payload_json"),
                            )
                        }
                    }
                    val modId = spMeta[0]
                    val recType = spMeta[1]
                    val urgency = UrgencyTier.valueOf(spMeta[2])
                    val expMinor = spMeta[3].toLong()
                    val ccy = spMeta[4]
                    val bundleNode = CanonicalJson.mapper.readTree(spMeta[5])
                    val pStr = bundleNode.get("attributed_period")?.asText()
                        ?: nowUtc.atZone(KST).toLocalDate().toString().substring(0, 7)

                    recordObjectInterventionInTx(
                        conn = conn,
                        entityId = entityId,
                        moduleId = modId,
                        recordType = recType,
                        eventId = item.eventId!!,
                        attributedPeriod = PeriodId(pStr),
                        interventionTag = "STANDARD",
                        rationaleCode = "BATCH_APPROVED",
                        wonDeltaMinor = expMinor,
                        currencyCode = ccy,
                        verifiedAcks = emptyList(),
                        authorityActId = item.t3ActId!!,
                        recordedAtUtc = nowUtc,
                    )
                    val primaryCp = extractAuthoritativeCounterparties(
                        bundleNode,
                        parseStagedLegs(bundleNode.get("legs")),
                        itemCounterparties[item.proposalId],
                    ).firstOrNull()
                    if (primaryCp != null && expMinor > 0L) {
                        StaffAiAndSplittingGuard.recordSpendInTx(
                            conn = conn,
                            entityId = entityId,
                            counterpartyId = primaryCp,
                            contractId = bundleNode.get("payload")?.get("contract_id")?.asText(),
                            recordType = recType,
                            functionalKrwMinor = expMinor,
                            recordedAtUtc = nowUtc,
                            eventId = item.eventId,
                            stagedProposalId = item.proposalId,
                            authorityActId = item.t3ActId!!,
                        )
                    }
                    val key = modId to urgency
                    moduleCounts[key] = (moduleCounts[key] ?: 0) + 1
                }
                val dateKst = nowUtc.atZone(KST).toLocalDate()
                for ((key, count) in moduleCounts) {
                    incrementAggregateCardLoadInTx(
                        conn = conn,
                        entityId = entityId,
                        dateKst = dateKst,
                        moduleId = key.first,
                        urgencyTier = key.second,
                        cardType = CardPattern.SIGN_BATCH,
                        clearedDelta = count,
                        batchedItemsDelta = count,
                        batchSigsDelta = 1,
                    )
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return res
    }

    // =========================================================================
    // 5. Card Type 3 (Plan-First: Tier A / Tier B, LIFETIME quota, B-11 2-yr lock)
    // =========================================================================

    fun stagePlanFirstCard(req: PlanFirstRequest): Pair<UUID, UUID> {
        if (req.allowedSteps.isEmpty()) throw Layer0Error("ERR_INVALID_PLAN", "Execution plan requires >= 1 allowed step")
        if (!req.validToUtc.isAfter(req.validFromUtc)) throw Layer0Error("ERR_INVALID_PLAN", "valid_to_utc must be after valid_from_utc")
        if (req.aggregateCap.amountMinor <= 0L) throw Layer0Error("ERR_INVALID_PLAN", "aggregateCap must be > 0")
        if (req.planTier != PlanTier.TIER_B_DEPT_FRAMING) {
            // Applies to ALL Tier-A auto-clearing plans (TIER_A_STANDALONE_5D AND TIER_A_MANDATE_CHILD).
            if (req.allowedSteps.any { it.isBindingExternalContract || it.isSubcontractArt3 }) {
                throw Layer0Error(
                    "ERR_PLAN_FORBIDDEN_EXTERNAL_STEP",
                    "Tier-A auto-clearing plan forbids binding external contracts or Subcontract Act Art. 3 POs",
                )
            }
        }
        if (req.planTier == PlanTier.TIER_A_MANDATE_CHILD && req.parentMandateId.isNullOrBlank()) {
            throw Layer0Error("ERR_PLAN_5A_REQUIRES_5D_MANDATE", "TIER_A_MANDATE_CHILD requires active 5D parent_mandate_id")
        }
        if (req.planTier == PlanTier.TIER_B_DEPT_FRAMING && req.parentMandateId != null) {
            throw Layer0Error("ERR_INVALID_PLAN", "TIER_B_DEPT_FRAMING must have parent_mandate_id=null")
        }

        // Pre-validate A-04 permanent lock, entitlement_module LIVE/eval/crutch graduation, WR-01 open period, and parent mandate containment BEFORE staging a proposal.
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(conn, req.entityId, "STATUTORY", req.attributedPeriod)
            val ent = loadEntitlementForRouter(conn, req.entityId, req.moduleId)
            if (ent == null || ent.activationState != "LIVE" || !ent.evalPassed) {
                throw Layer0Error(
                    "ERR_MODULE_NOT_LIVE",
                    "Module '${req.moduleId}' is not LIVE with eval_passed=true for execution plan staging",
                )
            }
            if (req.planTier != PlanTier.TIER_B_DEPT_FRAMING) {
                val policyClass = conn.prepareStatement(
                    "SELECT autonomy_policy_class FROM approval_desk.a04_module_catalog WHERE module_id = ?",
                ).use { ps ->
                    ps.setString(1, req.moduleId)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else null }
                }
                if (policyClass == "LAW_PHYSICS_PERMANENT" || ent.autonomyPolicyClass == "LAW_PHYSICS_PERMANENT") {
                    throw Layer0Error(
                        "ERR_A04_LAW_PHYSICS_PERMANENT_LOCK",
                        "Module '${req.moduleId}' is LAW_PHYSICS_PERMANENT and cannot hold a Tier-A auto-clearing execution plan",
                    )
                }
                if (ent.autonomyPolicyClass == "OUTCOME_GATED_CRUTCH" && ent.graduatedActionSpecs.isEmpty()) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Ungraduated/fallen-back crutch module '${req.moduleId}' cannot stage a Tier-A auto-clearing execution plan",
                    )
                }
            }
            if (req.planTier == PlanTier.TIER_A_MANDATE_CHILD) {
                verifyParentMandateContainment(
                    conn = conn,
                    entityId = req.entityId,
                    parentMandateId = req.parentMandateId!!,
                    aggregateCapMinor = req.aggregateCap.amountMinor,
                    currencyCode = req.aggregateCap.unitCode,
                    planValidToUtc = req.validToUtc,
                    allowedSteps = req.allowedSteps,
                    nowUtc = req.nowUtc,
                )
            }
        }

        val planId = UUID.randomUUID()
        val uiLane = if (req.planTier == PlanTier.TIER_B_DEPT_FRAMING) "5C" else "5D"
        val staged = writeGate.submit(
            SubmitBundle(
                entityId = req.entityId,
                actor = req.proposer,
                packId = "sys.core",
                moduleId = req.moduleId,
                recordType = "sys.execution_plan",
                recordId = planId,
                occurredOn = req.nowUtc.atZone(KST).toLocalDate(),
                attributedPeriod = req.attributedPeriod,
                compartmentId = req.compartmentId,
                stageAsProposal = true,
                uiLaneLabel = uiLane,
                requires2fa = (uiLane == "5D"),
                exposureMinor = req.aggregateCap.amountMinor,
                currencyCode = req.aggregateCap.unitCode,
                payload = mapOf(
                    "plan_id" to planId.toString(),
                    "plan_tier" to req.planTier.name,
                    "aggregate_cap_minor" to req.aggregateCap.amountMinor,
                    "parent_mandate_id" to req.parentMandateId,
                ),
                nowUtc = req.nowUtc,
            ),
        )
        val proposalId = staged.stagedProposalId!!

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                if (req.planTier == PlanTier.TIER_A_MANDATE_CHILD) {
                    verifyParentMandateContainment(
                        conn = conn,
                        entityId = req.entityId,
                        parentMandateId = req.parentMandateId!!,
                        aggregateCapMinor = req.aggregateCap.amountMinor,
                        currencyCode = req.aggregateCap.unitCode,
                        planValidToUtc = req.validToUtc,
                        allowedSteps = req.allowedSteps,
                        nowUtc = req.nowUtc,
                    )
                }
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.execution_plan (
                        plan_id, entity_id, staged_proposal_id, plan_tier, plan_title_ko,
                        parent_mandate_id, aggregate_cap_minor, currency_code, minor_unit_scale,
                        allowed_steps_json, interrupt_triggers, valid_from_utc, valid_to_utc,
                        replay_verified, status, created_at_utc, updated_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?::jsonb,?,?,?,?,'PENDING_APPROVAL',?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, planId)
                    ps.setString(2, req.entityId.value)
                    ps.setObject(3, proposalId)
                    ps.setString(4, req.planTier.name)
                    ps.setString(5, CanonicalJson.normalizeNfc(req.planTitleKo))
                    ps.setString(6, req.parentMandateId)
                    ps.setLong(7, req.aggregateCap.amountMinor)
                    ps.setString(8, req.aggregateCap.unitCode)
                    ps.setShort(9, req.aggregateCap.unitScale)
                    ps.setString(10, CanonicalJson.serialize(req.allowedSteps.map { it.toCanonicalMap() }))
                    ps.setArray(11, conn.createArrayOf("text", req.interruptTriggers.toTypedArray()))
                    ps.setTimestamp(12, Timestamp.from(req.validFromUtc))
                    ps.setTimestamp(13, Timestamp.from(req.validToUtc))
                    ps.setBoolean(14, req.replayVerified)
                    ps.setTimestamp(15, Timestamp.from(req.nowUtc))
                    ps.setTimestamp(16, Timestamp.from(req.nowUtc))
                    ps.executeUpdate()
                }
                conn.commit()
                return planId to proposalId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    fun approvePlanFirstCard(
        entityId: EntityId,
        planId: UUID,
        approver: ActorRef,
        attributedPeriod: PeriodId,
        passkeyAssertion: WebAuthnAssertion? = null,
        expectedRpId: String = "approval.os.kr",
        expectedOrigin: String = "https://approval.os.kr",
        tlsVersion: String = "TLSv1.3",
        nowUtc: Instant = Instant.now(),
    ): UUID {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = T3AtomicHelper.lockChainHead(conn, entityId.value)
                val effNow = T3AtomicHelper.clampMonotonicNow(nowUtc, T3AtomicHelper.dbClockNow(conn), head.lastRecordedAt)
                val seatInfo = T3AtomicHelper.verifyActiveHumanSeatInfo(conn, entityId, approver, effNow)
                val verifiedPrincipal = seatInfo.principalKeyId
                Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(conn, entityId, "STATUTORY", attributedPeriod)
                T3AtomicHelper.assertPeriodProvisioned(conn, attributedPeriod)

                val plan = conn.prepareStatement(
                    "SELECT * FROM approval_desk.execution_plan WHERE entity_id = ? AND plan_id = ? FOR UPDATE",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, planId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) throw Layer0Error("ERR_PLAN_NOT_FOUND", "Unknown execution_plan $planId")
                        if (rs.getString("status") != "PENDING_APPROVAL") {
                            throw Layer0Error("ERR_PLAN_INVALID_STATE", "Plan status=${rs.getString("status")}")
                        }
                        mapOf(
                            "tier" to PlanTier.valueOf(rs.getString("plan_tier")),
                            "proposal_id" to (rs.getObject("staged_proposal_id") as UUID),
                            "parent_mandate_id" to rs.getString("parent_mandate_id"),
                            "cap" to rs.getLong("aggregate_cap_minor"),
                            "ccy" to rs.getString("currency_code"),
                            "scale" to rs.getShort("minor_unit_scale"),
                            "valid_to" to rs.getTimestamp("valid_to_utc").toInstant(),
                            "replay_verified" to rs.getBoolean("replay_verified"),
                            "allowed_steps_json" to rs.getString("allowed_steps_json"),
                        )
                    }
                }
                val tier = plan["tier"] as PlanTier
                val proposalId = plan["proposal_id"] as UUID
                val sp = loadProposalForUpdate(conn, entityId, proposalId)
                if (sp.proposerPersonTokenId == approver.personTokenId || sp.proposerPrincipalKeyId == verifiedPrincipal) {
                    throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "Plan approver cannot equal proposer")
                }
                val validTo = plan["valid_to"] as Instant
                if (effNow.isAfter(validTo)) {
                    throw Layer0Error("ERR_PLAN_EXPIRED", "Execution plan $planId already expired at $validTo")
                }

                // Verify module entitlement is still LIVE + eval_passed (and crutch graduated for Tier-A).
                val planModuleId = sp.moduleId
                val ent = planModuleId?.let { loadEntitlementForRouter(conn, entityId, it) }
                if (planModuleId != null && (ent == null || ent.activationState != "LIVE" || !ent.evalPassed)) {
                    throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module '$planModuleId' is not LIVE with eval_passed=true")
                }
                val isCfo = approver.seatId == "SEAT_CFO" ||
                    seatInfo.seatCode.equals("CFO", ignoreCase = true) ||
                    seatInfo.roleTags.any { it.equals("CFO", ignoreCase = true) }
                if (tier != PlanTier.TIER_B_DEPT_FRAMING) {
                    if (!isCfo) {
                        throw Layer0Error(
                            "ERR_EXCEEDS_AUTHORITY_CAP",
                            "Tier-A Plan-First approval requires active CFO 5D authority (got seat '${approver.seatId}')",
                        )
                    }
                    if (ent != null && ent.autonomyPolicyClass == "LAW_PHYSICS_PERMANENT") {
                        throw Layer0Error("ERR_A04_LAW_PHYSICS_PERMANENT_LOCK", "Module '$planModuleId' is LAW_PHYSICS_PERMANENT")
                    }
                    if (ent != null && ent.autonomyPolicyClass == "OUTCOME_GATED_CRUTCH" && ent.graduatedActionSpecs.isEmpty()) {
                        throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Crutch module '$planModuleId' is not graduated for Tier-A plan")
                    }
                } else {
                    val isModuleOwner = ent != null && approver.seatId == ent.ownerSeatId
                    if (!isCfo && !isModuleOwner) {
                        val cap = plan["cap"] as Long
                        val ccy = plan["ccy"] as String
                        val steps = parsePlanSteps(plan["allowed_steps_json"] as String)
                        val authorizedForAllSteps = steps.all { step ->
                            conn.prepareStatement(
                                """
                                SELECT max_amount_minor FROM public.b3a_authority_matrix
                                WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ?
                                  AND currency_code = ? AND valid_to_seq IS NULL
                                ORDER BY valid_from_seq DESC LIMIT 1
                                """.trimIndent(),
                            ).use { ps ->
                                ps.setString(1, entityId.value)
                                ps.setString(2, approver.seatId)
                                ps.setString(3, step.packId)
                                ps.setString(4, step.recordType)
                                ps.setString(5, ccy)
                                ps.executeQuery().use { rs -> rs.next() && rs.getLong(1) >= cap }
                            }
                        }
                        if (!authorizedForAllSteps) {
                            throw Layer0Error(
                                "ERR_EXCEEDS_AUTHORITY_CAP",
                                "Seat '${approver.seatId}' lacks module-owner, CFO, or b3a_authority_matrix cap for Tier-B plan $planId",
                            )
                        }
                    }
                }
                if (tier == PlanTier.TIER_A_STANDALONE_5D && !(plan["replay_verified"] as Boolean)) {
                    throw Layer0Error("ERR_PLAN_5A_REQUIRES_5D_MANDATE", "TIER_A_STANDALONE_5D requires 12-month shadow replay")
                }
                if (tier == PlanTier.TIER_A_MANDATE_CHILD) {
                    val steps = parsePlanSteps(plan["allowed_steps_json"] as String)
                    verifyParentMandateContainment(
                        conn = conn,
                        entityId = entityId,
                        parentMandateId = plan["parent_mandate_id"] as String,
                        aggregateCapMinor = plan["cap"] as Long,
                        currencyCode = plan["ccy"] as String,
                        planValidToUtc = validTo,
                        allowedSteps = steps,
                        nowUtc = effNow,
                    )
                }

                val wysiwysDoc = CanonicalJson.serialize(
                    mapOf(
                        "schema" to "SignerSawCanonicalDoc_V1",
                        "kind" to "CARD_3_PLAN_FIRST",
                        "entity_id" to entityId.value,
                        "plan_id" to planId.toString(),
                        "plan_tier" to tier.name,
                        "aggregate_cap_minor" to plan["cap"],
                    ),
                )
                val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
                val is5D = tier != PlanTier.TIER_B_DEPT_FRAMING
                if (is5D) {
                    if (passkeyAssertion != null) {
                        authService.verifyWebAuthnWysiwysInTx(
                            conn, entityId, approver, verifiedPrincipal, wysiwysSha, passkeyAssertion, expectedRpId, expectedOrigin, tlsVersion,
                        )
                    } else if (!approver.hw2faVerified) {
                        throw Layer0Error("ERR_2FA_REQUIRED", "Tier-A Plan-First requires Lane 5D hardware 2FA / Passkey")
                    }
                }

                val eventId = UUID.randomUUID()
                val payloadJson = CanonicalJson.serialize(
                    mapOf("plan_id" to planId.toString(), "plan_tier" to tier.name, "aggregate_cap_minor" to plan["cap"]),
                )
                val contentSha = CanonicalJson.sha256Tagged(payloadJson)
                val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to eventId.toString(), "sha256" to contentSha)))

                val (actId, recSeq, _) = T3AtomicHelper.insertSealedAct(
                    conn = conn,
                    head = head,
                    bundleSha256 = contentSha,
                    actKind = "SIGN:PLAN_FIRST",
                    outcome = "COMMITTED",
                    uiLaneLabel = if (is5D) "5D" else "5C",
                    committedIds = listOf(eventId.toString()),
                    stagedProposalId = proposalId,
                    signatureScope = if (is5D) "STANDING_RULE" else "SINGLE_ITEM",
                    authorityBasis = if (is5D) "PLAN_FIRST_TIER_A_5D" else "PLAN_FIRST_TIER_B_5C",
                    signerSawText = wysiwysDoc,
                    signerSawSha256 = wysiwysSha,
                    actor = approver.copy(principalKeyId = verifiedPrincipal, hw2faVerified = is5D || approver.hw2faVerified),
                    actPayloadSha256 = contentSha,
                    b1RowHashesJson = b1Hashes,
                    effNow = effNow,
                    bumpRecordedSeq = true,
                )
                val seq = recSeq!!

                // Materialize Layer-0 LIFETIME quota_policy for tranche conservation across 5A + 5C child steps.
                conn.prepareStatement(
                    """
                    INSERT INTO public.quota_policy (
                        row_id, entity_id, counter_namespace, scope_key, window_kind,
                        limit_minor, unit_code, unit_scale, breach_action, parent_scope_key,
                        valid_to_utc, valid_from_seq
                    ) VALUES (?,?,'EXECUTION_PLAN',?,'LIFETIME',?,?,?,'BLOCK',?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, planId.toString())
                    ps.setLong(4, plan["cap"] as Long)
                    ps.setString(5, plan["ccy"] as String)
                    ps.setShort(6, plan["scale"] as Short)
                    ps.setString(7, plan["parent_mandate_id"] as? String)
                    ps.setTimestamp(8, Timestamp.from(validTo))
                    ps.setLong(9, seq)
                    ps.executeUpdate()
                }

                T3AtomicHelper.insertEventAndLegs(
                    conn = conn,
                    entityId = entityId.value,
                    recordedSeq = seq,
                    recordedAt = effNow,
                    occurredOn = effNow.atZone(KST).toLocalDate(),
                    attributedPeriod = attributedPeriod.value,
                    bookId = "STATUTORY",
                    packId = "sys.core",
                    recordType = "sys.execution_plan",
                    recordId = planId,
                    versionNo = 1,
                    status = "ACTIVE_COMMITTED",
                    compartmentId = "OPS",
                    payloadJson = payloadJson,
                    contentSha256 = contentSha,
                    actor = approver.copy(principalKeyId = verifiedPrincipal),
                    authorityActId = actId,
                    eventId = eventId,
                )

                conn.prepareStatement(
                    """
                    UPDATE approval_desk.execution_plan
                    SET status = 'ACTIVE_COMMITTED', committed_event_id = ?, approval_act_id = ?, updated_at_utc = ?
                    WHERE plan_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, eventId)
                    ps.setObject(2, actId)
                    ps.setTimestamp(3, Timestamp.from(effNow))
                    ps.setObject(4, planId)
                    ps.executeUpdate()
                }
                conn.prepareStatement("UPDATE public.staged_proposal SET status = 'APPROVED_COMMITTED', updated_at_utc = ? WHERE proposal_id = ?").use { ps ->
                    ps.setTimestamp(1, Timestamp.from(effNow))
                    ps.setObject(2, proposalId)
                    ps.executeUpdate()
                }

                T3AtomicHelper.persistChainHead(conn, head)
                conn.commit()
                return actId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * Executes a child call-off under an approved execution plan:
     * - Enforces locked 2-year rule (`ERR_PLAN_NOT_COMMITTED` if plan is still PENDING_APPROVAL or HALTED_INTERRUPT).
     * - Enforces `ERR_PLAN_5A_REQUIRES_5D_MANDATE` if a Tier-B plan requests COMMIT_5A or parent mandate expired.
     * - Atomically consumes the LIFETIME tranche (syncing `quota_ledger_entry` + `quota_counter`) and halts
     *   (`status = 'HALTED_INTERRUPT'`) on interrupt triggers (signed/unsigned price drift or unlisted party).
     */
    fun executePlanChildStep(
        entityId: EntityId,
        planId: UUID,
        actor: ActorRef,
        requestedLane: ApprovalLane,
        partyId: String,
        amountMinor: Long,
        unitPriceDriftBps: Int,
        originSurface: OriginSurface = OriginSurface.PACK_JOB,
        nowUtc: Instant = Instant.now(),
    ): LaneRouteDecision {
        StaffAiAndSplittingGuard.assertNoDirectWorkspaceCommitOrSign(originSurface, "COMMIT")
        if (amountMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Plan child step amountMinor must be > 0, got $amountMinor")
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = T3AtomicHelper.lockChainHead(conn, entityId.value)
                val effNow = T3AtomicHelper.clampMonotonicNow(nowUtc, T3AtomicHelper.dbClockNow(conn), head.lastRecordedAt)
                if (!isActorOrSponsorSeatActive(conn, entityId, actor)) {
                    throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Actor '${actor.actorId}' seat/sponsor is inactive or abolished")
                }

                val plan = conn.prepareStatement(
                    """
                    SELECT ep.plan_tier, ep.parent_mandate_id, ep.aggregate_cap_minor, ep.consumed_minor,
                           ep.currency_code, ep.minor_unit_scale, ep.allowed_steps_json,
                           ep.valid_from_utc, ep.valid_to_utc, ep.status,
                           sp.module_id
                    FROM approval_desk.execution_plan ep
                    LEFT JOIN public.staged_proposal sp
                      ON sp.entity_id = ep.entity_id AND sp.proposal_id = ep.staged_proposal_id
                    WHERE ep.entity_id = ? AND ep.plan_id = ?
                    FOR UPDATE OF ep
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, planId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) throw Layer0Error("ERR_PLAN_NOT_COMMITTED", "Plan $planId does not exist")
                        mapOf(
                            "tier" to PlanTier.valueOf(rs.getString("plan_tier")),
                            "parent_mandate_id" to rs.getString("parent_mandate_id"),
                            "cap" to rs.getLong("aggregate_cap_minor"),
                            "consumed" to rs.getLong("consumed_minor"),
                            "ccy" to rs.getString("currency_code"),
                            "scale" to rs.getShort("minor_unit_scale"),
                            "steps" to parsePlanSteps(rs.getString("allowed_steps_json")),
                            "valid_from" to rs.getTimestamp("valid_from_utc").toInstant(),
                            "valid_to" to rs.getTimestamp("valid_to_utc").toInstant(),
                            "status" to rs.getString("status"),
                            "module_id" to rs.getString("module_id"),
                        )
                    }
                }
                if (plan["status"] != "ACTIVE_COMMITTED") {
                    throw Layer0Error("ERR_PLAN_NOT_COMMITTED", "Locked B-11 rule: zero speculative work while plan $planId status=${plan["status"]}")
                }
                val planModuleId = plan["module_id"] as? String
                if (planModuleId != null) {
                    val ent = loadEntitlementForRouter(conn, entityId, planModuleId)
                    if (ent == null || ent.activationState != "LIVE" || !ent.evalPassed) {
                        throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module '$planModuleId' is not LIVE/eval_passed for plan child execution")
                    }
                    if (requestedLane == ApprovalLane.COMMIT_5A) {
                        if (ent.autonomyPolicyClass == "LAW_PHYSICS_PERMANENT") {
                            throw Layer0Error("ERR_A04_LAW_PHYSICS_PERMANENT_LOCK", "Module '$planModuleId' is LAW_PHYSICS_PERMANENT")
                        }
                        if (ent.autonomyPolicyClass == "OUTCOME_GATED_CRUTCH" && ent.graduatedActionSpecs.isEmpty()) {
                            throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Crutch module '$planModuleId' fell back or is not graduated for COMMIT_5A")
                        }
                    }
                }
                val validFrom = plan["valid_from"] as Instant
                val validTo = plan["valid_to"] as Instant
                if (nowUtc.isBefore(validFrom)) {
                    throw Layer0Error("ERR_PLAN_NOT_YET_ACTIVE", "Plan $planId is not active until $validFrom")
                }
                if (nowUtc.isAfter(validTo)) {
                    throw Layer0Error("ERR_PLAN_EXPIRED", "Plan $planId expired at $validTo")
                }
                val tier = plan["tier"] as PlanTier
                if (tier == PlanTier.TIER_B_DEPT_FRAMING && requestedLane == ApprovalLane.COMMIT_5A) {
                    throw Layer0Error("ERR_PLAN_5A_REQUIRES_5D_MANDATE", "Tier-B 5C budget plan cannot unlock COMMIT_5A")
                }
                if (tier == PlanTier.TIER_A_MANDATE_CHILD) {
                    val parentMandateId = plan["parent_mandate_id"] as String
                    val parentActive = conn.prepareStatement(
                        """
                        SELECT valid_to_utc FROM public.b3a_blanket_mandate
                        WHERE entity_id = ? AND mandate_id = ? AND valid_to_seq IS NULL
                        ORDER BY valid_from_seq DESC LIMIT 1
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, parentMandateId)
                        ps.executeQuery().use { rs ->
                            if (!rs.next()) {
                                false
                            } else {
                                val pValidTo = rs.getTimestamp("valid_to_utc")?.toInstant()
                                pValidTo == null || !nowUtc.isAfter(pValidTo)
                            }
                        }
                    }
                    if (!parentActive) {
                        throw Layer0Error("ERR_PLAN_5A_REQUIRES_5D_MANDATE", "Parent 5D mandate '$parentMandateId' is revoked or expired")
                    }
                }

                @Suppress("UNCHECKED_CAST")
                val steps = plan["steps"] as List<PlanAllowedStep>
                val matchingStep = steps.firstOrNull { partyId in it.allowedPartyIds }
                if (matchingStep == null) {
                    conn.prepareStatement(
                        "UPDATE approval_desk.execution_plan SET status = 'HALTED_INTERRUPT', updated_at_utc = ? WHERE plan_id = ?",
                    ).use { ps ->
                        ps.setTimestamp(1, Timestamp.from(effNow))
                        ps.setObject(2, planId)
                        ps.executeUpdate()
                    }
                    conn.commit()
                    return LaneRouteDecision(
                        lane = ApprovalLane.STAGE_5C_DEPT,
                        cardPattern = CardPattern.STANDARD,
                        urgencyTier = UrgencyTier.CASH_BLOCKING,
                        reasonCode = "PLAN_INTERRUPT_UNLISTED_COUNTERPARTY",
                    )
                }
                if (abs(unitPriceDriftBps.toLong()) > matchingStep.maxUnitPriceDriftBps.toLong() || amountMinor > matchingStep.perStepCapMinor) {
                    conn.prepareStatement(
                        "UPDATE approval_desk.execution_plan SET status = 'HALTED_INTERRUPT', updated_at_utc = ? WHERE plan_id = ?",
                    ).use { ps ->
                        ps.setTimestamp(1, Timestamp.from(effNow))
                        ps.setObject(2, planId)
                        ps.executeUpdate()
                    }
                    conn.commit()
                    return LaneRouteDecision(
                        lane = ApprovalLane.STAGE_5C_DEPT,
                        cardPattern = CardPattern.STANDARD,
                        urgencyTier = UrgencyTier.CASH_BLOCKING,
                        reasonCode = "PLAN_INTERRUPT_PRICE_OR_STEP_CAP_BREACH",
                    )
                }

                val newConsumed = Math.addExact(plan["consumed"] as Long, amountMinor)
                val cap = plan["cap"] as Long
                if (newConsumed > cap) {
                    throw Layer0Error("ERR_PLAN_LIFETIME_CAP_EXCEEDED", "LIFETIME tranche $newConsumed exceeds plan cap $cap")
                }

                val nextStatus = if (newConsumed == cap) "EXHAUSTED" else "ACTIVE_COMMITTED"
                val stepSha = CanonicalJson.sha256Tagged(
                    CanonicalJson.serialize(
                        mapOf("plan_id" to planId.toString(), "party_id" to partyId, "amount_minor" to amountMinor, "new_consumed" to newConsumed),
                    ),
                )
                val (stepActId, recSeq, _) = T3AtomicHelper.insertSealedAct(
                    conn = conn,
                    head = head,
                    bundleSha256 = stepSha,
                    actKind = "SYS:PLAN_CHILD_CONSUME",
                    outcome = "SEALED",
                    uiLaneLabel = if (tier == PlanTier.TIER_B_DEPT_FRAMING) "5C" else "5A",
                    committedIds = listOf(planId.toString()),
                    authorityBasis = "EXECUTION_PLAN_LIFETIME_QUOTA",
                    actor = actor,
                    actPayloadSha256 = stepSha,
                    effNow = effNow,
                    bumpRecordedSeq = true,
                )
                val seq = recSeq!!
                val ccy = plan["ccy"] as String
                val scale = plan["scale"] as Short

                conn.prepareStatement(
                    """
                    INSERT INTO public.quota_ledger_entry (
                        q_entry_id, entity_id, counter_namespace, scope_key, unit_code, unit_scale,
                        delta_minor, entry_kind, recorded_at, recorded_seq, authority_act_id
                    ) VALUES (?,?,'EXECUTION_PLAN',?,?,?,?,'CONSUME',?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, planId.toString())
                    ps.setString(4, ccy)
                    ps.setShort(5, scale)
                    ps.setLong(6, amountMinor)
                    ps.setTimestamp(7, Timestamp.from(effNow))
                    ps.setLong(8, seq)
                    ps.setObject(9, stepActId)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    """
                    INSERT INTO public.quota_counter (
                        entity_id, counter_namespace, scope_key, window_bucket, unit_code, unit_scale,
                        committed_minor, reserved_minor, tx_count, updated_at_seq
                    ) VALUES (?,'EXECUTION_PLAN',?,'LIFETIME',?,?,?,0,1,?)
                    ON CONFLICT (entity_id, counter_namespace, scope_key, window_bucket, unit_code, unit_scale) DO UPDATE SET
                        committed_minor = quota_counter.committed_minor + EXCLUDED.committed_minor,
                        tx_count = quota_counter.tx_count + 1,
                        updated_at_seq = EXCLUDED.updated_at_seq
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, planId.toString())
                    ps.setString(3, ccy)
                    ps.setShort(4, scale)
                    ps.setLong(5, amountMinor)
                    ps.setLong(6, seq)
                    ps.executeUpdate()
                }

                conn.prepareStatement(
                    "UPDATE approval_desk.execution_plan SET consumed_minor = ?, status = ?, updated_at_utc = ? WHERE plan_id = ?",
                ).use { ps ->
                    ps.setLong(1, newConsumed)
                    ps.setString(2, nextStatus)
                    ps.setTimestamp(3, Timestamp.from(effNow))
                    ps.setObject(4, planId)
                    ps.executeUpdate()
                }
                T3AtomicHelper.persistChainHead(conn, head)
                conn.commit()
                val effectiveLane = if (tier == PlanTier.TIER_B_DEPT_FRAMING) ApprovalLane.STAGE_5C_DEPT else ApprovalLane.COMMIT_5A
                return LaneRouteDecision(
                    lane = effectiveLane,
                    cardPattern = if (effectiveLane == ApprovalLane.COMMIT_5A) null else CardPattern.SIGN_BATCH,
                    urgencyTier = UrgencyTier.ROUTINE,
                    reasonCode = if (effectiveLane == ApprovalLane.COMMIT_5A) "PLAN_TIER_A_AUTO_5A" else "PLAN_TIER_B_STAGE_5C",
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    // =========================================================================
    // 6. Card Type 4 (Options-First: persists declined_options_json[] + outcome_watch_json)
    // =========================================================================

    fun signOptionsFirstCard(req: OptionsFirstSignRequest): OptionsFirstSignResult {
        StaffAiAndSplittingGuard.assertNoDirectWorkspaceCommitOrSign(req.originSurface, "SIGN")
        if (req.options.size !in 2..3) {
            throw Layer0Error("ERR_OPTIONS_FIRST_CARDINALITY", "Card Type 4 requires 2..3 pre-validated OptionCandidates, got ${req.options.size}")
        }
        if (req.options.map { it.optionCode }.distinct().size != req.options.size) {
            throw Layer0Error("ERR_OPTIONS_FIRST_DUPLICATE_CODE", "Card Type 4 option codes must be unique")
        }
        val chosen = req.options.firstOrNull { it.optionCode == req.chosenOptionCode }
            ?: throw Layer0Error("ERR_OPTIONS_FIRST_INVALID_CHOICE", "Chosen option '${req.chosenOptionCode}' not in candidates")
        val declined = req.options.filter { it.optionCode != req.chosenOptionCode }
        CanonicalJson.assertNoFloats(chosen.payload)
        AntiSurveillanceAndF12Guard.assertNoSurveillanceOrPhase1HeldTelemetry(chosen.payload, "options_first.payload")
        if (chosen.payload.isNotEmpty()) {
            CanonicalJson.assertStructuredPayloadOnly(chosen.payload, "options_first.payload")
        }
        T3AtomicHelper.assertBalancedLegs(chosen.legs)

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = T3AtomicHelper.lockChainHead(conn, req.entityId.value)
                val effNow = T3AtomicHelper.clampMonotonicNow(req.nowUtc, T3AtomicHelper.dbClockNow(conn), head.lastRecordedAt)
                val seatInfo = T3AtomicHelper.verifyActiveHumanSeatInfo(conn, req.entityId, req.actor, effNow)
                val verifiedPrincipal = seatInfo.principalKeyId
                val managerCompartments = seatInfo.compartments

                val sp = loadProposalForUpdate(conn, req.entityId, req.proposalId)
                if (sp.status != "PENDING_APPROVAL") {
                    throw Layer0Error("ERR_PROPOSAL_NOT_PENDING", "Proposal ${req.proposalId} status=${sp.status}")
                }
                if (sp.proposalContentSha256 != req.expectedContentSha256) {
                    throw Layer0Error("ERR_WYSIWYS_MISMATCH", "Stale UI content digest for Options-First proposal ${req.proposalId}")
                }
                if (sp.proposerPersonTokenId == req.actor.personTokenId || sp.proposerPrincipalKeyId == verifiedPrincipal) {
                    throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "maker == checker on Options-First card")
                }

                val rootNode = CanonicalJson.mapper.readTree(sp.bundlePayloadJson)
                val stagedPeriodStr = rootNode.get("attributed_period")?.asText()
                val stagedBookId = rootNode.get("book_id")?.asText() ?: req.bookId
                val effectivePeriod = if (stagedPeriodStr != null) PeriodId(stagedPeriodStr) else req.attributedPeriod
                val effectiveBookId = stagedBookId

                Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(conn, req.entityId, req.bookId, req.attributedPeriod)
                Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(conn, req.entityId, effectiveBookId, effectivePeriod)
                T3AtomicHelper.assertPeriodProvisioned(conn, effectivePeriod)

                val stagedCompartment = rootNode.get("compartment_id")?.asText() ?: "DEFAULT"
                if (req.packId != sp.primaryPackId || req.recordType != sp.recordType) {
                    throw Layer0Error(
                        "ERR_WYSIWYS_MISMATCH",
                        "Options-First caller (${req.packId}/${req.recordType}) mismatches staged proposal (${sp.primaryPackId}/${sp.recordType})",
                    )
                }
                if (req.compartmentId != stagedCompartment) {
                    throw Layer0Error(
                        "ERR_COMPARTMENT_ACCESS_DENIED",
                        "Options-First caller compartment '${req.compartmentId}' mismatches staged compartment '$stagedCompartment'",
                    )
                }
                if (stagedCompartment != "DEFAULT" && stagedCompartment !in managerCompartments) {
                    throw Layer0Error("ERR_COMPARTMENT_ACCESS_DENIED", "Seat '${req.actor.seatId}' lacks staged compartment '$stagedCompartment'")
                }

                val effectiveModuleId = sp.moduleId ?: req.moduleId
                val legDebitExposure = sumPositiveCurrencyExposure(chosen.legs)
                val effectiveExposure = maxOf(sp.exposureMinor, abs(chosen.wonImpactMinor), legDebitExposure)
                verifyEntitlementAndAuthorityMatrixInTx(
                    conn = conn,
                    entityId = req.entityId,
                    moduleId = effectiveModuleId,
                    packId = sp.primaryPackId,
                    recordType = sp.recordType,
                    currencyCode = sp.currencyCode,
                    exposureMinor = effectiveExposure,
                    actor = req.actor,
                    seatInfo = seatInfo,
                    effNow = effNow,
                )

                if (checkCasDriftAndInvalidateInTx(conn, head, req.entityId, sp, req.actor.copy(principalKeyId = verifiedPrincipal), effNow)) {
                    T3AtomicHelper.persistChainHead(conn, head)
                    conn.commit()
                    throw Layer0Error(
                        "ERR_CAS_RECORD_HEAD_MUTATED",
                        "record_head mutated concurrently for Options-First proposal ${req.proposalId}",
                    )
                }

                // Merge DB required_high_risk_acks + caller checks.
                val combinedRequiredAcks = LinkedHashSet<HighRiskCheckField>(req.requiredHighRiskChecks)
                for (ackKey in sp.requiredHighRiskAcks) {
                    HighRiskCheckField.entries.firstOrNull { it.ackKey == ackKey || it.name == ackKey }?.let { combinedRequiredAcks.add(it) }
                }
                AntiSurveillanceAndF12Guard.assertHighRiskChecksSatisfied(combinedRequiredAcks, req.highRiskConfirmations)

                // Art. 398 & splitting checks across authoritative counterparties (including chosen.payload!).
                val counterparties = extractAuthoritativeCounterparties(
                    rootNode = rootNode,
                    legs = chosen.legs,
                    callerCounterpartyId = req.counterpartyId,
                    extraPayload = chosen.payload,
                )
                for (cp in counterparties) {
                    val rpInterest = CommercialAct398Guard.lookupRelatedPartyInterest(conn, req.entityId, cp)
                    if (rpInterest.isRelatedParty) {
                        CommercialAct398Guard.assertNotRecused(rpInterest, req.actor, verifiedPrincipal)
                        assertComm398QuorumApprovedInTx(conn, req.entityId, req.proposalId, cp)
                    }
                }
                val primaryCp = req.counterpartyId ?: counterparties.firstOrNull()
                val effectiveContractId = req.contractId
                    ?: chosen.payload["contract_id"]?.toString()?.trim()?.takeIf { it.isNotEmpty() }
                    ?: rootNode.get("payload")?.get("contract_id")?.asText()?.trim()?.takeIf { it.isNotEmpty() }
                if (primaryCp != null && req.rolling24hCapMinor != null && req.rolling30dCapMinor != null && effectiveExposure > 0L) {
                    StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                        conn = conn,
                        entityId = req.entityId,
                        counterpartyId = primaryCp,
                        contractId = effectiveContractId,
                        functionalKrwMinor = effectiveExposure,
                        rolling24hCapMinor = req.rolling24hCapMinor,
                        rolling30dCapMinor = req.rolling30dCapMinor,
                        actor = req.actor,
                        nowUtc = effNow,
                    )
                }

                val draftTaint = parseTaintEnvelope(sp.taintEnvelopeJson)
                val envelopesJson = rootNode.get("staged_text_envelopes")?.let { CanonicalJson.mapper.writeValueAsString(it) } ?: "{}"
                val effectiveInterventionTag = if (sp.isSpotOverride) "SPOT_OVERRIDE" else "STANDARD"
                val wysiwysDoc = CanonicalJson.serialize(
                    mapOf(
                        "schema" to "SignerSawCanonicalDoc_V1",
                        "kind" to "CARD_4_OPTIONS_FIRST",
                        "entity_id" to req.entityId.value,
                        "proposal_id" to req.proposalId.toString(),
                        "proposal_content_sha256" to sp.proposalContentSha256,
                        "chosen_option" to chosen.toCanonicalMap(),
                        "declined_options" to declined.map { it.toCanonicalMap() },
                        "rationale_code" to req.rationaleCode,
                    ),
                )
                val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
                val needs2fa = sp.requires2fa || sp.uiLaneLabel == "5D" || sp.isSpotOverride
                if (req.passkeyAssertion != null) {
                    authService.verifyWebAuthnWysiwysInTx(
                        conn, req.entityId, req.actor, verifiedPrincipal, wysiwysSha, req.passkeyAssertion,
                        req.expectedRpId, req.expectedOrigin, req.tlsVersion,
                    )
                } else if (needs2fa && !req.actor.hw2faVerified) {
                    throw Layer0Error("ERR_2FA_REQUIRED", "High-cap 5D / SPOT_OVERRIDE Options-First card requires WebAuthn Passkey / 2FA")
                }

                val eventId = UUID.randomUUID()
                val recId = sp.recordId ?: UUID.randomUUID()
                val nextVer = T3AtomicHelper.lookupRecordVersion(conn, req.entityId.value, sp.recordType, recId) + 1
                val legIds = chosen.legs.map { UUID.randomUUID() }
                val payloadMap = LinkedHashMap<String, Any?>(chosen.payload).apply {
                    put("chosen_option_code", chosen.optionCode)
                    put("won_impact_minor", chosen.wonImpactMinor)
                    put("margin_bps_delta", chosen.marginBpsDelta)
                    put("rationale_code", req.rationaleCode)
                }
                val payloadJson = CanonicalJson.serialize(payloadMap)
                val declinedJson = CanonicalJson.serialize(declined.map { it.toCanonicalMap() })
                val outcomeWatchJson = CanonicalJson.serialize(req.outcomeWatch.toCanonicalMap())
                val contentSha = CanonicalJson.sha256Tagged("$payloadJson:$declinedJson:$eventId")
                val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to eventId.toString(), "sha256" to contentSha)))

                val (actId, recSeq, _) = T3AtomicHelper.insertSealedAct(
                    conn = conn,
                    head = head,
                    bundleSha256 = sp.proposalContentSha256,
                    actKind = "SIGN:OPTIONS_FIRST",
                    outcome = "COMMITTED",
                    uiLaneLabel = if (needs2fa) "5D" else sp.uiLaneLabel,
                    committedIds = listOf(eventId.toString()) + legIds.map { it.toString() },
                    stagedProposalId = req.proposalId,
                    signatureScope = "SINGLE_ITEM",
                    authorityBasis = "OPTIONS_FIRST_DECISION",
                    signerSawText = wysiwysDoc,
                    signerSawSha256 = wysiwysSha,
                    highRiskAcksJson = CanonicalJson.serialize(req.highRiskConfirmations.toCanonicalMap()),
                    actor = req.actor.copy(principalKeyId = verifiedPrincipal, hw2faVerified = needs2fa || req.actor.hw2faVerified),
                    actPayloadSha256 = contentSha,
                    b1RowHashesJson = b1Hashes,
                    effNow = effNow,
                    bumpRecordedSeq = true,
                )

                T3AtomicHelper.insertEventAndLegs(
                    conn = conn,
                    entityId = req.entityId.value,
                    recordedSeq = recSeq!!,
                    recordedAt = effNow,
                    occurredOn = effNow.atZone(KST).toLocalDate(),
                    attributedPeriod = effectivePeriod.value,
                    bookId = effectiveBookId,
                    packId = sp.primaryPackId,
                    recordType = sp.recordType,
                    recordId = recId,
                    versionNo = nextVer,
                    status = "APPROVED_COMMITTED",
                    compartmentId = stagedCompartment,
                    declinedOptionsJson = declinedJson,
                    outcomeWatchJson = outcomeWatchJson,
                    interventionTag = effectiveInterventionTag,
                    payloadJson = payloadJson,
                    textEnvelopesJson = envelopesJson,
                    contentSha256 = contentSha,
                    actor = req.actor.copy(principalKeyId = verifiedPrincipal),
                    taint = draftTaint,
                    authorityActId = actId,
                    eventId = eventId,
                    legs = chosen.legs,
                    legIds = legIds,
                )
                PiiVault.rebindStagedFieldKeysInTx(conn, req.entityId, req.proposalId, eventId)

                conn.prepareStatement("UPDATE public.staged_proposal SET status = 'APPROVED_COMMITTED', updated_at_utc = ? WHERE proposal_id = ?").use { ps ->
                    ps.setTimestamp(1, Timestamp.from(effNow))
                    ps.setObject(2, req.proposalId)
                    ps.executeUpdate()
                }
                if (primaryCp != null && effectiveExposure > 0L) {
                    StaffAiAndSplittingGuard.recordSpendInTx(
                        conn = conn,
                        entityId = req.entityId,
                        counterpartyId = primaryCp,
                        contractId = effectiveContractId,
                        recordType = sp.recordType,
                        functionalKrwMinor = effectiveExposure,
                        recordedAtUtc = effNow,
                        eventId = eventId,
                        stagedProposalId = req.proposalId,
                        authorityActId = actId,
                    )
                }
                recordObjectInterventionInTx(
                    conn = conn,
                    entityId = req.entityId,
                    moduleId = effectiveModuleId,
                    recordType = sp.recordType,
                    eventId = eventId,
                    attributedPeriod = effectivePeriod,
                    interventionTag = effectiveInterventionTag,
                    rationaleCode = req.rationaleCode,
                    wonDeltaMinor = chosen.wonImpactMinor,
                    currencyCode = sp.currencyCode,
                    verifiedAcks = combinedRequiredAcks.map { it.ackKey },
                    authorityActId = actId,
                    recordedAtUtc = effNow,
                )
                incrementAggregateCardLoadInTx(
                    conn = conn,
                    entityId = req.entityId,
                    dateKst = effNow.atZone(KST).toLocalDate(),
                    moduleId = sp.moduleId ?: req.moduleId,
                    urgencyTier = UrgencyTier.valueOf(sp.urgencyTier),
                    cardType = CardPattern.OPTIONS_FIRST,
                    clearedDelta = 1,
                )
                T3AtomicHelper.persistChainHead(conn, head)
                conn.commit()
                return OptionsFirstSignResult(
                    t3ActId = actId,
                    eventId = eventId,
                    chosenOptionCode = chosen.optionCode,
                    declinedOptionCodes = declined.map { it.optionCode },
                    wysiwysSha256 = wysiwysSha,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    // =========================================================================
    // 7. Card 5U: r2d Minimal Accounting/AP Cascade Unwind (3-Graph + 9-Ground VAT + 3-State Payout)
    // =========================================================================

    fun executeR2dUnwind(req: R2dUnwindRequest): R2dUnwindResult {
        StaffAiAndSplittingGuard.assertNoDirectWorkspaceCommitOrSign(req.originSurface, "SIGN")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = T3AtomicHelper.lockChainHead(conn, req.entityId.value)
                val effNow = T3AtomicHelper.clampMonotonicNow(req.nowUtc, T3AtomicHelper.dbClockNow(conn), head.lastRecordedAt)
                val seatInfo = T3AtomicHelper.verifyActiveHumanSeatInfo(conn, req.entityId, req.actor, effNow)
                val verifiedPrincipal = seatInfo.principalKeyId
                val todayKst = effNow.atZone(KST).toLocalDate()

                // Load root event authoritatively from DB (never trust caller-spoofed dates, period, or book).
                val rootMeta = conn.prepareStatement(
                    """
                    SELECT occurred_on, attributed_period, book_id, pack_id, compartment_id, record_type, authority_act_id
                    FROM public.event
                    WHERE entity_id = ? AND event_id = ?
                    LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setObject(2, req.rootEventId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) throw Layer0Error("ERR_UNWIND_ROOT_NOT_FOUND", "Root event ${req.rootEventId} not found")
                        mapOf(
                            "occurred_on" to rs.getObject("occurred_on", LocalDate::class.java),
                            "attributed_period" to PeriodId(rs.getString("attributed_period")),
                            "book_id" to rs.getString("book_id"),
                            "pack_id" to rs.getString("pack_id"),
                            "compartment_id" to rs.getString("compartment_id"),
                            "record_type" to rs.getString("record_type"),
                            "authority_act_id" to (rs.getObject("authority_act_id") as UUID),
                        )
                    }
                }
                val dbOccurredOn = rootMeta["occurred_on"] as LocalDate
                val dbOrigPeriod = rootMeta["attributed_period"] as PeriodId
                val dbBookId = rootMeta["book_id"] as String
                val dbPackId = rootMeta["pack_id"] as String
                val dbCompartmentId = rootMeta["compartment_id"] as String

                // Prevent double-reversal of an already unwound root event OR any Graph A / Graph C descendant already reversed in a prior unwind packet.
                val alreadyReversed = conn.prepareStatement(
                    """
                    SELECT 1 FROM public.event
                    WHERE entity_id = ? AND target_ref = ?
                      AND record_type IN ('sys.r2d_reversal', 'sys.r2d_post_cms_recovery')
                    UNION ALL
                    SELECT 1 FROM approval_desk.r2d_unwind_packet
                    WHERE entity_id = ?
                      AND (root_event_id = ? OR ? = ANY(affected_event_ids) OR ? = ANY(second_order_event_ids))
                    LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setObject(2, req.rootEventId)
                    ps.setString(3, req.entityId.value)
                    ps.setObject(4, req.rootEventId)
                    ps.setObject(5, req.rootEventId)
                    ps.setObject(6, req.rootEventId)
                    ps.executeQuery().use { rs -> rs.next() }
                }
                if (alreadyReversed) {
                    throw Layer0Error("ERR_ALREADY_REVERSED", "Event ${req.rootEventId} was already unwound in a prior r2d packet")
                }

                // Resolve real module_id for intervention log from originating staged_proposal or pack_id.
                val rootModuleId = conn.prepareStatement(
                    """
                    SELECT sp.module_id FROM t3.sealed_act sa
                    JOIN public.staged_proposal sp ON sp.proposal_id = sa.staged_proposal_id
                    WHERE sa.act_id = ? AND sp.module_id IS NOT NULL
                    LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, rootMeta["authority_act_id"] as UUID)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else null }
                } ?: if (dbPackId.contains("finance")) "FN-01" else dbPackId

                // WR-01: If original period is closed/closing/filed, NEVER post into closed month — route to next OPEN period!
                val origState = Wr01ClosedPeriodGuard.queryPeriodState(conn, req.entityId, dbBookId, dbOrigPeriod)
                val targetPeriod = if (origState == "OPEN") {
                    dbOrigPeriod
                } else {
                    Wr01ClosedPeriodGuard.resolveNextOpenPeriod(conn, req.entityId, dbBookId, dbOrigPeriod)
                }
                T3AtomicHelper.assertPeriodProvisioned(conn, targetPeriod)

                // Iterative fixed-point closure across Graph A (parent_event_id + record_link) and Graph C (precedent -> 2nd-order events).
                val affectedEvents = linkedSetOf<UUID>()
                val secondOrderEvents = linkedSetOf<UUID>()
                val taintedCardIds = linkedSetOf<String>()

                fun expandGraphA(seeds: Collection<UUID>): Set<UUID> {
                    if (seeds.isEmpty()) return emptySet()
                    val discovered = linkedSetOf<UUID>()
                    conn.prepareStatement(
                        """
                        WITH RECURSIVE lineage(ev_id, depth, path) AS (
                            SELECT event_id, 0, ARRAY[event_id]
                            FROM public.event
                            WHERE entity_id = ? AND event_id = ANY(?)
                            UNION ALL
                            SELECT e.event_id, l.depth + 1, l.path || e.event_id
                            FROM public.event e
                            JOIN lineage l ON e.parent_event_id = l.ev_id
                            WHERE e.entity_id = ? AND l.depth < 10 AND NOT (e.event_id = ANY(l.path))
                        )
                        SELECT ev_id FROM lineage ORDER BY depth ASC
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, req.entityId.value)
                        ps.setArray(2, conn.createArrayOf("uuid", seeds.toTypedArray()))
                        ps.setString(3, req.entityId.value)
                        ps.executeQuery().use { rs ->
                            while (rs.next()) discovered.add(rs.getObject(1) as UUID)
                        }
                    }
                    // Also follow public.record_link edges (from_record_id -> to_record_id) from discovered events.
                    if (discovered.isNotEmpty()) {
                        conn.prepareStatement(
                            """
                            SELECT DISTINCT e2.event_id
                            FROM public.event e1
                            JOIN public.record_link rl
                              ON rl.entity_id = e1.entity_id
                             AND rl.from_record_type = e1.record_type
                             AND rl.from_record_id = e1.record_id
                             AND rl.is_reversal = FALSE
                            JOIN public.event e2
                              ON e2.entity_id = rl.entity_id
                             AND e2.record_type = rl.to_record_type
                             AND e2.record_id = rl.to_record_id
                            WHERE e1.entity_id = ? AND e1.event_id = ANY(?)
                            """.trimIndent(),
                        ).use { ps ->
                            ps.setString(1, req.entityId.value)
                            ps.setArray(2, conn.createArrayOf("uuid", discovered.toTypedArray()))
                            ps.executeQuery().use { rs ->
                                while (rs.next()) discovered.add(rs.getObject(1) as UUID)
                            }
                        }
                    }
                    return discovered
                }

                affectedEvents.addAll(expandGraphA(listOf(req.rootEventId)))

                var frontier: Set<UUID> = affectedEvents.toSet()
                var iter = 0
                while (frontier.isNotEmpty() && iter < 5) {
                    iter++
                    val actIds = linkedSetOf<UUID>()
                    conn.prepareStatement(
                        "SELECT DISTINCT authority_act_id FROM public.event WHERE entity_id = ? AND event_id = ANY(?)",
                    ).use { ps ->
                        ps.setString(1, req.entityId.value)
                        ps.setArray(2, conn.createArrayOf("uuid", frontier.toTypedArray()))
                        ps.executeQuery().use { rs ->
                            while (rs.next()) actIds.add(rs.getObject(1) as UUID)
                        }
                    }
                    val newCards = linkedSetOf<String>()
                    conn.prepareStatement(
                        """
                        SELECT card_id FROM approval_desk.team_precedent_card
                        WHERE entity_id = ? AND valid_to_seq IS NULL AND lifecycle_state <> 'REVOKED'
                          AND (source_event_id = ANY(?) OR source_approval_act_id = ANY(?))
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, req.entityId.value)
                        ps.setArray(2, conn.createArrayOf("uuid", frontier.toTypedArray()))
                        ps.setArray(3, conn.createArrayOf("uuid", actIds.toTypedArray()))
                        ps.executeQuery().use { rs ->
                            while (rs.next()) {
                                val cid = rs.getString(1)
                                if (cid !in taintedCardIds) newCards.add(cid)
                            }
                        }
                    }
                    taintedCardIds.addAll(newCards)
                    val newlyFoundSecondOrder = linkedSetOf<UUID>()
                    val provenanceTokens = linkedSetOf<String>()
                    provenanceTokens.addAll(newCards)
                    frontier.forEach { provenanceTokens.add(it.toString()) }
                    for (tok in provenanceTokens) {
                        val escaped = tok.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                        conn.prepareStatement(
                            """
                            SELECT event_id
                            FROM public.event
                            WHERE entity_id = ? AND context_provenance_json IS NOT NULL
                              AND context_provenance_json::text LIKE ? ESCAPE '\'
                            """.trimIndent(),
                        ).use { ps ->
                            ps.setString(1, req.entityId.value)
                            ps.setString(2, "%\"$escaped\"%")
                            ps.executeQuery().use { rs ->
                                while (rs.next()) {
                                    val id = rs.getObject(1) as UUID
                                    if (id !in affectedEvents && id !in secondOrderEvents) {
                                        newlyFoundSecondOrder.add(id)
                                    }
                                }
                            }
                        }
                    }
                    val expandedSecond = expandGraphA(newlyFoundSecondOrder).filter { it !in affectedEvents && it !in secondOrderEvents }.toSet()
                    secondOrderEvents.addAll(expandedSecond)
                    frontier = expandedSecond
                }
                val allImpactedEvents = (affectedEvents + secondOrderEvents).toList()

                // Graph C State (i): Freeze open staged_proposal rows -> 'HELD_BY_UNWIND' (exempt from RELEASE_HOLD).
                val heldProposalIds = mutableListOf<UUID>()
                conn.prepareStatement(
                    """
                    UPDATE public.staged_proposal
                    SET status = 'HELD_BY_UNWIND', updated_at_utc = ?
                    WHERE entity_id = ? AND linked_event_id = ANY(?) AND status IN ('PENDING_APPROVAL', 'HELD')
                    RETURNING proposal_id
                    """.trimIndent(),
                ).use { ps ->
                    ps.setTimestamp(1, Timestamp.from(effNow))
                    ps.setString(2, req.entityId.value)
                    ps.setArray(3, conn.createArrayOf("uuid", allImpactedEvents.toTypedArray()))
                    ps.executeQuery().use { rs ->
                        while (rs.next()) heldProposalIds.add(rs.getObject(1) as UUID)
                    }
                }

                // Graph C State (ii) & State (iii): Check outbound_dispatch_outbox payout boundary.
                val heldOutboxIds = mutableListOf<UUID>()
                val dispatchedOutboxIds = mutableListOf<UUID>()
                conn.prepareStatement(
                    """
                    SELECT outbox_id, status FROM public.outbound_dispatch_outbox
                    WHERE entity_id = ? AND linked_event_id = ANY(?)
                    FOR UPDATE
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setArray(2, conn.createArrayOf("uuid", allImpactedEvents.toTypedArray()))
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            val oid = rs.getObject("outbox_id") as UUID
                            val st = rs.getString("status")
                            if (st in setOf("QUEUED", "DISPATCHING")) {
                                heldOutboxIds.add(oid)
                            } else if (st in setOf("DISPATCHED", "SENT")) {
                                dispatchedOutboxIds.add(oid)
                            }
                        }
                    }
                }
                if (heldOutboxIds.isNotEmpty()) {
                    conn.prepareStatement(
                        "UPDATE public.outbound_dispatch_outbox SET status = 'HOLD_UNWIND', updated_at_utc = ? WHERE outbox_id = ANY(?)",
                    ).use { ps ->
                        ps.setTimestamp(1, Timestamp.from(effNow))
                        ps.setArray(2, conn.createArrayOf("uuid", heldOutboxIds.toTypedArray()))
                        ps.executeUpdate()
                    }
                }

                // Graph B: Check if any cash settlement already crossed bank boundary (on settled OR settling leg).
                val cashSettledCount = conn.prepareStatement(
                    """
                    SELECT COUNT(*) FROM public.leg_settlement_alloc a
                    WHERE a.entity_id = ? AND a.is_cash_settlement = TRUE AND a.is_reversal = FALSE
                      AND (
                          EXISTS (
                              SELECT 1 FROM public.ledger_leg l
                              WHERE l.entity_id = a.entity_id AND l.attributed_period = a.settled_leg_period
                                AND l.leg_id = a.settled_leg_id AND l.event_id = ANY(?)
                          )
                          OR EXISTS (
                              SELECT 1 FROM public.ledger_leg l
                              WHERE l.entity_id = a.entity_id AND l.attributed_period = a.settling_leg_period
                                AND l.leg_id = a.settling_leg_id AND l.event_id = ANY(?)
                          )
                      )
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setArray(2, conn.createArrayOf("uuid", allImpactedEvents.toTypedArray()))
                    ps.setArray(3, conn.createArrayOf("uuid", allImpactedEvents.toTypedArray()))
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }

                val cashCrossed = dispatchedOutboxIds.isNotEmpty() || cashSettledCount > 0

                // State (iii): DURABLY COMMIT State (i)/(ii) holds first so sibling queued payouts stay frozen,
                // seal a T3 hold-audit act, and THEN hard-block automatic cash reversal!
                if (cashCrossed && !req.forcePostCmsRecoveryMode) {
                    val holdSha = CanonicalJson.sha256Tagged(
                        CanonicalJson.serialize(
                            mapOf(
                                "root_event_id" to req.rootEventId.toString(),
                                "held_proposals" to heldProposalIds.map { it.toString() },
                                "held_outbox" to heldOutboxIds.map { it.toString() },
                                "dispatched_outbox" to dispatchedOutboxIds.map { it.toString() },
                            ),
                        ),
                    )
                    T3AtomicHelper.insertSealedAct(
                        conn = conn,
                        head = head,
                        bundleSha256 = holdSha,
                        actKind = "SYS:R2D_CASH_BOUNDARY_HOLD",
                        outcome = "DENIED_CASH_ALREADY_DISPATCHED",
                        uiLaneLabel = "5D",
                        committedIds = listOf(req.rootEventId.toString()),
                        authorityBasis = "R2D_STATE_III_HARD_BLOCK",
                        actor = req.actor.copy(principalKeyId = verifiedPrincipal),
                        actPayloadSha256 = holdSha,
                        effNow = effNow,
                        bumpRecordedSeq = false,
                    )
                    T3AtomicHelper.persistChainHead(conn, head)
                    conn.commit()
                    throw Layer0Error(
                        "ERR_UNWIND_CASH_ALREADY_DISPATCHED",
                        "State (iii) HARD_BLOCK: cash already crossed CMS/bank boundary (outbox=$dispatchedOutboxIds, settled=$cashSettledCount); sibling holds committed; issue STOP BANK TRANSMISSION alert and stage 5D recovery card",
                    )
                }

                // 9-Ground VAT Amendment (Art. 70(1) #1-#9): check 10th-of-next-month cliff & FILED_LOCKED VAT quarter using DB occurred_on!
                val tenthOfNextMonth = dbOccurredOn.plusMonths(1).withDayOfMonth(10)
                val etaxBackdateBlocked = req.vatAmendmentGround != null &&
                    req.vatAmendmentGround.isOriginalDateError &&
                    (todayKst.isAfter(tenthOfNextMonth) || req.vatQuarterFiledLocked || origState == "FILED_LOCKED")
                if (etaxBackdateBlocked && !req.actor.hw2faVerified && req.passkeyAssertion == null) {
                    throw Layer0Error(
                        "ERR_ETAX_BACKDATE_FORBIDDEN",
                        "Post-10th / FILED_LOCKED original-date VAT error (${req.vatAmendmentGround}) forbids backdated e-tax invoice; requires 5D CFO 2FA + tax-accountant packet",
                    )
                }

                val requires5dCfo = cashCrossed || etaxBackdateBlocked
                if (requires5dCfo) {
                    val isCfo = req.actor.seatId == "SEAT_CFO" ||
                        seatInfo.seatCode.equals("CFO", ignoreCase = true) ||
                        seatInfo.roleTags.any { it.equals("CFO", ignoreCase = true) }
                    if (!isCfo) {
                        throw Layer0Error(
                            "ERR_CFO_5D_REQUIRED",
                            "Card 5U cash-recovery / post-10th VAT unwind requires active SEAT_CFO (got '${req.actor.seatId}')",
                        )
                    }
                }

                // D4-02 VAT Deadline Priority Override (<= 5 KST business days -> P0 STATUTORY_DEADLINE).
                val nearStatutoryDeadline = req.statutoryFilingDeadlineKst != null &&
                    businessDaysBetweenKst(todayKst, req.statutoryFilingDeadlineKst, req.holidaysKst) <= D4_02_STATUTORY_DEADLINE_BUSINESS_DAYS
                val urgency = when {
                    cashCrossed || etaxBackdateBlocked || nearStatutoryDeadline -> UrgencyTier.STATUTORY_DEADLINE
                    heldOutboxIds.isNotEmpty() || heldProposalIds.isNotEmpty() -> UrgencyTier.CASH_BLOCKING
                    else -> UrgencyTier.ROUTINE
                }
                val cardMode = if (cashCrossed) "POST_CMS_RECOVERY_5D" else "STANDARD_REVERSAL"
                val unwindId = UUID.randomUUID()

                val wysiwysDoc = CanonicalJson.serialize(
                    mapOf(
                        "schema" to "SignerSawCanonicalDoc_V1",
                        "kind" to "CARD_5U_UNWIND",
                        "unwind_id" to unwindId.toString(),
                        "root_event_id" to req.rootEventId.toString(),
                        "target_posting_period" to targetPeriod.value,
                        "card_mode" to cardMode,
                        "affected_count" to allImpactedEvents.size,
                    ),
                )
                val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
                if (req.passkeyAssertion != null) {
                    authService.verifyWebAuthnWysiwysInTx(
                        conn, req.entityId, req.actor, verifiedPrincipal, wysiwysSha, req.passkeyAssertion,
                        req.expectedRpId, req.expectedOrigin, req.tlsVersion,
                    )
                } else if (requires5dCfo && !req.actor.hw2faVerified) {
                    throw Layer0Error("ERR_2FA_REQUIRED", "Card 5U cash-recovery or post-10th VAT unwind requires 5D hardware 2FA / Passkey")
                }

                // Build exact compensating reversal legs & Graph B non-cash settlement reversals for pre-cash impacted events.
                val reversalEventIds = mutableListOf<UUID>()
                val reversedNonCashAllocIds = mutableListOf<UUID>()
                var authorityActId: UUID? = null
                if (!cashCrossed) {
                    // Exclude any event already reversed in an earlier unwind packet so shared descendants are never double-reversed.
                    val priorReversedIds = hashSetOf<UUID>()
                    conn.prepareStatement(
                        """
                        SELECT DISTINCT u.eid
                        FROM approval_desk.r2d_unwind_packet p,
                             LATERAL unnest(p.affected_event_ids || p.second_order_event_ids) AS u(eid)
                        WHERE p.entity_id = ? AND p.card_mode = 'STANDARD_REVERSAL'
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, req.entityId.value)
                        ps.executeQuery().use { rs ->
                            while (rs.next()) priorReversedIds.add(rs.getObject(1) as UUID)
                        }
                    }
                    val eventsToReverse = allImpactedEvents.filter { it !in priorReversedIds }
                    if (eventsToReverse.isEmpty()) {
                        throw Layer0Error("ERR_ALREADY_REVERSED", "All impacted events for ${req.rootEventId} were already reversed")
                    }
                    val origLegs = loadEventLegs(conn, req.entityId, eventsToReverse)
                    val negatedLegs = origLegs.map { l ->
                        l.copy(
                            amount = l.amount.copy(amountMinor = -l.amount.amountMinor),
                            functionalAmount = -l.functionalAmount,
                        )
                    }
                    T3AtomicHelper.assertBalancedLegs(negatedLegs)

                    val revEventId = UUID.randomUUID()
                    val revLegIds = negatedLegs.map { UUID.randomUUID() }
                    val revPayload = CanonicalJson.serialize(
                        mapOf(
                            "unwind_id" to unwindId.toString(),
                            "root_event_id" to req.rootEventId.toString(),
                            "reason_code" to req.reasonCode,
                            "vat_ground" to req.vatAmendmentGround?.name,
                            "tax_acct_packet" to etaxBackdateBlocked,
                        ),
                    )
                    val contentSha = CanonicalJson.sha256Tagged("$revPayload:$revEventId")
                    val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to revEventId.toString(), "sha256" to contentSha)))

                    val (actId, recSeq, _) = T3AtomicHelper.insertSealedAct(
                        conn = conn,
                        head = head,
                        bundleSha256 = contentSha,
                        actKind = "SIGN:R2D_UNWIND",
                        outcome = "COMMITTED",
                        uiLaneLabel = if (etaxBackdateBlocked) "5D" else "5C",
                        committedIds = listOf(revEventId.toString()) + revLegIds.map { it.toString() },
                        signatureScope = "SINGLE_ITEM",
                        authorityBasis = "R2D_CASCADE_UNWIND",
                        signerSawText = wysiwysDoc,
                        signerSawSha256 = wysiwysSha,
                        actor = req.actor.copy(principalKeyId = verifiedPrincipal, hw2faVerified = requires5dCfo || req.actor.hw2faVerified),
                        actPayloadSha256 = contentSha,
                        b1RowHashesJson = b1Hashes,
                        effNow = effNow,
                        bumpRecordedSeq = true,
                    )
                    val seq = recSeq!!
                    authorityActId = actId

                    T3AtomicHelper.insertEventAndLegs(
                        conn = conn,
                        entityId = req.entityId.value,
                        recordedSeq = seq,
                        recordedAt = effNow,
                        occurredOn = todayKst,
                        attributedPeriod = targetPeriod.value,
                        bookId = dbBookId,
                        packId = "sys.core",
                        recordType = "sys.r2d_reversal",
                        recordId = unwindId,
                        versionNo = 1,
                        status = "REVERSED",
                        compartmentId = dbCompartmentId,
                        targetRef = req.rootEventId,
                        interventionTag = "REVERSAL",
                        payloadJson = revPayload,
                        contentSha256 = contentSha,
                        actor = req.actor.copy(principalKeyId = verifiedPrincipal),
                        authorityActId = actId,
                        eventId = revEventId,
                        legs = negatedLegs,
                        legIds = revLegIds,
                    )
                    reversalEventIds.add(revEventId)

                    // Graph B: Generate offsetting non-cash leg_settlement_alloc(is_reversal = TRUE) rows!
                    data class NonCashAlloc(
                        val settlingPeriod: String,
                        val settlingLegId: UUID,
                        val settledPeriod: String,
                        val settledLegId: UUID,
                        val unitCode: String,
                        val unitScale: Short,
                        val funcCcy: String,
                        val txnAmt: Long,
                        val funcAmt: Long,
                        val fxGainLoss: Long,
                    )
                    val nonCashAllocs = mutableListOf<NonCashAlloc>()
                    conn.prepareStatement(
                        """
                        SELECT a.settling_leg_period, a.settling_leg_id, a.settled_leg_period, a.settled_leg_id,
                               a.unit_code, a.unit_scale, a.functional_currency,
                               a.allocated_txn_amount, a.allocated_functional_amount, a.realized_fx_gain_loss_minor
                        FROM public.leg_settlement_alloc a
                        WHERE a.entity_id = ? AND a.is_cash_settlement = FALSE AND a.is_reversal = FALSE
                          AND (
                              EXISTS (
                                  SELECT 1 FROM public.ledger_leg l
                                  WHERE l.entity_id = a.entity_id AND l.attributed_period = a.settled_leg_period
                                    AND l.leg_id = a.settled_leg_id AND l.event_id = ANY(?)
                              )
                              OR EXISTS (
                                  SELECT 1 FROM public.ledger_leg l
                                  WHERE l.entity_id = a.entity_id AND l.attributed_period = a.settling_leg_period
                                    AND l.leg_id = a.settling_leg_id AND l.event_id = ANY(?)
                              )
                          )
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, req.entityId.value)
                        ps.setArray(2, conn.createArrayOf("uuid", eventsToReverse.toTypedArray()))
                        ps.setArray(3, conn.createArrayOf("uuid", eventsToReverse.toTypedArray()))
                        ps.executeQuery().use { rs ->
                            while (rs.next()) {
                                nonCashAllocs.add(
                                    NonCashAlloc(
                                        settlingPeriod = rs.getString(1),
                                        settlingLegId = rs.getObject(2) as UUID,
                                        settledPeriod = rs.getString(3),
                                        settledLegId = rs.getObject(4) as UUID,
                                        unitCode = rs.getString(5),
                                        unitScale = rs.getShort(6),
                                        funcCcy = rs.getString(7),
                                        txnAmt = rs.getLong(8),
                                        funcAmt = rs.getLong(9),
                                        fxGainLoss = rs.getLong(10),
                                    ),
                                )
                            }
                        }
                    }
                    if (nonCashAllocs.isNotEmpty()) {
                        conn.prepareStatement(
                            """
                            INSERT INTO public.leg_settlement_alloc (
                                alloc_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                                settling_leg_period, settling_leg_id, settled_leg_period, settled_leg_id,
                                unit_code, unit_scale, functional_currency,
                                allocated_txn_amount, allocated_functional_amount, realized_fx_gain_loss_minor,
                                is_cash_settlement, is_reversal, authority_act_id
                            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,FALSE,TRUE,?)
                            """.trimIndent(),
                        ).use { ps ->
                            for (a in nonCashAllocs) {
                                val revAllocId = UUID.randomUUID()
                                ps.setObject(1, revAllocId)
                                ps.setString(2, req.entityId.value)
                                ps.setLong(3, seq)
                                ps.setObject(4, todayKst)
                                ps.setString(5, targetPeriod.value)
                                ps.setObject(6, revEventId)
                                ps.setString(7, a.settlingPeriod)
                                ps.setObject(8, a.settlingLegId)
                                ps.setString(9, a.settledPeriod)
                                ps.setObject(10, a.settledLegId)
                                ps.setString(11, a.unitCode)
                                ps.setShort(12, a.unitScale)
                                ps.setString(13, a.funcCcy)
                                ps.setLong(14, -a.txnAmt)
                                ps.setLong(15, -a.funcAmt)
                                ps.setLong(16, -a.fxGainLoss)
                                ps.setObject(17, actId)
                                ps.addBatch()
                                reversedNonCashAllocIds.add(revAllocId)
                            }
                            ps.executeBatch()
                        }
                    }

                    val reversedWon = origLegs.filter { it.functionalAmount > 0L }.sumOf { it.functionalAmount }
                    recordObjectInterventionInTx(
                        conn = conn,
                        entityId = req.entityId,
                        moduleId = rootModuleId,
                        recordType = "sys.r2d_reversal",
                        eventId = revEventId,
                        attributedPeriod = targetPeriod,
                        interventionTag = "REVERSAL",
                        rationaleCode = req.reasonCode,
                        wonDeltaMinor = reversedWon,
                        currencyCode = "KRW",
                        verifiedAcks = emptyList(),
                        authorityActId = actId,
                        recordedAtUtc = effNow,
                    )
                } else {
                    // Post-CMS Recovery Mode: seal recovery alert act without illegal cash 역분개.
                    val recEventId = UUID.randomUUID()
                    val recPayload = CanonicalJson.serialize(
                        mapOf(
                            "unwind_id" to unwindId.toString(),
                            "mode" to "POST_CMS_OVERPAYMENT_RECEIVABLE",
                            "root_event_id" to req.rootEventId.toString(),
                            "dispatched_outbox_count" to dispatchedOutboxIds.size,
                        ),
                    )
                    val contentSha = CanonicalJson.sha256Tagged("$recPayload:$recEventId")
                    val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to recEventId.toString(), "sha256" to contentSha)))
                    val (actId, recSeq, _) = T3AtomicHelper.insertSealedAct(
                        conn = conn,
                        head = head,
                        bundleSha256 = contentSha,
                        actKind = "SIGN:R2D_POST_CMS_RECOVERY",
                        outcome = "COMMITTED",
                        uiLaneLabel = "5D",
                        committedIds = listOf(recEventId.toString()),
                        signatureScope = "SINGLE_ITEM",
                        authorityBasis = "R2D_POST_CMS_RECOVERY_5D",
                        signerSawText = wysiwysDoc,
                        signerSawSha256 = wysiwysSha,
                        actor = req.actor.copy(principalKeyId = verifiedPrincipal, hw2faVerified = true),
                        actPayloadSha256 = contentSha,
                        b1RowHashesJson = b1Hashes,
                        effNow = effNow,
                        bumpRecordedSeq = true,
                    )
                    authorityActId = actId
                    T3AtomicHelper.insertEventAndLegs(
                        conn = conn,
                        entityId = req.entityId.value,
                        recordedSeq = recSeq!!,
                        recordedAt = effNow,
                        occurredOn = todayKst,
                        attributedPeriod = targetPeriod.value,
                        bookId = dbBookId,
                        packId = "sys.core",
                        recordType = "sys.r2d_post_cms_recovery",
                        recordId = unwindId,
                        versionNo = 1,
                        status = "RECOVERY_OPEN",
                        compartmentId = dbCompartmentId,
                        targetRef = req.rootEventId,
                        interventionTag = "REVERSAL",
                        payloadJson = recPayload,
                        contentSha256 = contentSha,
                        actor = req.actor.copy(principalKeyId = verifiedPrincipal),
                        authorityActId = actId,
                        eventId = recEventId,
                    )
                }

                // Atomically quarantine every tainted B-07 team precedent discovered in Graph C via temporal append.
                if (taintedCardIds.isNotEmpty()) {
                    for (cid in taintedCardIds) {
                        revokePrecedentInTx(conn, req.entityId, cid, head.lastRecordedSeq, authorityActId, effNow)
                    }
                }

                // Graph C Memory Purge: invoke optional :memory-engine hook & revoke brain.memory_docs + DELETE brain.memory_embeddings if schema exists.
                var purgedMemoryDocs = req.memoryPurgeHook?.invoke(conn, req.entityId, allImpactedEvents) ?: 0
                purgedMemoryDocs += purgeMemoryDocsIfPresentInTx(conn, req.entityId, allImpactedEvents, taintedCardIds.toList())

                // Persist r2d unwind packet audit row.
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.r2d_unwind_packet (
                        unwind_id, entity_id, root_event_id, target_posting_period,
                        affected_event_ids, second_order_event_ids, held_proposal_ids,
                        held_outbox_ids, dispatched_outbox_ids, revoked_precedent_card_ids,
                        cash_boundary_crossed, vat_amendment_ground, requires_tax_accountant_packet,
                        urgency_tier, card_mode, reversal_event_ids, authority_act_id, created_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, unwindId)
                    ps.setString(2, req.entityId.value)
                    ps.setObject(3, req.rootEventId)
                    ps.setString(4, targetPeriod.value)
                    ps.setArray(5, conn.createArrayOf("uuid", affectedEvents.toTypedArray()))
                    ps.setArray(6, conn.createArrayOf("uuid", secondOrderEvents.toTypedArray()))
                    ps.setArray(7, conn.createArrayOf("uuid", heldProposalIds.toTypedArray()))
                    ps.setArray(8, conn.createArrayOf("uuid", heldOutboxIds.toTypedArray()))
                    ps.setArray(9, conn.createArrayOf("uuid", dispatchedOutboxIds.toTypedArray()))
                    ps.setArray(10, conn.createArrayOf("text", taintedCardIds.toTypedArray()))
                    ps.setBoolean(11, cashCrossed)
                    ps.setString(12, req.vatAmendmentGround?.name)
                    ps.setBoolean(13, etaxBackdateBlocked)
                    ps.setString(14, urgency.name)
                    ps.setString(15, cardMode)
                    ps.setArray(16, conn.createArrayOf("uuid", reversalEventIds.toTypedArray()))
                    ps.setObject(17, authorityActId)
                    ps.setTimestamp(18, Timestamp.from(effNow))
                    ps.executeUpdate()
                }

                T3AtomicHelper.persistChainHead(conn, head)
                conn.commit()
                return R2dUnwindResult(
                    unwindId = unwindId,
                    cardMode = cardMode,
                    urgencyTier = urgency,
                    targetPostingPeriod = targetPeriod,
                    affectedEventIds = affectedEvents.toList(),
                    secondOrderEventIds = secondOrderEvents.toList(),
                    heldProposalIds = heldProposalIds,
                    heldOutboxIds = heldOutboxIds,
                    dispatchedOutboxIds = dispatchedOutboxIds,
                    revokedPrecedentCardIds = taintedCardIds.toList(),
                    reversalEventIds = reversalEventIds,
                    reversedNonCashAllocIds = reversedNonCashAllocIds,
                    purgedMemoryDocCount = purgedMemoryDocs,
                    cashBoundaryCrossed = cashCrossed,
                    requiresTaxAccountantPacket = etaxBackdateBlocked,
                    etaxBackdateBlocked = etaxBackdateBlocked,
                    bankRecallAlertIssued = cashCrossed,
                    authorityActId = authorityActId,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    // =========================================================================
    // 8. Card 5T (Informal-Promise & Truth-Conflict Capture)
    // =========================================================================

    fun recordTruthConflict5T(
        entityId: EntityId,
        compartmentId: String,
        contractId: String,
        partyId: String,
        claimChannel: String,
        originTaint: OriginTaint,
        signedAmountMinor: Long,
        claimedAmountMinor: Long,
        claimSummaryKo: String,
        disposition: TruthConflictDisposition,
        rationaleCode: String,
        actor: ActorRef,
        originSurface: OriginSurface = OriginSurface.APPROVAL_DESK_R5,
        signedAmendmentActId: UUID? = null,
        sourceEventId: UUID? = null,
        nowUtc: Instant = Instant.now(),
    ): UUID {
        StaffAiAndSplittingGuard.assertNoDirectWorkspaceCommitOrSign(originSurface, "SIGN")
        SourceChannel.parseStrict(claimChannel, originTaint)
        if (originTaint == OriginTaint.EXTERNAL_UNTRUSTED && disposition == TruthConflictDisposition.HONOR_AS_SIGNED_AMENDMENT) {
            throw Layer0Error("ERR_5T_UNTRUSTED_CANNOT_HONOR_DIRECTLY", "Untrusted external claim cannot directly honor amendment without signed 5D act")
        }
        if (disposition == TruthConflictDisposition.HONOR_AS_SIGNED_AMENDMENT && signedAmendmentActId == null) {
            throw Layer0Error("ERR_5T_SIGNED_AMENDMENT_REQUIRED", "HONOR_AS_SIGNED_AMENDMENT requires signedAmendmentActId")
        }
        val wonGap = Math.subtractExact(claimedAmountMinor, signedAmountMinor)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = T3AtomicHelper.lockChainHead(conn, entityId.value)
                val effNow = T3AtomicHelper.clampMonotonicNow(nowUtc, T3AtomicHelper.dbClockNow(conn), head.lastRecordedAt)
                val (verifiedPrincipal, _) = T3AtomicHelper.verifyActiveHumanSeat(conn, entityId, actor, effNow)

                if (signedAmendmentActId != null) {
                    val validSignAct = conn.prepareStatement(
                        """
                        SELECT entity_id, act_kind, outcome
                        FROM t3.sealed_act
                        WHERE act_id = ?
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, signedAmendmentActId)
                        ps.executeQuery().use { rs ->
                            rs.next() &&
                                rs.getString("entity_id") == entityId.value &&
                                rs.getString("act_kind").startsWith("SIGN:") &&
                                rs.getString("outcome") in setOf("COMMITTED", "SEALED")
                        }
                    }
                    if (!validSignAct) {
                        throw Layer0Error(
                            "ERR_5T_SIGNED_AMENDMENT_INVALID",
                            "signedAmendmentActId '$signedAmendmentActId' is not a valid signed T3 act for entity '${entityId.value}'",
                        )
                    }
                }

                val conflictId = UUID.randomUUID()
                val wysiwysDoc = CanonicalJson.serialize(
                    mapOf(
                        "schema" to "SignerSawCanonicalDoc_V1",
                        "kind" to "CARD_5T_TRUTH_CONFLICT",
                        "conflict_id" to conflictId.toString(),
                        "contract_id" to contractId,
                        "party_id" to partyId,
                        "signed_amount_minor" to signedAmountMinor,
                        "claimed_amount_minor" to claimedAmountMinor,
                        "won_gap_minor" to wonGap,
                        "disposition" to disposition.name,
                    ),
                )
                val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
                val (actId, _, _) = T3AtomicHelper.insertSealedAct(
                    conn = conn,
                    head = head,
                    bundleSha256 = wysiwysSha,
                    actKind = "SIGN:TRUTH_CONFLICT_5T",
                    outcome = "SEALED",
                    uiLaneLabel = "5C",
                    committedIds = listOf(conflictId.toString()),
                    signatureScope = "SINGLE_ITEM",
                    authorityBasis = "CARD_5T_DISPOSITION",
                    signerSawText = wysiwysDoc,
                    signerSawSha256 = wysiwysSha,
                    actor = actor.copy(principalKeyId = verifiedPrincipal),
                    actPayloadSha256 = wysiwysSha,
                    effNow = effNow,
                    bumpRecordedSeq = false,
                )

                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.truth_conflict_log (
                        conflict_id, entity_id, compartment_id, contract_id, party_id, source_event_id,
                        claim_channel, origin_taint, signed_amount_minor, claimed_amount_minor, won_gap_minor,
                        currency_code, minor_unit_scale, claim_summary_ko, disposition, rationale_code,
                        signed_amendment_act_id, authority_act_id, recorded_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,'KRW',0,?,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, conflictId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, compartmentId)
                    ps.setString(4, contractId)
                    ps.setString(5, partyId)
                    if (sourceEventId != null) ps.setObject(6, sourceEventId) else ps.setNull(6, java.sql.Types.OTHER)
                    ps.setString(7, claimChannel)
                    ps.setString(8, originTaint.name)
                    ps.setLong(9, signedAmountMinor)
                    ps.setLong(10, claimedAmountMinor)
                    ps.setLong(11, wonGap)
                    ps.setString(12, CanonicalJson.normalizeNfc(claimSummaryKo))
                    ps.setString(13, disposition.name)
                    ps.setString(14, rationaleCode)
                    if (signedAmendmentActId != null) ps.setObject(15, signedAmendmentActId) else ps.setNull(15, java.sql.Types.OTHER)
                    ps.setObject(16, actId)
                    ps.setTimestamp(17, Timestamp.from(effNow))
                    ps.executeUpdate()
                }
                T3AtomicHelper.persistChainHead(conn, head)
                conn.commit()
                return conflictId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    // =========================================================================
    // 9. Commercial Act Art. 398 Related-Party Board Quorum Workflow
    // =========================================================================

    fun registerRelatedParty(
        entityId: EntityId,
        counterpartyId: String,
        interestedSeatId: String,
        interestedPersonTokenId: String,
        interestedPrincipalKeyId: String,
        relationshipKind: String,
        nowUtc: Instant = Instant.now(),
    ) {
        val normCp = CanonicalJson.normalizeNfc(counterpartyId).trim()
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = T3AtomicHelper.lockChainHead(conn, entityId.value)
                val effNow = T3AtomicHelper.clampMonotonicNow(nowUtc, T3AtomicHelper.dbClockNow(conn), head.lastRecordedAt)
                val metaSha = CanonicalJson.sha256Tagged(
                    CanonicalJson.serialize(
                        mapOf(
                            "counterparty_id" to normCp,
                            "interested_seat_id" to interestedSeatId,
                            "relationship_kind" to relationshipKind,
                        ),
                    ),
                )
                val (_, recSeq, _) = T3AtomicHelper.insertSealedAct(
                    conn = conn,
                    head = head,
                    bundleSha256 = metaSha,
                    actKind = "SYS:REGISTER_RELATED_PARTY",
                    outcome = "SEALED",
                    uiLaneLabel = "5D",
                    committedIds = listOf(normCp),
                    authorityBasis = "COMM_ACT_398_REGISTRY",
                    actor = ActorRef(ActorKind.SYSTEM_SCHEDULER, "system:comm398_registry"),
                    actPayloadSha256 = metaSha,
                    effNow = effNow,
                    bumpRecordedSeq = true,
                )
                val seq = recSeq!!
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.related_party_registry (
                        row_id, entity_id, counterparty_id, interested_seat_id,
                        interested_person_token_id, interested_principal_key_id,
                        relationship_kind, valid_from_seq
                    ) VALUES (?,?,?,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, normCp)
                    ps.setString(4, interestedSeatId)
                    ps.setString(5, interestedPersonTokenId)
                    ps.setString(6, interestedPrincipalKeyId)
                    ps.setString(7, relationshipKind)
                    ps.setLong(8, seq)
                    ps.executeUpdate()
                }
                T3AtomicHelper.persistChainHead(conn, head)
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    fun openComm398BoardResolution(
        entityId: EntityId,
        proposalId: UUID,
        counterpartyId: String,
        exposureMinor: Long,
        totalBoardDirectors: Int,
        currencyCode: String = "KRW",
    ): UUID {
        if (totalBoardDirectors < 3) {
            throw Layer0Error("ERR_COMM398_INVALID_BOARD_SIZE", "Art. 398 board requires >= 3 directors")
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val propExists = conn.prepareStatement(
                    "SELECT 1 FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, proposalId)
                    ps.executeQuery().use { rs -> rs.next() }
                }
                if (!propExists) {
                    throw Layer0Error("ERR_PROPOSAL_NOT_FOUND", "Proposal $proposalId does not belong to entity '${entityId.value}'")
                }
                val interest = CommercialAct398Guard.lookupRelatedPartyInterest(conn, entityId, counterpartyId)
                if (!interest.isRelatedParty) {
                    throw Layer0Error("ERR_COMM398_NOT_RELATED_PARTY", "Counterparty '$counterpartyId' is not registered as related party")
                }
                val resId = UUID.randomUUID()
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.board_398_resolution (
                        resolution_id, entity_id, proposal_id, counterparty_id, exposure_minor,
                        currency_code, total_board_directors, recused_person_tokens, recused_principal_keys,
                        status
                    ) VALUES (?,?,?,?,?,?,?,?,?,'PENDING_BOARD_QUORUM')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, resId)
                    ps.setString(2, entityId.value)
                    ps.setObject(3, proposalId)
                    ps.setString(4, CanonicalJson.normalizeNfc(counterpartyId).trim())
                    ps.setLong(5, exposureMinor)
                    ps.setString(6, currencyCode)
                    ps.setShort(7, totalBoardDirectors.toShort())
                    ps.setArray(8, conn.createArrayOf("text", interest.interestedPersonTokens.toTypedArray()))
                    ps.setArray(9, conn.createArrayOf("text", interest.interestedPrincipalKeys.toTypedArray()))
                    ps.executeUpdate()
                }
                conn.commit()
                return resId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    fun castComm398BoardVote(
        entityId: EntityId,
        resolutionId: UUID,
        director: ActorRef,
        passkeyAssertion: WebAuthnAssertion? = null,
        expectedRpId: String = "approval.os.kr",
        expectedOrigin: String = "https://approval.os.kr",
        tlsVersion: String = "TLSv1.3",
        nowUtc: Instant = Instant.now(),
    ): Comm398VoteResult {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = T3AtomicHelper.lockChainHead(conn, entityId.value)
                val effNow = T3AtomicHelper.clampMonotonicNow(nowUtc, T3AtomicHelper.dbClockNow(conn), head.lastRecordedAt)
                val seatInfo = T3AtomicHelper.verifyActiveHumanSeatInfo(conn, entityId, director, effNow)
                val verifiedPrincipal = seatInfo.principalKeyId

                // Verify acting voter holds a board director seat (Commercial Act Art. 398).
                val isBoardDirector = director.seatId in setOf("SEAT_CFO", "SEAT_CEO", "SEAT_DIR_IND") ||
                    seatInfo.seatCode.uppercase() in setOf("CFO", "CEO", "DIR_IND", "DIRECTOR") ||
                    seatInfo.roleTags.any { it.equals("BOARD_DIRECTOR", ignoreCase = true) }
                if (!isBoardDirector) {
                    throw Layer0Error(
                        "ERR_COMM398_NOT_BOARD_DIRECTOR",
                        "Seat '${director.seatId}' is not a board director eligible to vote under Commercial Act Art. 398",
                    )
                }

                val row = conn.prepareStatement(
                    "SELECT * FROM approval_desk.board_398_resolution WHERE entity_id = ? AND resolution_id = ? FOR UPDATE",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, resolutionId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) throw Layer0Error("ERR_COMM398_NOT_FOUND", "Unknown Art. 398 resolution $resolutionId")
                        if (rs.getString("status") != "PENDING_BOARD_QUORUM") {
                            throw Layer0Error("ERR_COMM398_ALREADY_DECIDED", "Resolution already ${rs.getString("status")}")
                        }
                        @Suppress("UNCHECKED_CAST")
                        val recPersons = (rs.getArray("recused_person_tokens").array as Array<String>).toSet()
                        @Suppress("UNCHECKED_CAST")
                        val recPrincipals = (rs.getArray("recused_principal_keys").array as Array<String>).toSet()
                        @Suppress("UNCHECKED_CAST")
                        val appPersons = (rs.getArray("approving_person_tokens").array as Array<String>).toMutableList()
                        @Suppress("UNCHECKED_CAST")
                        val appPrincipals = (rs.getArray("approving_principal_keys").array as Array<String>).toMutableList()
                        mapOf(
                            "total" to rs.getInt("total_board_directors"),
                            "cp" to rs.getString("counterparty_id"),
                            "rec_persons" to recPersons,
                            "rec_principals" to recPrincipals,
                            "app_persons" to appPersons,
                            "app_principals" to appPrincipals,
                        )
                    }
                }

                // Re-query LIVE related_party_registry and merge with snapshot recusal lists (incl. interestedSeatIds).
                val cp = row["cp"] as String
                val liveInterest = CommercialAct398Guard.lookupRelatedPartyInterest(conn, entityId, cp)
                @Suppress("UNCHECKED_CAST")
                val combinedInterest = CommercialAct398Guard.RelatedPartyInterest(
                    interestedSeatIds = liveInterest.interestedSeatIds,
                    interestedPersonTokens = (row["rec_persons"] as Set<String>) + liveInterest.interestedPersonTokens,
                    interestedPrincipalKeys = (row["rec_principals"] as Set<String>) + liveInterest.interestedPrincipalKeys,
                )
                CommercialAct398Guard.assertNotRecused(combinedInterest, director, verifiedPrincipal)

                @Suppress("UNCHECKED_CAST")
                val appPersons = row["app_persons"] as MutableList<String>
                @Suppress("UNCHECKED_CAST")
                val appPrincipals = row["app_principals"] as MutableList<String>
                if (director.personTokenId in appPersons || verifiedPrincipal in appPrincipals) {
                    throw Layer0Error("ERR_COMM398_DUPLICATE_VOTE", "Director already voted on Art. 398 resolution")
                }
                appPersons.add(director.personTokenId!!)
                appPrincipals.add(verifiedPrincipal)

                val total = row["total"] as Int
                val quorumMet = CommercialAct398Guard.isTwoThirdsQuorumMet(appPersons.size, total)
                val newStatus = if (quorumMet) "APPROVED_QUORUM_MET" else "PENDING_BOARD_QUORUM"

                val wysiwysDoc = CanonicalJson.serialize(
                    mapOf(
                        "schema" to "SignerSawCanonicalDoc_V1",
                        "kind" to "COMM398_BOARD_VOTE",
                        "resolution_id" to resolutionId.toString(),
                        "counterparty_id" to cp,
                        "votes" to appPersons.size,
                        "total_directors" to total,
                    ),
                )
                val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
                if (passkeyAssertion != null) {
                    authService.verifyWebAuthnWysiwysInTx(
                        conn, entityId, director, verifiedPrincipal, wysiwysSha, passkeyAssertion,
                        expectedRpId, expectedOrigin, tlsVersion,
                    )
                } else if (!director.hw2faVerified) {
                    throw Layer0Error("ERR_2FA_REQUIRED", "Art. 398 board vote requires Lane 5D hardware 2FA / Passkey")
                }

                val (voteActId, _, _) = T3AtomicHelper.insertSealedAct(
                    conn = conn,
                    head = head,
                    bundleSha256 = wysiwysSha,
                    actKind = "SIGN:COMM398_BOARD_VOTE",
                    outcome = "SEALED",
                    uiLaneLabel = "5D",
                    committedIds = listOf(resolutionId.toString()),
                    signatureScope = "SINGLE_ITEM",
                    authorityBasis = "COMM_ACT_398_BOARD",
                    signerSawText = wysiwysDoc,
                    signerSawSha256 = wysiwysSha,
                    actor = director.copy(principalKeyId = verifiedPrincipal, hw2faVerified = true),
                    actPayloadSha256 = wysiwysSha,
                    effNow = effNow,
                    bumpRecordedSeq = false,
                )

                conn.prepareStatement(
                    """
                    UPDATE approval_desk.board_398_resolution
                    SET recused_person_tokens = ?, recused_principal_keys = ?,
                        approving_person_tokens = ?, approving_principal_keys = ?,
                        status = ?, final_act_id = ?, updated_at_utc = ?
                    WHERE resolution_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setArray(1, conn.createArrayOf("text", combinedInterest.interestedPersonTokens.toTypedArray()))
                    ps.setArray(2, conn.createArrayOf("text", combinedInterest.interestedPrincipalKeys.toTypedArray()))
                    ps.setArray(3, conn.createArrayOf("text", appPersons.toTypedArray()))
                    ps.setArray(4, conn.createArrayOf("text", appPrincipals.toTypedArray()))
                    ps.setString(5, newStatus)
                    if (quorumMet) ps.setObject(6, voteActId) else ps.setNull(6, java.sql.Types.OTHER)
                    ps.setTimestamp(7, Timestamp.from(effNow))
                    ps.setObject(8, resolutionId)
                    ps.executeUpdate()
                }
                T3AtomicHelper.persistChainHead(conn, head)
                conn.commit()
                return Comm398VoteResult(
                    resolutionId = resolutionId,
                    validDisinterestedApprovals = appPersons.size,
                    totalBoardDirectors = total,
                    quorumMet = quorumMet,
                    status = newStatus,
                    voteActId = voteActId,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    // =========================================================================
    // 10. C2 09:00 / 15:00 KST Digest Batcher & P0/P1/P2 Isolation
    // =========================================================================

    fun buildKstDigestBatch(
        entityId: EntityId,
        seatId: String,
        nowUtc: Instant = Instant.now(),
        unverifiedCandidateIds: List<UUID> = emptyList(),
        featureFlags: Map<String, Boolean> = emptyMap(),
    ): DigestBatchPlan {
        writerPool.connection.use { conn ->
            conn.autoCommit = true

            // Verify active seat and enforce fail-closed compartment authorization filter (FB-1.3).
            val seatCompartments = conn.prepareStatement(
                """
                SELECT status, compartment_ids
                FROM public.t1_org_seat
                WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, seatId)
                ps.executeQuery().use { rs ->
                    if (!rs.next() || rs.getString("status") != "ACTIVE") {
                        throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Seat '$seatId' is inactive or abolished")
                    }
                    @Suppress("UNCHECKED_CAST")
                    (rs.getArray("compartment_ids")?.array as? Array<String>)?.toList() ?: emptyList()
                }
            }
            StaffAiAndSplittingGuard.assertNonEmptyAuthzFilter(seatCompartments, featureFlags)

            var digestHours = listOf(9, 15)
            var uiChunkSize = C5_UI_DEFAULT_BATCH_SIZE
            var maxUnverified = C2_DEFAULT_MAX_UNVERIFIED_PER_DIGEST

            conn.prepareStatement(
                "SELECT digest_hours_kst, batch_ui_chunk_size, max_unverified_per_digest FROM approval_desk.seat_digest_preference WHERE entity_id = ? AND seat_id = ?",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, seatId)
                ps.executeQuery().use { rs ->
                    if (rs.next()) {
                        @Suppress("UNCHECKED_CAST")
                        digestHours = (rs.getArray("digest_hours_kst").array as Array<Short>).map { it.toInt() }.sorted()
                        uiChunkSize = rs.getInt("batch_ui_chunk_size").coerceIn(C5_MIN_BATCH_SIZE, C5_HARD_CORE_BATCH_CAP)
                        maxUnverified = rs.getInt("max_unverified_per_digest")
                    }
                }
            }

            // Pick the next upcoming KST slot (strictly >= nowKst: e.g. 09:30 -> 15:00, 09:00:00 -> 09:00).
            val nowKst = ZonedDateTime.ofInstant(nowUtc, KST)
            val nextHour = digestHours.firstOrNull {
                it > nowKst.hour || (it == nowKst.hour && nowKst.minute == 0 && nowKst.second == 0 && nowKst.nano == 0)
            }
            val slotDate = if (nextHour != null) nowKst.toLocalDate() else nowKst.toLocalDate().plusDays(1)
            val slotHour = nextHour ?: digestHours.first()
            val slotLabel = String.format("%s %02d:00 KST", slotDate, slotHour)

            val p0 = mutableListOf<UUID>()
            val p1 = mutableListOf<UUID>()
            val batchClusters = linkedMapOf<String, MutableList<Pair<UUID, Long>>>()
            val routineSingles = mutableListOf<UUID>()

            conn.prepareStatement(
                """
                SELECT proposal_id, urgency_tier, ui_lane_label, primary_pack_id, record_type,
                       currency_code, batch_group_key, exposure_minor,
                       requires_2fa, is_binding_external_contract, is_spot_override, is_unwind_card,
                       is_sys_op, has_c05_conflict, violation_flags, required_high_risk_acks,
                       taint_envelope_json::text
                FROM public.staged_proposal
                WHERE entity_id = ? AND status = 'PENDING_APPROVAL'
                  AND COALESCE(bundle_payload_json->>'compartment_id', 'DEFAULT') = ANY(?)
                ORDER BY
                    CASE urgency_tier WHEN 'STATUTORY_DEADLINE' THEN 0 WHEN 'CASH_BLOCKING' THEN 1 ELSE 2 END ASC,
                    deadline_utc ASC NULLS LAST,
                    exposure_minor DESC,
                    created_at_utc ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, conn.createArrayOf("text", seatCompartments.toTypedArray()))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        val pid = rs.getObject("proposal_id") as UUID
                        val tier = UrgencyTier.valueOf(rs.getString("urgency_tier"))
                        when (tier) {
                            UrgencyTier.STATUTORY_DEADLINE -> p0.add(pid)
                            UrgencyTier.CASH_BLOCKING -> p1.add(pid)
                            UrgencyTier.ROUTINE -> {
                                @Suppress("UNCHECKED_CAST")
                                val vFlags = (rs.getArray("violation_flags").array as Array<String>)
                                @Suppress("UNCHECKED_CAST")
                                val acks = (rs.getArray("required_high_risk_acks").array as Array<String>)
                                val taint = parseTaintEnvelope(rs.getString("taint_envelope_json"))
                                val bKey = rs.getString("batch_group_key")
                                val batchable = rs.getString("ui_lane_label") == "5C" &&
                                    !bKey.isNullOrBlank() &&
                                    !rs.getBoolean("requires_2fa") &&
                                    !rs.getBoolean("is_binding_external_contract") &&
                                    !rs.getBoolean("is_spot_override") &&
                                    !rs.getBoolean("is_unwind_card") &&
                                    !rs.getBoolean("is_sys_op") &&
                                    !rs.getBoolean("has_c05_conflict") &&
                                    vFlags.isEmpty() &&
                                    acks.isEmpty() &&
                                    taint.origin != OriginTaint.EXTERNAL_UNTRUSTED
                                if (batchable) {
                                    val clusterKey = "${rs.getString("primary_pack_id")}|${rs.getString("record_type")}|${rs.getString("currency_code")}|$bKey"
                                    batchClusters.getOrPut(clusterKey) { mutableListOf() }.add(pid to rs.getLong("exposure_minor"))
                                } else {
                                    routineSingles.add(pid)
                                }
                            }
                        }
                    }
                }
            }

            val chunks = mutableListOf<List<UUID>>()
            for ((_, items) in batchClusters) {
                val sorted = items.sortedByDescending { it.second }.map { it.first }
                if (sorted.size == 1) {
                    routineSingles.add(sorted.first())
                } else {
                    chunks.addAll(sorted.chunked(uiChunkSize))
                }
            }

            val includedUnverified = unverifiedCandidateIds.take(maxUnverified)
            val deferredUnverified = (unverifiedCandidateIds.size - includedUnverified.size).coerceAtLeast(0)

            return DigestBatchPlan(
                entityId = entityId,
                seatId = seatId,
                scheduledSlotKst = slotLabel,
                immediateP0Cards = p0,
                immediateP1Cards = p1,
                routineBatchChunks = chunks,
                routineSingleCards = routineSingles,
                unverifiedCandidatesIncluded = includedUnverified,
                unverifiedCandidatesDeferred = deferredUnverified,
                batchUiChunkSize = uiChunkSize,
            )
        }
    }

    fun recordIgnoredCardsAggregate(
        entityId: EntityId,
        dateKst: LocalDate,
        moduleId: String,
        urgencyTier: UrgencyTier,
        cardType: CardPattern,
        ignoredCount: Int,
        createdCount: Int = ignoredCount,
    ) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                incrementAggregateCardLoadInTx(
                    conn = conn,
                    entityId = entityId,
                    dateKst = dateKst,
                    moduleId = moduleId,
                    urgencyTier = urgencyTier,
                    cardType = cardType,
                    createdDelta = createdCount,
                    ignoredDelta = ignoredCount,
                )
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    // =========================================================================
    // Internal helpers
    // =========================================================================

    private fun blockDecision(errorCode: String, templateCode: String, reasonCode: String): LaneRouteDecision {
        val denial = CardRenderSanitizer.renderHardBlockDenial(templateCode, UUID.randomUUID().toString())
        return LaneRouteDecision(
            lane = ApprovalLane.BLOCK,
            cardPattern = null,
            urgencyTier = UrgencyTier.CASH_BLOCKING,
            blockErrorCode = errorCode,
            staticDenialCard = denial,
            reasonCode = reasonCode,
        )
    }

    private fun isActorOrSponsorSeatActive(conn: Connection, entityId: EntityId, actor: ActorRef): Boolean {
        val targetSeat = when (actor.actorKind) {
            ActorKind.HUMAN -> actor.seatId ?: return false
            ActorKind.AGENT -> {
                val aid = actor.agentId ?: return false
                val agentRow = conn.prepareStatement(
                    "SELECT status, sponsor_seat_id FROM public.t1_agent_identity WHERE entity_id = ? AND agent_id = ? AND valid_to_seq IS NULL ORDER BY valid_from_seq DESC LIMIT 1",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, aid)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) to rs.getString(2) else null }
                } ?: return false
                if (agentRow.first != "ACTIVE") return false
                agentRow.second
            }
            else -> return true
        }
        return conn.prepareStatement(
            "SELECT status FROM public.t1_org_seat WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL ORDER BY valid_from_seq DESC LIMIT 1",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, targetSeat)
            ps.executeQuery().use { rs -> rs.next() && rs.getString(1) == "ACTIVE" }
        }
    }

    private data class RouterEntRow(
        val activationState: String,
        val evalPassed: Boolean,
        val evalRung: String,
        val autonomyPolicyClass: String,
        val graduatedActionSpecs: Set<String>,
        val ownerSeatId: String,
    )

    private fun loadEntitlementForRouter(conn: Connection, entityId: EntityId, moduleId: String): RouterEntRow? =
        conn.prepareStatement(
            """
            SELECT activation_state, eval_passed, eval_rung, autonomy_policy_class, graduated_action_specs, owner_seat_id
            FROM public.entitlement_module
            WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, moduleId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) return null
                @Suppress("UNCHECKED_CAST")
                val grads = (rs.getArray("graduated_action_specs").array as Array<String>).toSet()
                RouterEntRow(
                    activationState = rs.getString("activation_state"),
                    evalPassed = rs.getBoolean("eval_passed"),
                    evalRung = rs.getString("eval_rung"),
                    autonomyPolicyClass = rs.getString("autonomy_policy_class"),
                    graduatedActionSpecs = grads,
                    ownerSeatId = rs.getString("owner_seat_id"),
                )
            }
        }

    private fun isMirrorStale(conn: Connection, entityId: EntityId, domain: String, nowUtc: Instant): Boolean =
        conn.prepareStatement(
            "SELECT synced_through_ts, max_staleness_seconds FROM public.mirror_sync_watermark WHERE entity_id = ? AND subledger_domain = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, domain)
            ps.executeQuery().use { rs ->
                if (!rs.next()) return true
                val synced = rs.getTimestamp("synced_through_ts").toInstant()
                val maxSec = rs.getInt("max_staleness_seconds").toLong()
                Duration.between(synced, nowUtc).seconds > maxSec
            }
        }

    private fun isLane5bUnlockedC4(conn: Connection, entityId: EntityId, moduleId: String): Boolean =
        conn.prepareStatement(
            """
            SELECT rollout_week, exact_undo_replay_passed, cfo_unlock_act_id, lane_5b_enabled
            FROM approval_desk.lane_5b_rollout_gate
            WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, moduleId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) return false
                rs.getBoolean("lane_5b_enabled") &&
                    rs.getInt("rollout_week") >= 5 &&
                    rs.getBoolean("exact_undo_replay_passed") &&
                    rs.getObject("cfo_unlock_act_id") != null
            }
        }

    private fun computeWindowStartUtc(windowKind: String, nowUtc: Instant): Instant = when (windowKind) {
        "SLIDING_24H" -> nowUtc.minus(Duration.ofHours(24))
        "SLIDING_7D" -> nowUtc.minus(Duration.ofDays(7))
        "SLIDING_30D" -> nowUtc.minus(Duration.ofDays(30))
        "CALENDAR_MONTH" -> nowUtc.atZone(KST).toLocalDate().withDayOfMonth(1).atStartOfDay(KST).toInstant()
        "FISCAL_YEAR" -> nowUtc.atZone(KST).toLocalDate().withDayOfYear(1).atStartOfDay(KST).toInstant()
        "ANNIVERSARY" -> nowUtc.minus(Duration.ofDays(365))
        "LIFETIME" -> Instant.EPOCH
        else -> Instant.EPOCH
    }

    private fun isWithinQuotaPolicy(
        conn: Connection,
        entityId: EntityId,
        namespace: String,
        scopeKey: String,
        unitCode: String,
        amountMinor: Long,
        nowUtc: Instant,
    ): Boolean {
        val policy = conn.prepareStatement(
            """
            SELECT window_kind, limit_minor, valid_to_utc
            FROM public.quota_policy
            WHERE entity_id = ? AND counter_namespace = ? AND scope_key = ?
              AND unit_code = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, namespace)
            ps.setString(3, scopeKey)
            ps.setString(4, unitCode)
            ps.executeQuery().use { rs ->
                if (!rs.next()) return true
                Triple(
                    rs.getString("window_kind"),
                    rs.getLong("limit_minor"),
                    rs.getTimestamp("valid_to_utc")?.toInstant(),
                )
            }
        }
        val (windowKind, limitMinor, validToUtc) = policy
        if (validToUtc != null && nowUtc.isAfter(validToUtc)) return false
        val windowStart = computeWindowStartUtc(windowKind, nowUtc)
        val consumed = conn.prepareStatement(
            """
            SELECT COALESCE(SUM(delta_minor), 0)
            FROM public.quota_ledger_entry
            WHERE entity_id = ? AND counter_namespace = ? AND scope_key = ?
              AND unit_code = ? AND entry_kind = 'CONSUME'
              AND recorded_at >= ? AND recorded_at <= ?
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, namespace)
            ps.setString(3, scopeKey)
            ps.setString(4, unitCode)
            ps.setTimestamp(5, Timestamp.from(windowStart))
            ps.setTimestamp(6, Timestamp.from(nowUtc))
            ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
        }
        return try {
            Math.addExact(consumed, amountMinor) <= limitMinor
        } catch (_: ArithmeticException) {
            false
        }
    }

    private fun findMatchingBlanketMandate(
        conn: Connection,
        entityId: EntityId,
        packId: String,
        moduleId: String,
        recordType: String,
        cashDirection: String,
        counterpartyId: String?,
        itemId: String?,
        amountMinor: Long,
        currencyCode: String,
        nowUtc: Instant,
    ): String? {
        if (counterpartyId.isNullOrBlank()) return null
        val candidates = mutableListOf<Map<String, Any?>>()
        conn.prepareStatement(
            """
            SELECT mandate_id, approved_party_ids, approved_item_ids, per_tx_cap_minor,
                   rolling_cap_minor, window_kind, valid_to_utc
            FROM public.b3a_blanket_mandate
            WHERE entity_id = ? AND pack_id = ? AND module_id = ? AND record_type = ?
              AND cash_direction = ? AND currency_code = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, packId)
            ps.setString(3, moduleId)
            ps.setString(4, recordType)
            ps.setString(5, cashDirection)
            ps.setString(6, currencyCode)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    @Suppress("UNCHECKED_CAST")
                    val parties = (rs.getArray("approved_party_ids").array as Array<String>).toSet()
                    val itemsArr = rs.getArray("approved_item_ids")
                    @Suppress("UNCHECKED_CAST")
                    val allowedItems = itemsArr?.let { (it.array as Array<String>).toSet() }
                    candidates.add(
                        mapOf(
                            "mandate_id" to rs.getString("mandate_id"),
                            "parties" to parties,
                            "allowed_items" to allowedItems,
                            "per_tx_cap_minor" to rs.getLong("per_tx_cap_minor"),
                            "rolling_cap_minor" to rs.getLong("rolling_cap_minor"),
                            "window_kind" to rs.getString("window_kind"),
                            "valid_to_utc" to rs.getTimestamp("valid_to_utc")?.toInstant(),
                        ),
                    )
                }
            }
        }
        for (cand in candidates) {
            val validTo = cand["valid_to_utc"] as? Instant
            if (validTo != null && nowUtc.isAfter(validTo)) continue
            val perTxCap = cand["per_tx_cap_minor"] as Long
            if (amountMinor > perTxCap) continue
            @Suppress("UNCHECKED_CAST")
            val parties = cand["parties"] as Set<String>
            if (counterpartyId !in parties) continue
            @Suppress("UNCHECKED_CAST")
            val allowedItems = cand["allowed_items"] as? Set<String>
            if (allowedItems != null) {
                // Fail closed on non-null empty approved_item_ids=[] (Spec 4A v5.2 m-04).
                if (allowedItems.isEmpty() || itemId == null || itemId !in allowedItems) continue
            }
            val mandateId = cand["mandate_id"] as String
            val rollingCap = cand["rolling_cap_minor"] as Long
            val windowStart = computeWindowStartUtc(cand["window_kind"] as String, nowUtc)
            val ledgerSpend = conn.prepareStatement(
                """
                SELECT COALESCE(SUM(functional_krw_minor), 0)
                FROM approval_desk.splitting_spend_ledger
                WHERE entity_id = ? AND record_type = ? AND counterparty_id = ANY(?)
                  AND recorded_at_utc >= ? AND recorded_at_utc <= ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, recordType)
                ps.setArray(3, conn.createArrayOf("text", parties.toTypedArray()))
                ps.setTimestamp(4, Timestamp.from(windowStart))
                ps.setTimestamp(5, Timestamp.from(nowUtc))
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            val quotaSpend = conn.prepareStatement(
                """
                SELECT COALESCE(SUM(delta_minor), 0)
                FROM public.quota_ledger_entry
                WHERE entity_id = ? AND counter_namespace = 'BLANKET_MANDATE' AND scope_key = ?
                  AND entry_kind = 'CONSUME' AND recorded_at >= ? AND recorded_at <= ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, mandateId)
                ps.setTimestamp(3, Timestamp.from(windowStart))
                ps.setTimestamp(4, Timestamp.from(nowUtc))
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            val priorRolling = maxOf(ledgerSpend, quotaSpend)
            val projected = try {
                Math.addExact(priorRolling, amountMinor)
            } catch (_: ArithmeticException) {
                continue
            }
            if (projected > rollingCap) continue
            if (!isWithinQuotaPolicy(conn, entityId, "BLANKET_MANDATE", mandateId, currencyCode, amountMinor, nowUtc)) continue
            return mandateId
        }
        return null
    }

    private fun loadExecutionPlanState(conn: Connection, entityId: EntityId, planId: UUID): Pair<String, String>? =
        conn.prepareStatement(
            "SELECT plan_tier, status FROM approval_desk.execution_plan WHERE entity_id = ? AND plan_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setObject(2, planId)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) to rs.getString(2) else null }
        }

    private fun verifyParentMandateContainment(
        conn: Connection,
        entityId: EntityId,
        parentMandateId: String,
        aggregateCapMinor: Long,
        currencyCode: String,
        planValidToUtc: Instant,
        allowedSteps: List<PlanAllowedStep>,
        nowUtc: Instant,
    ) {
        val parent = conn.prepareStatement(
            """
            SELECT pack_id, record_type, currency_code, per_tx_cap_minor, rolling_cap_minor,
                   approved_party_ids, valid_to_utc
            FROM public.b3a_blanket_mandate
            WHERE entity_id = ? AND mandate_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, parentMandateId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error("ERR_PLAN_5A_REQUIRES_5D_MANDATE", "Active parent mandate '$parentMandateId' not found")
                }
                @Suppress("UNCHECKED_CAST")
                val parties = (rs.getArray("approved_party_ids").array as Array<String>).toSet()
                mapOf(
                    "pack_id" to rs.getString("pack_id"),
                    "record_type" to rs.getString("record_type"),
                    "currency_code" to rs.getString("currency_code"),
                    "per_tx_cap_minor" to rs.getLong("per_tx_cap_minor"),
                    "rolling_cap_minor" to rs.getLong("rolling_cap_minor"),
                    "parties" to parties,
                    "valid_to_utc" to rs.getTimestamp("valid_to_utc")?.toInstant(),
                )
            }
        }
        val parentPackId = parent["pack_id"] as String
        val parentRecordType = parent["record_type"] as String
        val parentCcy = parent["currency_code"] as String
        val parentPerTx = parent["per_tx_cap_minor"] as Long
        val parentRolling = parent["rolling_cap_minor"] as Long
        @Suppress("UNCHECKED_CAST")
        val parentParties = parent["parties"] as Set<String>
        val parentValidTo = parent["valid_to_utc"] as? Instant

        if (parentValidTo != null && nowUtc.isAfter(parentValidTo)) {
            throw Layer0Error("ERR_CHILD_TRANCHE_EXCEEDS_PARENT", "Parent mandate '$parentMandateId' expired at $parentValidTo")
        }
        if (parentValidTo != null && planValidToUtc.isAfter(parentValidTo)) {
            throw Layer0Error(
                "ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
                "Child plan valid_to_utc ($planValidToUtc) exceeds parent mandate valid_to_utc ($parentValidTo)",
            )
        }
        if (currencyCode != parentCcy) {
            throw Layer0Error(
                "ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
                "Child plan currency '$currencyCode' mismatches parent mandate currency '$parentCcy'",
            )
        }
        for (step in allowedSteps) {
            if (step.packId != parentPackId || step.recordType != parentRecordType) {
                throw Layer0Error(
                    "ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
                    "Step (${step.packId}/${step.recordType}) does not match parent mandate ($parentPackId/$parentRecordType)",
                )
            }
            if (step.perStepCapMinor > parentPerTx) {
                throw Layer0Error("ERR_CHILD_TRANCHE_EXCEEDS_PARENT", "Step cap ${step.perStepCapMinor} > parent per_tx_cap $parentPerTx")
            }
            if (step.allowedPartyIds.isEmpty() || !parentParties.containsAll(step.allowedPartyIds)) {
                throw Layer0Error("ERR_CHILD_TRANCHE_EXCEEDS_PARENT", "Plan parties ${step.allowedPartyIds} not subset of parent $parentParties")
            }
        }
        val activeSiblingSum = conn.prepareStatement(
            "SELECT COALESCE(SUM(aggregate_cap_minor), 0) FROM approval_desk.execution_plan WHERE entity_id = ? AND parent_mandate_id = ? AND status = 'ACTIVE_COMMITTED'",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, parentMandateId)
            ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
        }
        val combinedCap = try {
            Math.addExact(activeSiblingSum, aggregateCapMinor)
        } catch (_: ArithmeticException) {
            throw Layer0Error("ERR_CHILD_TRANCHE_EXCEEDS_PARENT", "Active child plans sum overflow against parent mandate")
        }
        if (combinedCap > parentRolling) {
            throw Layer0Error(
                "ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
                "Active child plans ($activeSiblingSum + $aggregateCapMinor) exceed parent mandate rolling cap $parentRolling",
            )
        }
    }

    private data class LockedProposal(
        val proposalId: UUID,
        val primaryPackId: String,
        val recordType: String,
        val recordId: UUID?,
        val expectedVersion: Int?,
        val expectedHeadEventId: UUID?,
        val proposerPersonTokenId: String?,
        val proposerPrincipalKeyId: String?,
        val bundlePayloadJson: String,
        val proposalContentSha256: String,
        val taintEnvelopeJson: String,
        val uiLaneLabel: String,
        val urgencyTier: String,
        val moduleId: String?,
        val exposureMinor: Long,
        val currencyCode: String,
        val requires2fa: Boolean,
        val isBindingExternalContract: Boolean,
        val isSpotOverride: Boolean,
        val isUnwindCard: Boolean,
        val hasC05Conflict: Boolean,
        val requiredHighRiskAcks: List<String>,
        val status: String,
    )

    private fun loadProposalForUpdate(conn: Connection, entityId: EntityId, proposalId: UUID): LockedProposal =
        conn.prepareStatement(
            """
            SELECT proposal_id, primary_pack_id, record_type, record_id,
                   expected_version, expected_head_event_id,
                   proposer_person_token_id, proposer_principal_key_id,
                   bundle_payload_json::text, proposal_content_sha256, taint_envelope_json::text,
                   ui_lane_label, urgency_tier, module_id, exposure_minor, currency_code,
                   requires_2fa, is_binding_external_contract, is_spot_override, is_unwind_card,
                   has_c05_conflict, required_high_risk_acks, status
            FROM public.staged_proposal
            WHERE entity_id = ? AND proposal_id = ?
            FOR UPDATE
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setObject(2, proposalId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) throw Layer0Error("ERR_PROPOSAL_NOT_FOUND", "Unknown staged_proposal $proposalId")
                @Suppress("UNCHECKED_CAST")
                val acks = (rs.getArray("required_high_risk_acks").array as Array<String>).toList()
                LockedProposal(
                    proposalId = proposalId,
                    primaryPackId = rs.getString("primary_pack_id"),
                    recordType = rs.getString("record_type"),
                    recordId = rs.getObject("record_id") as? UUID,
                    expectedVersion = (rs.getObject("expected_version") as? Number)?.toInt(),
                    expectedHeadEventId = rs.getObject("expected_head_event_id") as? UUID,
                    proposerPersonTokenId = rs.getString("proposer_person_token_id"),
                    proposerPrincipalKeyId = rs.getString("proposer_principal_key_id"),
                    bundlePayloadJson = rs.getString("bundle_payload_json"),
                    proposalContentSha256 = rs.getString("proposal_content_sha256"),
                    taintEnvelopeJson = rs.getString("taint_envelope_json"),
                    uiLaneLabel = rs.getString("ui_lane_label"),
                    urgencyTier = rs.getString("urgency_tier"),
                    moduleId = rs.getString("module_id"),
                    exposureMinor = rs.getLong("exposure_minor"),
                    currencyCode = rs.getString("currency_code"),
                    requires2fa = rs.getBoolean("requires_2fa"),
                    isBindingExternalContract = rs.getBoolean("is_binding_external_contract"),
                    isSpotOverride = rs.getBoolean("is_spot_override"),
                    isUnwindCard = rs.getBoolean("is_unwind_card"),
                    hasC05Conflict = rs.getBoolean("has_c05_conflict"),
                    requiredHighRiskAcks = acks,
                    status = rs.getString("status"),
                )
            }
        }

    private fun verifyEntitlementAndAuthorityMatrixInTx(
        conn: Connection,
        entityId: EntityId,
        moduleId: String?,
        packId: String,
        recordType: String,
        currencyCode: String,
        exposureMinor: Long,
        actor: ActorRef,
        seatInfo: T3AtomicHelper.VerifiedSeatInfo,
        effNow: Instant,
    ) {
        if (!moduleId.isNullOrBlank()) {
            val ent = loadEntitlementForRouter(conn, entityId, moduleId)
            if (ent == null || ent.activationState != "LIVE" || !ent.evalPassed) {
                throw Layer0Error(
                    "ERR_MODULE_NOT_LIVE",
                    "Module '$moduleId' is not LIVE with eval_passed=true (state=${ent?.activationState}, evalPassed=${ent?.evalPassed})",
                )
            }
        }
        if (packId == "sys.core" || recordType.startsWith("sys.")) {
            val isCfo = actor.seatId == "SEAT_CFO" ||
                seatInfo.seatCode.equals("CFO", ignoreCase = true) ||
                seatInfo.roleTags.any { it.equals("CFO", ignoreCase = true) }
            if (!isCfo) {
                throw Layer0Error(
                    "ERR_EXCEEDS_AUTHORITY_CAP",
                    "System operation '$packId/$recordType' requires active CFO seat authority",
                )
            }
            return
        }
        val seatId = actor.seatId
            ?: throw Layer0Error("ERR_EXCEEDS_AUTHORITY_CAP", "Missing seat_id for authority matrix check")
        val caps = conn.prepareStatement(
            """
            SELECT max_amount_minor, max_24h_amount_minor
            FROM public.b3a_authority_matrix
            WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ?
              AND currency_code = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, seatId)
            ps.setString(3, packId)
            ps.setString(4, recordType)
            ps.setString(5, currencyCode)
            ps.executeQuery().use { rs ->
                if (!rs.next()) null else rs.getLong("max_amount_minor") to rs.getLong("max_24h_amount_minor")
            }
        } ?: throw Layer0Error(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            "Seat '$seatId' has no active b3a_authority_matrix entry for ($packId, $recordType, $currencyCode)",
        )
        val (maxSingle, max24h) = caps
        if (exposureMinor > maxSingle) {
            throw Layer0Error(
                "ERR_EXCEEDS_AUTHORITY_CAP",
                "Exposure $exposureMinor exceeds single-tx authority cap $maxSingle for seat '$seatId'",
            )
        }
        val since24h = effNow.minus(Duration.ofHours(24))
        val prior24h = conn.prepareStatement(
            """
            SELECT COALESCE(SUM(sp.exposure_minor), 0)
            FROM t3.sealed_act sa
            JOIN public.staged_proposal sp
              ON sp.entity_id = sa.entity_id AND sp.proposal_id = sa.staged_proposal_id
            WHERE sa.entity_id = ?
              AND sa.outcome = 'COMMITTED'
              AND sa.actor_ref_json->>'seat_id' = ?
              AND sp.primary_pack_id = ?
              AND sp.record_type = ?
              AND sp.currency_code = ?
              AND sa.recorded_at_utc >= ?
              AND sa.recorded_at_utc <= ?
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, seatId)
            ps.setString(3, packId)
            ps.setString(4, recordType)
            ps.setString(5, currencyCode)
            ps.setTimestamp(6, Timestamp.from(since24h))
            ps.setTimestamp(7, Timestamp.from(effNow))
            ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
        }
        val total24h = try {
            Math.addExact(prior24h, exposureMinor)
        } catch (_: ArithmeticException) {
            throw Layer0Error("ERR_EXCEEDS_AUTHORITY_CAP", "24h cumulative exposure overflow for seat '$seatId'")
        }
        if (total24h > max24h) {
            throw Layer0Error(
                "ERR_EXCEEDS_AUTHORITY_CAP",
                "24h cumulative exposure $total24h exceeds max_24h_amount_minor $max24h for seat '$seatId'",
            )
        }
    }

    private fun checkCasDriftAndInvalidateInTx(
        conn: Connection,
        head: LockedChainHead,
        entityId: EntityId,
        sp: LockedProposal,
        actor: ActorRef,
        effNow: Instant,
    ): Boolean {
        val recId = sp.recordId ?: return false
        if (sp.expectedVersion == null && sp.expectedHeadEventId == null) return false

        var curVersion = 0
        var curHeadEventId: UUID? = null
        conn.prepareStatement(
            """
            SELECT version_no, head_event_id
            FROM public.record_head
            WHERE entity_id = ? AND record_type = ? AND record_id = ?
            FOR UPDATE
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, sp.recordType)
            ps.setObject(3, recId)
            ps.executeQuery().use { rs ->
                if (rs.next()) {
                    curVersion = rs.getInt("version_no")
                    curHeadEventId = rs.getObject("head_event_id") as? UUID
                }
            }
        }

        val drifted = (sp.expectedVersion != null && curVersion != sp.expectedVersion) ||
            (sp.expectedHeadEventId != null && curHeadEventId != sp.expectedHeadEventId)
        if (!drifted) return false

        val casPayloadSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "proposal_id" to sp.proposalId.toString(),
                    "record_type" to sp.recordType,
                    "record_id" to recId.toString(),
                    "expected_version" to sp.expectedVersion,
                    "actual_version" to curVersion,
                    "expected_head_event_id" to sp.expectedHeadEventId?.toString(),
                    "actual_head_event_id" to curHeadEventId?.toString(),
                ),
            ),
        )
        T3AtomicHelper.insertSealedAct(
            conn = conn,
            head = head,
            bundleSha256 = sp.proposalContentSha256,
            actKind = "SIGN:CAS_INVALIDATED",
            outcome = "DENIED_CAS_RECORD_HEAD_MUTATED",
            uiLaneLabel = sp.uiLaneLabel,
            committedIds = emptyList(),
            stagedProposalId = sp.proposalId,
            actor = actor,
            actPayloadSha256 = casPayloadSha,
            effNow = effNow,
            bumpRecordedSeq = false,
        )
        PiiVault.scrubStagedFieldKeysInTx(conn, entityId, sp.proposalId)
        conn.prepareStatement(
            "UPDATE public.staged_proposal SET status = 'SUPERSEDED_INVALIDATED', updated_at_utc = ? WHERE entity_id = ? AND proposal_id = ?",
        ).use { ps ->
            ps.setTimestamp(1, Timestamp.from(effNow))
            ps.setString(2, entityId.value)
            ps.setObject(3, sp.proposalId)
            ps.executeUpdate()
        }
        return true
    }

    private fun sumPositiveCurrencyExposure(legs: List<LedgerLegInput>): Long {
        var sum = 0L
        for (leg in legs) {
            if (leg.resourceClass == "CURRENCY" && leg.functionalAmount > 0L) {
                sum = try {
                    Math.addExact(sum, leg.functionalAmount)
                } catch (_: ArithmeticException) {
                    throw Layer0Error("ERR_EXCEEDS_AUTHORITY_CAP", "Ledger leg exposure sum overflow")
                }
            }
        }
        return sum
    }

    private fun extractAuthoritativeCounterparties(
        rootNode: com.fasterxml.jackson.databind.JsonNode?,
        legs: List<LedgerLegInput>,
        callerCounterpartyId: String?,
        extraPayload: Map<String, Any?>? = null,
    ): Set<String> {
        val out = LinkedHashSet<String>()
        fun addIfPresent(raw: String?) {
            val cleaned = raw?.let { java.text.Normalizer.normalize(it, java.text.Normalizer.Form.NFC) }
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
            if (cleaned != null) out.add(cleaned)
        }
        addIfPresent(callerCounterpartyId)
        val cpKeys = listOf("counterparty_id", "vendor_code", "cp", "party_id", "buyer", "related_party_id")
        if (rootNode != null && rootNode.isObject) {
            val payloadNode = rootNode.get("payload")
            for (k in cpKeys) {
                if (payloadNode != null && payloadNode.isObject) {
                    val v = payloadNode.get(k)
                    if (v != null && v.isTextual) addIfPresent(v.asText())
                }
                val topV = rootNode.get(k)
                if (topV != null && topV.isTextual) addIfPresent(topV.asText())
            }
        }
        if (extraPayload != null) {
            for (k in cpKeys) {
                val v = extraPayload[k]
                if (v is String) addIfPresent(v)
            }
        }
        for (leg in legs) {
            addIfPresent(leg.partyId)
        }
        return out
    }

    private fun assertComm398QuorumApprovedInTx(
        conn: Connection,
        entityId: EntityId,
        proposalId: UUID,
        counterpartyId: String,
    ) {
        val approved = conn.prepareStatement(
            """
            SELECT 1
            FROM approval_desk.board_398_resolution
            WHERE entity_id = ? AND proposal_id = ? AND counterparty_id = ?
              AND status = 'APPROVED_QUORUM_MET'
            LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setObject(2, proposalId)
            ps.setString(3, counterpartyId)
            ps.executeQuery().use { rs -> rs.next() }
        }
        if (!approved) {
            throw Layer0Error(
                "ERR_COMM398_QUORUM_UNMET",
                "Commercial Act Art. 398 requires APPROVED_QUORUM_MET board resolution for proposal=$proposalId counterparty=$counterpartyId",
            )
        }
    }

    private fun isParentSeatInOrgGraph(
        conn: Connection,
        entityId: EntityId,
        childSeatId: String,
        candidateParentSeatId: String,
    ): Boolean {
        val visited = hashSetOf<String>()
        val queue = ArrayDeque<Pair<String, Int>>()
        queue.add(childSeatId to 0)
        visited.add(childSeatId)
        while (queue.isNotEmpty()) {
            val (curSeat, depth) = queue.removeFirst()
            if (depth >= 8) continue
            val edgesJson = conn.prepareStatement(
                """
                SELECT parent_edges_json::text
                FROM public.t1_org_seat
                WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, curSeat)
                ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else null }
            } ?: continue
            val arr = runCatching { CanonicalJson.mapper.readTree(edgesJson) }.getOrNull() ?: continue
            if (!arr.isArray) continue
            for (elem in arr) {
                val parentId = when {
                    elem.isTextual -> elem.asText()
                    elem.isObject -> elem.get("parent_seat_id")?.asText() ?: elem.get("seat_id")?.asText()
                    else -> null
                }?.trim()?.takeIf { it.isNotEmpty() } ?: continue
                if (parentId == candidateParentSeatId) return true
                if (visited.add(parentId)) {
                    queue.add(parentId to (depth + 1))
                }
            }
        }
        return false
    }

    private fun purgeMemoryDocsIfPresentInTx(
        conn: Connection,
        entityId: EntityId,
        eventIds: List<UUID>,
        cardIds: List<String> = emptyList(),
    ): Int {
        if (eventIds.isEmpty() && cardIds.isEmpty()) return 0
        val regClass = conn.prepareStatement("SELECT to_regclass('brain.memory_docs')::text").use { ps ->
            ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else null }
        }
        if (regClass == null) return 0
        val uuidArr = conn.createArrayOf("uuid", eventIds.toTypedArray())
        val cardArr = conn.createArrayOf("text", cardIds.toTypedArray())
        val revokedDocIds = mutableListOf<UUID>()
        conn.prepareStatement(
            """
            UPDATE brain.memory_docs
            SET doc_status = 'REVOKED', ai_discoverable = FALSE
            WHERE entity_id = ?
              AND doc_status <> 'REVOKED'
              AND (
                  source_event_id = ANY(?)
                  OR cited_event_ids && ?
                  OR source_card_id = ANY(?)
              )
            RETURNING doc_id
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setArray(2, uuidArr)
            ps.setArray(3, uuidArr)
            ps.setArray(4, cardArr)
            ps.executeQuery().use { rs ->
                while (rs.next()) revokedDocIds.add(rs.getObject(1) as UUID)
            }
        }
        if (revokedDocIds.isNotEmpty()) {
            val embReg = conn.prepareStatement("SELECT to_regclass('brain.memory_embeddings')::text").use { ps ->
                ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else null }
            }
            if (embReg != null) {
                conn.prepareStatement(
                    "DELETE FROM brain.memory_embeddings WHERE entity_id = ? AND doc_id = ANY(?)",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setArray(2, conn.createArrayOf("uuid", revokedDocIds.toTypedArray()))
                    ps.executeUpdate()
                }
            }
        }
        return revokedDocIds.size
    }

    private fun parseTaintEnvelope(json: String): TaintEnvelope {
        val node = CanonicalJson.mapper.readTree(json)
        val origin = OriginTaint.valueOf(node.get("origin")?.asText() ?: OriginTaint.INTERNAL_TRUSTED.name)
        val verified = node.get("verified")?.asBoolean() ?: false
        val fences = node.get("fence_tags")?.map { it.asText() } ?: emptyList()
        val overlays = node.get("overlay_ids")?.map { it.asText() } ?: emptyList()
        val cw = node.get("crosswalk_state")?.asInt() ?: 1
        return TaintEnvelope(origin, verified, fences, overlays, cw)
    }

    private fun parseStagedLegs(node: com.fasterxml.jackson.databind.JsonNode?): List<LedgerLegInput> {
        if (node == null || !node.isArray) return emptyList()
        return node.map { l ->
            LedgerLegInput(
                bookId = l.get("book_id")?.asText() ?: "STATUTORY",
                compartmentId = l.get("compartment_id")?.asText() ?: "DEFAULT",
                resourceClass = l.get("resource_class")?.asText() ?: "CURRENCY",
                itemId = l.get("item_id")?.asText() ?: "",
                lotId = l.get("lot_id")?.asText() ?: "",
                accountOrBinId = l.get("account_or_bin_id").asText(),
                stockStatus = l.get("stock_status")?.asText() ?: "N_A",
                amount = MinorAmount(
                    amountMinor = l.get("txn_amount").asLong(),
                    unitCode = l.get("unit_code")?.asText() ?: "KRW",
                    unitScale = (l.get("unit_scale")?.asInt() ?: 0).toShort(),
                ),
                functionalCurrency = l.get("functional_currency")?.asText() ?: "KRW",
                functionalAmount = l.get("functional_amount").asLong(),
                partyId = l.get("party_id")?.takeIf { !it.isNull }?.asText(),
            )
        }
    }

    private fun parsePlanSteps(json: String): List<PlanAllowedStep> {
        val arr = CanonicalJson.mapper.readTree(json)
        return arr.map { s ->
            PlanAllowedStep(
                packId = s.get("pack_id").asText(),
                recordType = s.get("record_type").asText(),
                masterContractId = s.get("master_contract_id")?.takeIf { !it.isNull }?.asText(),
                allowedPartyIds = s.get("allowed_party_ids").map { it.asText() },
                perStepCapMinor = s.get("per_step_cap_minor").asLong(),
                maxUnitPriceDriftBps = s.get("max_unit_price_drift_bps").asInt(),
                isBindingExternalContract = s.get("is_binding_external_contract")?.asBoolean() ?: false,
                isSubcontractArt3 = s.get("is_subcontract_art3")?.asBoolean() ?: false,
            )
        }
    }

    private fun loadEventLegs(conn: Connection, entityId: EntityId, eventIds: List<UUID>): List<LedgerLegInput> {
        val out = mutableListOf<LedgerLegInput>()
        conn.prepareStatement(
            """
            SELECT book_id, compartment_id, resource_class, item_id, lot_id, account_or_bin_id,
                   stock_status, unit_code, unit_scale, functional_currency, txn_amount,
                   functional_amount, party_id, is_cash_leg
            FROM public.ledger_leg
            WHERE entity_id = ? AND event_id = ANY(?)
            ORDER BY leg_id ASC
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setArray(2, conn.createArrayOf("uuid", eventIds.toTypedArray()))
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out.add(
                        LedgerLegInput(
                            bookId = rs.getString("book_id"),
                            compartmentId = rs.getString("compartment_id"),
                            resourceClass = rs.getString("resource_class"),
                            itemId = rs.getString("item_id"),
                            lotId = rs.getString("lot_id"),
                            accountOrBinId = rs.getString("account_or_bin_id"),
                            stockStatus = rs.getString("stock_status"),
                            amount = MinorAmount(rs.getLong("txn_amount"), rs.getString("unit_code"), rs.getShort("unit_scale")),
                            functionalCurrency = rs.getString("functional_currency"),
                            functionalAmount = rs.getLong("functional_amount"),
                            partyId = rs.getString("party_id"),
                            isCashLeg = rs.getBoolean("is_cash_leg"),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun recordObjectInterventionInTx(
        conn: Connection,
        entityId: EntityId,
        moduleId: String,
        recordType: String,
        eventId: UUID,
        attributedPeriod: PeriodId,
        interventionTag: String,
        rationaleCode: String?,
        wonDeltaMinor: Long,
        currencyCode: String,
        verifiedAcks: List<String>,
        authorityActId: UUID,
        recordedAtUtc: Instant,
    ) {
        conn.prepareStatement(
            """
            INSERT INTO approval_desk.object_intervention_log (
                log_id, entity_id, module_id, record_type, event_id, attributed_period,
                intervention_tag, rationale_code, won_delta_minor, currency_code,
                high_risk_acks_verified, authority_act_id, recorded_at_utc
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId.value)
            ps.setString(3, moduleId)
            ps.setString(4, recordType)
            ps.setObject(5, eventId)
            ps.setString(6, attributedPeriod.value)
            ps.setString(7, interventionTag)
            ps.setString(8, rationaleCode)
            ps.setLong(9, wonDeltaMinor)
            ps.setString(10, currencyCode)
            ps.setArray(11, conn.createArrayOf("text", verifiedAcks.toTypedArray()))
            ps.setObject(12, authorityActId)
            ps.setTimestamp(13, Timestamp.from(recordedAtUtc))
            ps.executeUpdate()
        }
    }

    private fun incrementAggregateCardLoadInTx(
        conn: Connection,
        entityId: EntityId,
        dateKst: LocalDate,
        moduleId: String,
        urgencyTier: UrgencyTier,
        cardType: CardPattern,
        createdDelta: Int = 0,
        clearedDelta: Int = 0,
        ignoredDelta: Int = 0,
        batchedItemsDelta: Int = 0,
        batchSigsDelta: Int = 0,
    ) {
        conn.prepareStatement(
            """
            INSERT INTO approval_desk.aggregate_card_load_daily (
                entity_id, date_kst, module_id, urgency_tier, card_type,
                cards_created, cards_cleared, ignored_card_count, batched_item_count, batch_signature_count
            ) VALUES (?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT (entity_id, date_kst, module_id, urgency_tier, card_type) DO UPDATE SET
                cards_created = aggregate_card_load_daily.cards_created + EXCLUDED.cards_created,
                cards_cleared = aggregate_card_load_daily.cards_cleared + EXCLUDED.cards_cleared,
                ignored_card_count = aggregate_card_load_daily.ignored_card_count + EXCLUDED.ignored_card_count,
                batched_item_count = aggregate_card_load_daily.batched_item_count + EXCLUDED.batched_item_count,
                batch_signature_count = aggregate_card_load_daily.batch_signature_count + EXCLUDED.batch_signature_count,
                updated_at_utc = now()
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setObject(2, dateKst)
            ps.setString(3, moduleId)
            ps.setString(4, urgencyTier.name)
            ps.setString(5, cardType.sanitizerType)
            ps.setInt(6, createdDelta)
            ps.setInt(7, clearedDelta)
            ps.setInt(8, ignoredDelta)
            ps.setInt(9, batchedItemsDelta)
            ps.setInt(10, batchSigsDelta)
            ps.executeUpdate()
        }
    }
}
