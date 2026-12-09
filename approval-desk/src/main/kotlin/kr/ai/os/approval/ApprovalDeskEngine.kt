package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.BatchItemDecision
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Card5tDisputeCommand
import kr.ai.os.core.CardRenderSanitizer
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MemoryDeskPort
import kr.ai.os.core.MemoryDeskPortLoader
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.ModuleTxExecutor
import kr.ai.os.core.ModuleUnwindPurgeHook
import kr.ai.os.core.OriginSurface
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PrecedentCommitCommand
import kr.ai.os.core.SettlementAllocInput
import kr.ai.os.core.SignBatchResult
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.core.VerifiedSeatInfo
import kr.ai.os.core.WriteGate
import java.math.BigInteger
import java.sql.Connection
import java.sql.Timestamp
import java.time.Clock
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
    val functionalKrwAmount: Long? = null,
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
    val functionalKrwAmount: Long? = null,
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
    val memoryPurgeHook: ModuleUnwindPurgeHook? = null,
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
 * - 5A-5D Lane Router (with closed UntaintedPayload allow-list, shadow-year 5A simulation, C4 Lane 5B gate, A-04 gate, WR-01 lock, FB-1.3 splitting).
 * - All 5 canonical card patterns (Standard, atomic single-TX sign_batch C5 15/25, Plan-First, Options-First, Card 5U/5O/5T).
 * - C2 09:00/15:00 KST digest batcher & P0/P1/P2 priority isolation.
 * - C1 90d/180d WR-01+B-07 team preferences routed strictly through `MemoryDeskPort` SPI.
 */
class ApprovalDeskEngine(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate,
    private val authService: T1AuthAndRecoveryService,
    private val memoryPort: MemoryDeskPort? = null,
    private val authorityClock: Clock? = null,
) {
    private fun requireMemoryPort(): MemoryDeskPort = memoryPort ?: MemoryDeskPortLoader.load()

    private fun authoritativeClockNow(conn: Connection): Instant =
        authorityClock?.instant() ?: conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
            ps.executeQuery().use { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
        }

    private fun authoritativeClockNow(exec: ModuleTxExecutor): Instant =
        authorityClock?.instant() ?: exec.queryReadOnly("SELECT clock_timestamp()", binder = {}) { rs ->
            rs.next(); rs.getTimestamp(1).toInstant()
        }

    companion object {
        const val C5_UI_DEFAULT_BATCH_SIZE = 15
        const val C5_HARD_CORE_BATCH_CAP = 25
        const val C5_MIN_BATCH_SIZE = 5
        const val C2_DEFAULT_MAX_UNVERIFIED_PER_DIGEST = 3
        const val D4_02_STATUTORY_DEADLINE_BUSINESS_DAYS = 5
        const val PAPER_ORIGINAL_BANNER_KO = "원본 서류 별도 보관 필요 (전자문서법 §5(2))"
        private const val WILDCARD_POLICY_KEY = "__ANY__"
        private val KST = ZoneId.of("Asia/Seoul")
        private val ADMIN_SEAT_IDS = setOf("SEAT_CFO", "SEAT_CEO", "SEAT_CISO")
        private val ADMIN_SEAT_CODES = setOf("CFO", "CEO", "CISO")
        private val ALLOWED_BT03_REVIEW_KINDS = setOf(
            "ERP_DIFF_REVIEW",
            "SYNTHETIC_SAMPLE_REVIEW",
            "CLOSE_DIFF_REVIEW",
        )
        // G3-B07: Dedicated-endpoint system record types MUST NEVER commit via generic Card 1 / Card 2 / Card 4!
        private val DEDICATED_ENDPOINT_SYSTEM_RECORD_TYPES = setOf(
            "sys.execution_plan",
            "sys.r2d_unwind",
            "sys.truth_conflict_5t",
            "sys.policy_epoch",
            "sys.a04_graduation",
            "sys.sovereign_recovery",
            "sys.options_decision",
            "sys.a04_auto_fallback",
        )
        private val ALLOWED_CFO_SYSTEM_RECORD_TYPES = setOf(
            "sys.c4_lane5b_unlock",
        )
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

        fun buildPlanFirstWysiwysDoc(
            entityId: EntityId,
            planId: UUID,
            planTier: PlanTier,
            aggregateCapMinor: Long,
            currencyCode: String = "KRW",
            minorUnitScale: Short = 0,
            parentMandateId: String? = null,
            validFromUtc: Instant? = null,
            validToUtc: Instant? = null,
            allowedSteps: List<PlanAllowedStep> = emptyList(),
        ): String = CanonicalJson.serialize(
            linkedMapOf<String, Any?>(
                "schema" to "SignerSawCanonicalDoc_V1",
                "kind" to "CARD_3_PLAN_FIRST",
                "entity_id" to entityId.value,
                "plan_id" to planId.toString(),
                "plan_tier" to planTier.name,
                "parent_mandate_id" to parentMandateId,
                "aggregate_cap_minor" to aggregateCapMinor,
                "currency_code" to currencyCode,
                "minor_unit_scale" to minorUnitScale.toInt(),
                "valid_from_utc" to validFromUtc?.toString(),
                "valid_to_utc" to validToUtc?.toString(),
                "allowed_steps" to allowedSteps.map { it.toCanonicalMap() },
            ),
        )

        // G3-B08: Hash ALL 18 persisted LedgerLegInput fields so zero leg columns can be tampered post-signing!
        fun canonicalLegsSha256(legs: List<LedgerLegInput>): String = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                legs.map { l ->
                    linkedMapOf<String, Any?>(
                        "book_id" to l.bookId,
                        "compartment_id" to l.compartmentId,
                        "resource_class" to l.resourceClass,
                        "item_id" to l.itemId,
                        "lot_id" to l.lotId,
                        "account_or_bin_id" to l.accountOrBinId,
                        "stock_status" to l.stockStatus,
                        "unit_code" to l.amount.unitCode,
                        "unit_scale" to l.amount.unitScale.toInt(),
                        "txn_amount" to l.amount.amountMinor,
                        "functional_currency" to l.functionalCurrency,
                        "functional_amount" to l.functionalAmount,
                        "party_id" to l.partyId,
                        "order_or_project_id" to l.orderOrProjectId,
                        "org_unit_id" to l.orgUnitId,
                        "cost_center_id" to l.costCenterId,
                        "allow_negative_bin" to l.allowNegativeBin,
                        "is_external_custody" to l.isExternalCustody,
                        "is_cash_leg" to l.isCashLeg,
                        "anchor_ref_idx" to l.anchorRefIdx?.toInt(),
                    )
                },
            ),
        )

        fun buildOptionsFirstWysiwysDoc(
            entityId: EntityId,
            proposalId: UUID,
            proposalContentSha256: String,
            chosen: OptionCandidate,
            declined: List<OptionCandidate>,
            outcomeWatch: OutcomeWatchSpec,
            rationaleCode: String,
        ): String = CanonicalJson.serialize(
            linkedMapOf<String, Any?>(
                "schema" to "SignerSawCanonicalDoc_V1",
                "kind" to "CARD_4_OPTIONS_FIRST",
                "entity_id" to entityId.value,
                "proposal_id" to proposalId.toString(),
                "proposal_content_sha256" to proposalContentSha256,
                "chosen_option" to chosen.toCanonicalMap(),
                "chosen_payload_sha256" to CanonicalJson.sha256Tagged(CanonicalJson.serialize(chosen.payload)),
                "chosen_legs_sha256" to canonicalLegsSha256(chosen.legs),
                "declined_options" to declined.map { it.toCanonicalMap() },
                "outcome_watch" to outcomeWatch.toCanonicalMap(),
                "rationale_code" to rationaleCode,
            ),
        )

        fun buildR2dUnwindWysiwysDoc(
            entityId: EntityId,
            rootEventId: UUID,
            targetPostingPeriod: PeriodId,
            cardMode: String,
            reasonCode: String,
            vatAmendmentGround: VatAmendmentGround?,
            affectedEventIds: Collection<UUID>,
            targetBookPeriods: List<Map<String, String>> = emptyList(),
        ): String = CanonicalJson.serialize(
            linkedMapOf<String, Any?>(
                "schema" to "SignerSawCanonicalDoc_V1",
                "kind" to "CARD_5U_UNWIND",
                "entity_id" to entityId.value,
                "root_event_id" to rootEventId.toString(),
                "target_posting_period" to targetPostingPeriod.value,
                "target_book_periods" to targetBookPeriods,
                "card_mode" to cardMode,
                "reason_code" to reasonCode,
                "vat_amendment_ground" to vatAmendmentGround?.name,
                "affected_event_ids" to affectedEventIds.map { it.toString() }.sorted(),
            ),
        )

        // G3-M09: Explicit closed CMS/bank payout channel allowlist (eliminates broad substring "PAYMENT" false positives).
        private val CASH_PAYOUT_OUTBOX_CHANNELS = setOf(
            "CMS_BANK_FILE",
            "CMS_BANK_PAYOUT",
            "CMS_WIRE",
            "BANK_CMS",
            "BANK_KFTC",
            "BANK_WIRE",
            "BANK_TRANSFER",
            "BANK_PAYOUT",
            "TREASURY_WIRE",
            "TREASURY_CMS",
            "SWIFT_WIRE",
            "EFT_PAYOUT",
            "KFTC_CMS",
            "OPENBANKING_PAYOUT",
        )

        internal fun isCashPayoutOutboxChannel(targetChannel: String): Boolean =
            CanonicalJson.normalizeNfc(targetChannel).trim().uppercase() in CASH_PAYOUT_OUTBOX_CHANNELS

        fun buildComm398VoteWysiwysDoc(
            entityId: EntityId,
            resolutionId: UUID,
            proposalId: UUID,
            proposalContentSha256: String,
            counterpartyId: String,
            exposureMinor: Long,
            currencyCode: String,
            totalBoardDirectors: Int,
        ): String = CanonicalJson.serialize(
            linkedMapOf<String, Any?>(
                "schema" to "SignerSawCanonicalDoc_V1",
                "kind" to "COMM398_BOARD_VOTE",
                "entity_id" to entityId.value,
                "resolution_id" to resolutionId.toString(),
                "proposal_id" to proposalId.toString(),
                "proposal_content_sha256" to proposalContentSha256,
                "counterparty_id" to counterpartyId,
                "exposure_minor" to exposureMinor,
                "currency_code" to currencyCode,
                "total_directors" to totalBoardDirectors,
            ),
        )
    }

    // =========================================================================
    // B-04 / B-05 / M-07 Entity Shadow, Splitting Cap, BT-03 & COA Policies
    // =========================================================================

    fun configureEntityShadowPolicy(
        entityId: EntityId,
        shadowYear5aSimulate: Boolean,
        bt03DiffReviewEnabled: Boolean = true,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
        disabledBranches: Set<String>? = null,
        coaPackId: String? = null,
    ): UUID = writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
        val exec = tx.moduleExecutor()
        EntityFreezeGuard.assertNotFrozen(exec, entityId)
        val callerInfo = tx.verifyActiveHumanSeatInfo(caller)
        val isAdmin = caller.seatId in ADMIN_SEAT_IDS ||
            callerInfo.seatCode.uppercase() in ADMIN_SEAT_CODES ||
            callerInfo.roleTags.any { it.uppercase() in ADMIN_SEAT_CODES }
        if (!isAdmin) {
            throw Layer0Error(
                "ERR_SHADOW_POLICY_UNAUTHORIZED",
                "Only active CFO/CEO/CISO seats may modify shadow policy for '${entityId.value}'",
            )
        }
        val normDisabled = disabledBranches?.let { raw ->
            val cleaned = raw.map { CanonicalJson.normalizeNfc(it).trim() }.filter { it.isNotEmpty() }.toSet()
            // CG4-AD-B08: Mandatory DISABLED_VERIFIED gates can never be removed by entity shadow policy.
            val missingMandatory = Bt05DisabledBranchGuard.DEFAULT_DISABLED_BRANCHES - cleaned
            if (missingMandatory.isNotEmpty()) {
                throw Layer0Error(
                    "ERR_DISABLED_VERIFIED_BRANCH",
                    "Mandatory DISABLED_VERIFIED branches cannot be disabled/removed: ${missingMandatory.sorted()}",
                )
            }
            (cleaned + Bt05DisabledBranchGuard.DEFAULT_DISABLED_BRANCHES).sorted()
        }
        val normCoaPack = coaPackId?.let { CanonicalJson.normalizeNfc(it).trim() }?.takeIf { it.isNotEmpty() }
        if (normCoaPack != null) {
            val packRegistered = exec.queryReadOnly(
                "SELECT 1 FROM approval_desk.pack_coa_classification WHERE pack_id = ? LIMIT 1",
                binder = { ps -> ps.setString(1, normCoaPack) },
            ) { rs -> rs.next() }
            if (!packRegistered) {
                throw Layer0Error(
                    "ERR_SHADOW_POLICY_UNKNOWN_COA_PACK",
                    "COA pack '$normCoaPack' is not registered in approval_desk.pack_coa_classification",
                )
            }
        }
        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            INSERT INTO approval_desk.entity_shadow_policy
                (entity_id, shadow_year_5a_simulate, bt03_diff_review_enabled, disabled_branches, coa_pack_id, updated_at_utc)
            VALUES (?,?,?,COALESCE(?, ARRAY[
                'fixed_assets_ledger_and_depreciation_20xx_8180',
                'multi_entity_rollup_consolidation',
                'employee_wage_payroll_hr03',
                'multi_stage_plant_standard_costing_tx03b',
                'live_popbill_etax_issuance_keys'
            ]::text[]),?,?)
            ON CONFLICT (entity_id) DO UPDATE SET
                shadow_year_5a_simulate = EXCLUDED.shadow_year_5a_simulate,
                bt03_diff_review_enabled = EXCLUDED.bt03_diff_review_enabled,
                disabled_branches = CASE WHEN ? THEN EXCLUDED.disabled_branches ELSE approval_desk.entity_shadow_policy.disabled_branches END,
                coa_pack_id = CASE WHEN ? THEN EXCLUDED.coa_pack_id ELSE approval_desk.entity_shadow_policy.coa_pack_id END,
                updated_at_utc = EXCLUDED.updated_at_utc
            """.trimIndent(),
        ) { ps ->
            ps.setString(1, entityId.value)
            ps.setBoolean(2, shadowYear5aSimulate)
            ps.setBoolean(3, bt03DiffReviewEnabled)
            if (normDisabled != null) {
                ps.setArray(4, exec.createArrayOf("text", normDisabled.toTypedArray()))
            } else {
                ps.setNull(4, java.sql.Types.ARRAY)
            }
            ps.setString(5, normCoaPack)
            ps.setTimestamp(6, Timestamp.from(tx.effNow))
            ps.setBoolean(7, normDisabled != null)
            ps.setBoolean(8, normCoaPack != null)
        }
        val payloadSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "entity_id" to entityId.value,
                    "shadow_year_5a_simulate" to shadowYear5aSimulate,
                    "bt03_diff_review_enabled" to bt03DiffReviewEnabled,
                    "disabled_branches" to normDisabled,
                    "coa_pack_id" to normCoaPack,
                ),
            ),
        )
        val policyMeta = PolicyEpochHelper.bumpPolicyEpochWithMetadata(
            tx,
            entityId,
            mapOf("action" to "SHADOW_POLICY_UPDATE", "shadow_year_5a_simulate" to shadowYear5aSimulate, "coa_pack_id" to normCoaPack),
        )
        tx.sealAct(
            bundleSha256 = payloadSha,
            actKind = "SYS:SHADOW_POLICY_UPDATE",
            outcome = "SEALED",
            uiLaneLabel = "5D",
            committedIds = listOf(entityId.value),
            authorityBasis = "BT03_BT05_SHADOW_POLICY",
            actMetadataJson = CanonicalJson.serialize(policyMeta),
            actor = caller.copy(principalKeyId = callerInfo.principalKeyId),
            actPayloadSha256 = payloadSha,
            bumpRecordedSeq = false,
        ).actId
    }

    fun configureEntitySplittingCapPolicy(
        entityId: EntityId,
        rolling24hCapMinor: Long,
        rolling30dCapMinor: Long,
        caller: ActorRef,
        counterpartyId: String = WILDCARD_POLICY_KEY,
        contractId: String = WILDCARD_POLICY_KEY,
        nowUtc: Instant = Instant.now(),
    ): UUID {
        if (rolling24hCapMinor <= 0L || rolling30dCapMinor < rolling24hCapMinor) {
            throw Layer0Error(
                "ERR_INVALID_SPLITTING_CAP_POLICY",
                "Splitting cap policy requires 0 < 24h ($rolling24hCapMinor) <= 30d ($rolling30dCapMinor)",
            )
        }
        val normCp = if (counterpartyId == WILDCARD_POLICY_KEY) WILDCARD_POLICY_KEY else CanonicalJson.normalizeNfc(counterpartyId).trim()
        val normContract = if (contractId == WILDCARD_POLICY_KEY) WILDCARD_POLICY_KEY else CanonicalJson.normalizeNfc(contractId).trim()
        return writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            EntityFreezeGuard.assertNotFrozen(exec, entityId)
            val callerInfo = tx.verifyActiveHumanSeatInfo(caller)
            val isAdmin = caller.seatId in ADMIN_SEAT_IDS ||
                callerInfo.seatCode.uppercase() in ADMIN_SEAT_CODES ||
                callerInfo.roleTags.any { it.uppercase() in ADMIN_SEAT_CODES }
            if (!isAdmin) {
                throw Layer0Error("ERR_SPLITTING_CAP_POLICY_UNAUTHORIZED", "Only active CFO/CEO/CISO seats may configure splitting cap policy")
            }
            val candidatePolicyId = UUID.randomUUID()
            // Major #5: Return the actual persisted policy_id on ON CONFLICT DO UPDATE so sealed T3 act binds the live row ID.
            val persistedPolicyId = exec.queryModuleOwnedWriteReturning(
                "approval_desk",
                """
                INSERT INTO approval_desk.entity_splitting_cap_policy (
                    policy_id, entity_id, counterparty_id, contract_id,
                    rolling_24h_cap_minor, rolling_30d_cap_minor, updated_at_utc
                ) VALUES (?,?,?,?,?,?,?)
                ON CONFLICT (entity_id, counterparty_id, contract_id) DO UPDATE SET
                    rolling_24h_cap_minor = EXCLUDED.rolling_24h_cap_minor,
                    rolling_30d_cap_minor = EXCLUDED.rolling_30d_cap_minor,
                    updated_at_utc = EXCLUDED.updated_at_utc
                RETURNING policy_id
                """.trimIndent(),
                binder = { ps ->
                    ps.setObject(1, candidatePolicyId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, normCp)
                    ps.setString(4, normContract)
                    ps.setLong(5, rolling24hCapMinor)
                    ps.setLong(6, rolling30dCapMinor)
                    ps.setTimestamp(7, Timestamp.from(tx.effNow))
                },
                mapper = { rs -> rs.next(); rs.getObject(1) as UUID },
            )
            val payloadSha = CanonicalJson.sha256Tagged(
                CanonicalJson.serialize(
                    mapOf(
                        "policy_id" to persistedPolicyId.toString(),
                        "entity_id" to entityId.value,
                        "counterparty_id" to normCp,
                        "contract_id" to normContract,
                        "rolling_24h_cap_minor" to rolling24hCapMinor,
                        "rolling_30d_cap_minor" to rolling30dCapMinor,
                    ),
                ),
            )
            val policyMeta = PolicyEpochHelper.bumpPolicyEpochWithMetadata(
                tx,
                entityId,
                mapOf(
                    "action" to "SPLITTING_CAP_POLICY_UPDATE",
                    "policy_id" to persistedPolicyId.toString(),
                    "counterparty_id" to normCp,
                    "contract_id" to normContract,
                ),
            )
            tx.sealAct(
                bundleSha256 = payloadSha,
                actKind = "SYS:SPLITTING_CAP_POLICY_UPDATE",
                outcome = "SEALED",
                uiLaneLabel = "5D",
                committedIds = listOf(persistedPolicyId.toString()),
                authorityBasis = "FB13_SPLITTING_POLICY",
                actMetadataJson = CanonicalJson.serialize(policyMeta),
                actor = caller.copy(principalKeyId = callerInfo.principalKeyId),
                actPayloadSha256 = payloadSha,
                bumpRecordedSeq = false,
            ).actId
        }
    }

    fun configureEntityCoaClassification(
        entityId: EntityId,
        accountOrBinId: String,
        accountClass: CoaAccountClass,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
        packId: String? = null,
    ): UUID = writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
        val exec = tx.moduleExecutor()
        EntityFreezeGuard.assertNotFrozen(exec, entityId)
        val callerInfo = tx.verifyActiveHumanSeatInfo(caller)
        val isAdmin = caller.seatId in ADMIN_SEAT_IDS ||
            callerInfo.seatCode.uppercase() in ADMIN_SEAT_CODES ||
            callerInfo.roleTags.any { it.uppercase() in ADMIN_SEAT_CODES }
        if (!isAdmin) {
            throw Layer0Error("ERR_COA_POLICY_UNAUTHORIZED", "Only active CFO/CEO/CISO seats may configure entity COA classification")
        }
        val normAcct = CanonicalJson.normalizeNfc(accountOrBinId).trim()
        val resolvedPackId = packId?.let { CanonicalJson.normalizeNfc(it).trim() }?.takeIf { it.isNotEmpty() }
            ?: exec.queryReadOnly(
                """
                SELECT COALESCE(
                    (
                        SELECT btrim(esp.coa_pack_id)
                        FROM approval_desk.entity_shadow_policy esp
                        WHERE esp.entity_id = ?
                          AND NULLIF(btrim(esp.coa_pack_id), '') IS NOT NULL
                          AND EXISTS (SELECT 1 FROM approval_desk.pack_coa_classification p WHERE p.pack_id = btrim(esp.coa_pack_id))
                    ),
                    (
                        SELECT pin.pack_id
                        FROM public.t1_entity_pack_pin pin
                        WHERE pin.entity_id = ?
                          AND pin.valid_to_seq IS NULL
                          AND pin.status = 'ACTIVE'
                          AND EXISTS (SELECT 1 FROM approval_desk.pack_coa_classification p WHERE p.pack_id = pin.pack_id)
                        ORDER BY pin.valid_from_seq DESC LIMIT 1
                    ),
                    'kr_kgaap_default'
                )
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, entityId.value)
                },
            ) { rs -> rs.next(); rs.getString(1) }
        val packRegistered = exec.queryReadOnly(
            "SELECT 1 FROM approval_desk.pack_coa_classification WHERE pack_id = ? LIMIT 1",
            binder = { ps -> ps.setString(1, resolvedPackId) },
        ) { rs -> rs.next() }
        if (!packRegistered) {
            throw Layer0Error("ERR_SHADOW_POLICY_UNKNOWN_COA_PACK", "COA pack '$resolvedPackId' not registered in pack_coa_classification")
        }
        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            INSERT INTO approval_desk.entity_coa_classification (entity_id, account_code, pack_id, account_class, updated_at_utc)
            VALUES (?,?,?,?,?)
            ON CONFLICT (entity_id, account_code) DO UPDATE SET
                pack_id = EXCLUDED.pack_id,
                account_class = EXCLUDED.account_class,
                updated_at_utc = EXCLUDED.updated_at_utc
            """.trimIndent(),
        ) { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, normAcct)
            ps.setString(3, resolvedPackId)
            ps.setString(4, accountClass.name)
            ps.setTimestamp(5, Timestamp.from(tx.effNow))
        }
        val payloadSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "entity_id" to entityId.value,
                    "account_or_bin_id" to normAcct,
                    "pack_id" to resolvedPackId,
                    "account_class" to accountClass.name,
                ),
            ),
        )
        tx.sealAct(
            bundleSha256 = payloadSha,
            actKind = "SYS:COA_CLASSIFICATION_UPDATE",
            outcome = "SEALED",
            uiLaneLabel = "5D",
            committedIds = listOf(normAcct),
            authorityBasis = "M4_COA_CLASSIFICATION",
            actor = caller.copy(principalKeyId = callerInfo.principalKeyId),
            actPayloadSha256 = payloadSha,
            bumpRecordedSeq = false,
        ).actId
    }

    /**
     * BT-03 Shadow-Mode ERP Diff / Synthetic Sample / Close Diff Review (B-04):
     * Zero daily double approval; seals a pure review audit act (`0` live `event`/`ledger_leg` writes).
     */
    fun recordBt03DiffReview(req: Bt03DiffReviewRequest): Bt03DiffReviewReceipt {
        if (req.reviewKind !in ALLOWED_BT03_REVIEW_KINDS) {
            throw Layer0Error(
                "ERR_BT03_INVALID_REVIEW_KIND",
                "BT-03 shadow mode permits ONLY $ALLOWED_BT03_REVIEW_KINDS (zero daily double approval); got '${req.reviewKind}'",
            )
        }
        return writeGate.withEntityChainTx(req.entityId, requestedNowUtc = req.nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            val shadowPolicy = loadEntityShadowPolicy(exec, req.entityId)
            if (shadowPolicy.applicationFrozen) {
                throw Layer0Error("ERR_APPLICATION_FROZEN", "Entity '${req.entityId.value}' application is frozen (${shadowPolicy.freezeReasonCode})")
            }
            val reviewerInfo = tx.verifyActiveHumanSeatInfo(req.reviewer)
            if (!shadowPolicy.bt03DiffReviewEnabled) {
                throw Layer0Error("ERR_BT03_DIFF_REVIEW_DISABLED", "BT-03 diff review is disabled for entity '${req.entityId.value}'")
            }
            val reviewId = UUID.randomUUID()
            val reviewCanonicalDoc = CanonicalJson.serialize(
                mapOf(
                    "schema" to "SignerSawCanonicalDoc_V1",
                    "kind" to "BT03_DIFF_REVIEW",
                    "review_id" to reviewId.toString(),
                    "entity_id" to req.entityId.value,
                    "attributed_period" to req.attributedPeriod.value,
                    "review_kind" to req.reviewKind,
                    "erp_reference_id" to req.erpReferenceId,
                    "diff_won_minor" to req.diffWonMinor,
                    "exception_code" to req.exceptionCode,
                ),
            )
            val payloadSha = CanonicalJson.sha256Tagged(reviewCanonicalDoc)
            val actId = tx.sealAct(
                bundleSha256 = payloadSha,
                actKind = "SIGN:BT03_DIFF_REVIEW",
                outcome = "SEALED",
                uiLaneLabel = "5C",
                committedIds = listOf(reviewId.toString()),
                signatureScope = "SINGLE_ITEM",
                authorityBasis = "BT03_SHADOW_DIFF_REVIEW",
                signerSawText = reviewCanonicalDoc,
                signerSawSha256 = payloadSha,
                actor = req.reviewer.copy(principalKeyId = reviewerInfo.principalKeyId),
                actPayloadSha256 = payloadSha,
                bumpRecordedSeq = false,
            ).actId
            exec.executeModuleOwnedWrite(
                "approval_desk",
                """
                INSERT INTO approval_desk.bt03_diff_review_log (
                    review_id, entity_id, attributed_period, review_kind, erp_reference_id,
                    diff_won_minor, exception_code, reviewer_seat_id, authority_act_id, reviewed_at_utc
                ) VALUES (?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ) { ps ->
                ps.setObject(1, reviewId)
                ps.setString(2, req.entityId.value)
                ps.setString(3, req.attributedPeriod.value)
                ps.setString(4, req.reviewKind)
                ps.setString(5, req.erpReferenceId)
                ps.setLong(6, req.diffWonMinor)
                ps.setString(7, req.exceptionCode)
                ps.setString(8, req.reviewer.seatId!!)
                ps.setObject(9, actId)
                ps.setTimestamp(10, Timestamp.from(tx.effNow))
            }
            Bt03DiffReviewReceipt(
                reviewId = reviewId,
                entityId = req.entityId.value,
                attributedPeriod = req.attributedPeriod.value,
                reviewKind = req.reviewKind,
                authorityActId = actId,
                reviewedAtUtc = tx.effNow,
            )
        }
    }

    // =========================================================================
    // C4 Lane 5B Rollout Gate & M-02 Velocity-Metered Lane 5B Commit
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
        caller: ActorRef? = null,
    ) {
        // PR30-M04: Validate rolloutWeek range before Short conversion to prevent narrowing overflow.
        if (rolloutWeek !in 1..Short.MAX_VALUE.toInt()) {
            throw Layer0Error("ERR_INVALID_ROLLOUT_WEEK", "C4 rolloutWeek must be in 1..${Short.MAX_VALUE}, got $rolloutWeek")
        }
        if (enableLane5b && (rolloutWeek < 5 || !exactUndoReplayPassed || replayCertificateSha256.isNullOrBlank() || cfoUnlockActId == null)) {
            throw Layer0Error(
                "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
                "C4 requires rollout_week >= 5, passing exact undo replay, and signed CFO 5D unlock act before enabling Lane 5B",
            )
        }
        writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            EntityFreezeGuard.assertNotFrozen(exec, entityId)
            val actActor: ActorRef
            if (enableLane5b) {
                fun canonicalizeReplaySha256(raw: String?): String? {
                    val norm = raw?.let { CanonicalJson.normalizeNfc(it).trim().lowercase() } ?: return null
                    return when {
                        Regex("^[0-9a-f]{64}$").matches(norm) -> "sha256:$norm"
                        Regex("^sha256:[0-9a-f]{64}$").matches(norm) -> norm
                        else -> null
                    }
                }
                val expectedCertSha = canonicalizeReplaySha256(replayCertificateSha256)
                    ?: throw Layer0Error(
                        "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
                        "C4 replayCertificateSha256 must be canonical 64-hex or sha256:<64-hex> digest (G3-M05)",
                    )
                // G2-M11(b): Read committed public.event.payload_json (NOT pre-edit staged_proposal.bundle_payload_json)!
                val actOk = exec.queryReadOnly(
                    """
                    SELECT sa.entity_id, sa.ui_lane_label, sa.outcome, sa.act_kind,
                           sa.actor_ref_json->>'actor_kind' AS actor_kind,
                           sa.actor_ref_json->>'seat_id' AS seat_id,
                           sa.signer_saw_sha256,
                           ev.pack_id, ev.record_type,
                           sp.module_id,
                           ev.payload_json::text AS event_payload_json
                    FROM t3.sealed_act sa
                    JOIN public.event ev
                      ON ev.entity_id = sa.entity_id AND ev.authority_act_id = sa.act_id
                    LEFT JOIN public.staged_proposal sp
                      ON sp.entity_id = sa.entity_id AND sp.proposal_id = sa.staged_proposal_id
                    WHERE sa.act_id = ?
                    ORDER BY ev.recorded_seq ASC
                    LIMIT 1
                    """.trimIndent(),
                    binder = { ps -> ps.setObject(1, cfoUnlockActId!!) },
                ) { rs ->
                    if (!rs.next()) {
                        false
                    } else {
                        val baseOk = rs.getString("entity_id") == entityId.value &&
                            rs.getString("ui_lane_label") == "5D" &&
                            rs.getString("outcome") == "COMMITTED" &&
                            rs.getString("act_kind").startsWith("SIGN:") &&
                            rs.getString("actor_kind") == "HUMAN" &&
                            rs.getString("seat_id") == "SEAT_CFO" &&
                            !rs.getString("signer_saw_sha256").isNullOrBlank() &&
                            rs.getString("pack_id") == "sys.core" &&
                            rs.getString("record_type") == "sys.c4_lane5b_unlock"
                        if (!baseOk) {
                            false
                        } else {
                            val payloadNode = try {
                                CanonicalJson.mapper.readTree(rs.getString("event_payload_json"))
                            } catch (ex: Exception) {
                                throw Layer0Error(
                                    "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
                                    "Malformed committed event payload JSON in C4 unlock act '$cfoUnlockActId': ${ex.message}",
                                )
                            }
                            val committedMod = payloadNode?.get("module_id")?.takeIf { it.isTextual }?.asText()?.trim()
                            val stagedMod = rs.getString("module_id")
                            val modOk = if (!committedMod.isNullOrEmpty()) {
                                committedMod == moduleId && (stagedMod == null || stagedMod == moduleId)
                            } else {
                                stagedMod == moduleId
                            }
                            val signedCertRaw = payloadNode?.get("replay_certificate_sha256")?.takeIf { it.isTextual }?.asText()?.trim()
                                ?: payloadNode?.get("replay_sha256")?.takeIf { it.isTextual }?.asText()?.trim()
                            val signedCert = canonicalizeReplaySha256(signedCertRaw)
                            val signedWeekNode = payloadNode?.get("rollout_week") ?: payloadNode?.get("week")
                            // G3-M05: Require canConvertToInt() so out-of-range JSON integers never truncate silently!
                            val signedWeek = if (signedWeekNode != null && signedWeekNode.isIntegralNumber && signedWeekNode.canConvertToInt()) {
                                signedWeekNode.intValue()
                            } else {
                                null
                            }
                            modOk && signedCert == expectedCertSha && signedWeek != null && signedWeek >= 5 && signedWeek == rolloutWeek
                        }
                    }
                }
                if (!actOk) {
                    throw Layer0Error(
                        "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
                        "C4 unlock act '$cfoUnlockActId' is not a committed 5D SEAT_CFO SIGN act bound to ($entityId/$moduleId, week=$rolloutWeek, replay_certificate_sha256=$expectedCertSha)",
                    )
                }
                // G3-M05: Require a real sealed DB certificate in approval_desk.a04_replay_certificate matching expectedCertSha (post-last-fallback)!
                val latestFallbackAt = exec.queryReadOnly(
                    "SELECT MAX(triggered_at_utc) FROM approval_desk.a04_fallback_log WHERE entity_id = ? AND module_id = ?",
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, moduleId)
                    },
                ) { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
                val sealedCertOk = exec.queryReadOnly(
                    """
                    SELECT certified_at_utc
                    FROM approval_desk.a04_replay_certificate
                    WHERE entity_id = ?
                      AND module_id = ?
                      AND cert_kind = 'R2D_UNDO_REPLAY'
                      AND certificate_sha256 = ?
                    ORDER BY certified_at_utc DESC LIMIT 1
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, moduleId)
                        ps.setString(3, expectedCertSha)
                    },
                ) { rs ->
                    if (!rs.next()) {
                        false
                    } else {
                        val certAt = rs.getTimestamp(1).toInstant()
                        latestFallbackAt == null || certAt.isAfter(latestFallbackAt)
                    }
                }
                if (!sealedCertOk) {
                    throw Layer0Error(
                        "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
                        "C4 Lane 5B unlock requires an authoritative sealed approval_desk.a04_replay_certificate for ($entityId/$moduleId, sha=$expectedCertSha) (G3-M05)",
                    )
                }
                actActor = ActorRef(ActorKind.SYSTEM_SCHEDULER, "system:c4_rollout_gate")
            } else {
                // PR30-M04: Disabling or mutating the rollout gate without a 5D unlock act requires authenticated admin caller!
                val reqCaller = caller
                    ?: throw Layer0Error(
                        "ERR_C4_LANE5B_CALLER_REQUIRED",
                        "Disabling or updating C4 Lane 5B rollout gate requires authenticated CFO/CEO/CISO caller ActorRef",
                    )
                val callerInfo = tx.verifyActiveHumanSeatInfo(reqCaller)
                val isAdmin = reqCaller.seatId in ADMIN_SEAT_IDS ||
                    callerInfo.seatCode.uppercase() in ADMIN_SEAT_CODES ||
                    callerInfo.roleTags.any { it.uppercase() in ADMIN_SEAT_CODES }
                if (!isAdmin) {
                    throw Layer0Error(
                        "ERR_C4_LANE5B_UNAUTHORIZED",
                        "Only active CFO/CEO/CISO seats may disable/update C4 Lane 5B rollout gate (got '${reqCaller.seatId}')",
                    )
                }
                actActor = reqCaller.copy(principalKeyId = callerInfo.principalKeyId)
            }

            val metaSha = CanonicalJson.sha256Tagged(
                CanonicalJson.serialize(
                    linkedMapOf<String, Any?>(
                        "module_id" to moduleId,
                        "rollout_week" to rolloutWeek,
                        "replay_passed" to exactUndoReplayPassed,
                        "replay_certificate_sha256" to replayCertificateSha256,
                        "cfo_unlock_act_id" to cfoUnlockActId?.toString(),
                        "enabled" to enableLane5b,
                    ),
                ),
            )
            val sealed = tx.sealAct(
                bundleSha256 = metaSha,
                actKind = "SYS:C4_LANE5B_GATE_UPDATE",
                outcome = "SEALED",
                uiLaneLabel = if (enableLane5b) "5D" else "DIRECT",
                committedIds = listOf(moduleId),
                authorityBasis = "C4_ROLLOUT_GATE",
                actor = actActor,
                actPayloadSha256 = metaSha,
                bumpRecordedSeq = true,
            )
            val seq = sealed.recordedSeq!!
            exec.executeModuleOwnedWrite(
                "approval_desk",
                "UPDATE approval_desk.lane_5b_rollout_gate SET valid_to_seq = ? WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL",
            ) { ps ->
                ps.setLong(1, seq)
                ps.setString(2, entityId.value)
                ps.setString(3, moduleId)
            }
            exec.executeModuleOwnedWrite(
                "approval_desk",
                """
                INSERT INTO approval_desk.lane_5b_rollout_gate
                    (row_id, entity_id, module_id, rollout_week, exact_undo_replay_passed,
                     replay_certificate_sha256, cfo_unlock_act_id, lane_5b_enabled, valid_from_seq)
                VALUES (?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ) { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, moduleId)
                ps.setShort(4, rolloutWeek.toShort())
                ps.setBoolean(5, exactUndoReplayPassed)
                ps.setString(6, replayCertificateSha256)
                if (cfoUnlockActId != null) ps.setObject(7, cfoUnlockActId) else ps.setNull(7, java.sql.Types.OTHER)
                ps.setBoolean(8, enableLane5b)
                ps.setLong(9, seq)
            }
        }
    }

    /**
     * M-02: Executes a reversible internal Lane 5B auto-commit AND atomically records
     * `LANE_5B_VELOCITY` quota consumption via `tx.recordLane5bVelocityUsage(...)`.
     */
    fun commitLane5bReversibleAction(
        entityId: EntityId,
        actor: ActorRef,
        actionSpec: ActionSpecMeta,
        attributedPeriod: PeriodId,
        amount: MinorAmount,
        bookId: String = "STATUTORY",
        compartmentId: String = "OPS",
        recordId: UUID = UUID.randomUUID(),
        payload: Map<String, Any?> = emptyMap(),
        legs: List<LedgerLegInput> = emptyList(),
        taint: TaintEnvelope = TaintEnvelope(),
        originSurface: OriginSurface = OriginSurface.PACK_JOB,
        counterpartyId: String? = null,
        contractId: String? = null,
        nowUtc: Instant = Instant.now(),
        functionalKrwAmount: Long? = null,
    ): LaneRouteDecision {
        Bt05DisabledBranchGuard.detectDisabledBranch(actionSpec.moduleId, actionSpec.recordType, payload, emptySet(), legs)?.let { branch ->
            Bt05DisabledBranchGuard.assertBranchEnabled(branch)
        }
        StaffAiAndSplittingGuard.assertNoDirectWorkspaceCommitOrSign(originSurface, "COMMIT")
        CanonicalJson.assertNoFloats(payload)
        // G3-B10: Enforce structured-payload-only validation on Lane 5B (blocks free-text / >64-char prose smuggling!).
        CanonicalJson.assertStructuredPayloadOnly(payload, "lane5b.payload")
        AntiSurveillanceAndF12Guard.assertNoSurveillanceOrPhase1HeldTelemetry(payload, "lane5b.payload")
        // PR30-B03: Reject ALL sys.* governance record types and mixed-currency legs concealing exposure on Lane 5B!
        if (actionSpec.recordType.trim().lowercase().startsWith("sys.") || actionSpec.packId.trim().equals("sys.core", ignoreCase = true)) {
            throw Layer0Error(
                "ERR_LANE5B_SYSTEM_RECORD_FORBIDDEN",
                "System record type '${actionSpec.packId}/${actionSpec.recordType}' cannot auto-commit via Lane 5B",
            )
        }
        // G2-B08(a): Cash legs are strictly forbidden on Lane 5B reversible internal auto-commits!
        if (legs.any { it.isCashLeg }) {
            throw Layer0Error(
                "ERR_LANE5B_CASH_LEG_FORBIDDEN",
                "Lane 5B reversible internal auto-commit forbids cash legs (isCashLeg=true)",
            )
        }
        val mismatchedLegCcy = legs.firstOrNull {
            it.resourceClass == "CURRENCY" &&
                (it.amount.unitCode != amount.unitCode || it.amount.unitScale != amount.unitScale)
        }
        if (mismatchedLegCcy != null) {
            throw Layer0Error(
                "ERR_LANE5B_CURRENCY_MISMATCH",
                "Lane 5B leg currency/scale (${mismatchedLegCcy.amount.unitCode}/scale=${mismatchedLegCcy.amount.unitScale}) mismatches metered amount (${amount.unitCode}/scale=${amount.unitScale})",
            )
        }
        if (actionSpec.requires2fa) {
            throw Layer0Error("ERR_HW_2FA_REQUIRED", "Action '${actionSpec.actionSpec}' requires hardware 2FA and cannot auto-commit via Lane 5B")
        }
        if (!actionSpec.isReversibleInternal || actionSpec.isBinding || actionSpec.isBindingExternalContract) {
            throw Layer0Error("ERR_LANE5B_NOT_REVERSIBLE_INTERNAL", "Action '${actionSpec.actionSpec}' is ineligible for Lane 5B reversible internal commit")
        }
        if (amount.amountMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Lane 5B commit amountMinor must be > 0, got ${amount.amountMinor}")
        }
        if (functionalKrwAmount != null && functionalKrwAmount <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Lane 5B functionalKrwAmount must be > 0 when supplied")
        }
        val untainted = UntaintedPayload.wrapOrThrow(payload, taint)
        WriteGate.assertBalancedLegs(legs)

        return writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            val effNow = tx.effNow
            val shadowPolicy = loadEntityShadowPolicy(exec, entityId)
            if (shadowPolicy.applicationFrozen) {
                throw Layer0Error("ERR_APPLICATION_FROZEN", "Entity '${entityId.value}' application is frozen (${shadowPolicy.freezeReasonCode})")
            }
            Bt05DisabledBranchGuard.detectDisabledBranch(
                moduleId = actionSpec.moduleId,
                recordType = actionSpec.recordType,
                extraMetadata = payload,
                disabledBranches = shadowPolicy.disabledBranches,
                legs = legs,
            )?.let { branch ->
                Bt05DisabledBranchGuard.assertBranchEnabled(branch, shadowPolicy.disabledBranches)
            }
            // G3-M05: Reject COA-classified CASH accounts alongside isCashLeg on Lane 5B!
            val cashCoaLeg = legs.firstOrNull { isCoaCashAccount(exec, entityId, shadowPolicy.coaPackId, it.accountOrBinId) }
            if (cashCoaLeg != null) {
                throw Layer0Error(
                    "ERR_LANE5B_CASH_LEG_FORBIDDEN",
                    "Lane 5B reversible internal auto-commit forbids COA CASH account '${cashCoaLeg.accountOrBinId}' (G3-M05)",
                )
            }
            Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, entityId, bookId, attributedPeriod)
            for (legBook in legs.map { it.bookId }.distinct()) {
                if (legBook != bookId) {
                    Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, entityId, legBook, attributedPeriod)
                }
            }
            tx.assertPeriodProvisioned(attributedPeriod)
            // G3-B10: Enforce active human seat holding + ACTIVE credential for HUMAN, and active sponsor holding + credential for AGENT!
            when (actor.actorKind) {
                ActorKind.HUMAN -> tx.verifyActiveHumanSeat(actor)
                ActorKind.AGENT -> {
                    if (!isActorOrSponsorSeatActive(exec, entityId, actor, effNow)) {
                        throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Agent '${actor.actorId}' or sponsoring human seat holding is inactive/revoked")
                    }
                }
                else -> throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Unsupported actor kind '${actor.actorKind}' on Lane 5B commit")
            }
            val ent = loadEntitlementForRouter(exec, entityId, actionSpec.moduleId)
                ?: throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module '${actionSpec.moduleId}' is not provisioned")
            if (ent.activationState != "LIVE" || !ent.evalPassed) {
                throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module '${actionSpec.moduleId}' is not LIVE with eval_passed=true")
            }
            // CG4-AD-B07: RUNG_1_READ modules are permanently read-only and may NEVER commit via Lane 5B.
            if (ent.evalRung == "RUNG_1_READ") {
                throw Layer0Error(
                    "ERR_RUNG1_READ_ONLY_FORBIDDEN",
                    "Module '${actionSpec.moduleId}' is locked at RUNG_1_READ and cannot auto-commit via Lane 5B",
                )
            }
            val crutchOk = when (ent.autonomyPolicyClass) {
                "ORACLE_ELIGIBLE" -> true
                "OUTCOME_GATED_CRUTCH" -> actionSpec.actionSpec in ent.graduatedActionSpecs
                else -> false
            }
            if (!crutchOk) {
                throw Layer0Error("ERR_A04_GRADUATION_BAR_UNMET", "Module '${actionSpec.moduleId}' action '${actionSpec.actionSpec}' not eligible for Lane 5B")
            }
            if (!isLane5bUnlockedC4(exec, entityId, actionSpec.moduleId)) {
                throw Layer0Error("ERR_C4_LANE5B_UNLOCK_FORBIDDEN", "Lane 5B is C4-locked for module '${actionSpec.moduleId}'")
            }
            // B-05 + Commercial Act Art. 398: Enforce related-party board gate & rolling splitting caps BEFORE committing Lane 5B!
            val splitTarget = resolveAuthoritativeCounterpartiesAndContract(
                rootNode = null,
                legs = legs,
                callerCounterpartyId = counterpartyId,
                callerContractId = contractId,
                extraPayload = payload,
            )
            for (cp in splitTarget.counterparties) {
                val rpInterest = CommercialAct398Guard.lookupRelatedPartyInterest(exec, entityId, cp)
                if (rpInterest.isRelatedParty) {
                    throw Layer0Error(
                        "ERR_COMM398_RELATED_PARTY_REQUIRES_5D_BOARD",
                        "Commercial Act Art. 398 related-party '$cp' cannot auto-commit via Lane 5B; requires 5D board resolution",
                    )
                }
            }
            // CG4-AD-B06 + G2-M02 + G3-M05: Enforce authoritative functional KRW conversion (and FX sanity check) on non-KRW Lane 5B.
            val effectiveNativeExposure = if (amount.unitCode == "KRW") {
                maxOf(amount.amountMinor, sumPositiveCurrencyExposure(legs))
            } else {
                maxOf(amount.amountMinor, sumPositiveTxnCurrencyExposure(legs, amount.unitCode))
            }
            val effectiveFunctionalKrw = resolveAuthoritativeFunctionalKrwExposure(
                currencyCode = amount.unitCode,
                nativeExposureMinor = effectiveNativeExposure,
                legs = legs,
                explicitFunctionalKrw = functionalKrwAmount,
                requireWhenCounterpartiesPresent = splitTarget.counterparties.isNotEmpty() || amount.unitCode != "KRW",
            )
            if (effectiveFunctionalKrw > 0L) {
                for (cp in splitTarget.counterparties) {
                    val rules = resolveMandatorySplittingPolicies(
                        exec = exec,
                        entityId = entityId,
                        counterpartyId = cp,
                        contractId = splitTarget.contractId,
                        req24hCap = null,
                        req30dCap = null,
                        packId = actionSpec.packId,
                        recordType = actionSpec.recordType,
                        currencyCode = amount.unitCode,
                        actor = actor,
                    )
                    for (rule in rules) {
                        StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                            exec = exec,
                            entityId = entityId,
                            counterpartyId = cp,
                            contractId = rule.contractScope,
                            functionalKrwMinor = effectiveFunctionalKrw,
                            rolling24hCapMinor = rule.rolling24hCapMinor,
                            rolling30dCapMinor = rule.rolling30dCapMinor,
                            actor = actor,
                            nowUtc = effNow,
                        )
                    }
                }
            }
            if (!isWithinQuotaPolicy(exec, entityId, "LANE_5B_VELOCITY", actionSpec.moduleId, amount.unitCode, effectiveNativeExposure, effNow, effNow, unitScale = amount.unitScale)) {
                return@withEntityChainTx LaneRouteDecision(
                    lane = ApprovalLane.STAGE_5C_DEPT,
                    cardPattern = CardPattern.STANDARD,
                    urgencyTier = UrgencyTier.CASH_BLOCKING,
                    reasonCode = "LANE5B_VELOCITY_CAP_EXCEEDED_STAGE_5C",
                )
            }
            val committed = tx.commitEventWithAct(
                actKind = "COMMIT:LANE_5B_REVERSIBLE",
                outcome = "COMMITTED",
                uiLaneLabel = "5B",
                authorityBasis = "C4_LANE_5B_VELOCITY",
                actor = actor,
                occurredOn = effNow.atZone(KST).toLocalDate(),
                attributedPeriod = attributedPeriod,
                bookId = bookId,
                packId = actionSpec.packId,
                recordType = actionSpec.recordType,
                recordId = recordId,
                status = "COMMITTED",
                compartmentId = compartmentId,
                payloadJson = CanonicalJson.serialize(untainted.value),
                taint = untainted.taint,
                legs = legs,
            )
            tx.recordLane5bVelocityUsage(
                scopeKey = actionSpec.moduleId,
                unitCode = amount.unitCode,
                unitScale = amount.unitScale,
                deltaMinor = effectiveNativeExposure,
                recordedSeq = committed.recordedSeq,
                authorityActId = committed.actId,
            )
            if (effectiveFunctionalKrw > 0L) {
                for (cp in splitTarget.counterparties) {
                    StaffAiAndSplittingGuard.recordSpendInTx(
                        exec = exec,
                        entityId = entityId,
                        counterpartyId = cp,
                        contractId = splitTarget.contractId,
                        recordType = actionSpec.recordType,
                        functionalKrwMinor = effectiveFunctionalKrw,
                        recordedAtUtc = effNow,
                        eventId = committed.eventId,
                        stagedProposalId = null,
                        authorityActId = committed.actId,
                    )
                }
            }
            recordObjectInterventionInTx(
                exec = exec,
                entityId = entityId,
                moduleId = actionSpec.moduleId,
                recordType = actionSpec.recordType,
                eventId = committed.eventId,
                attributedPeriod = attributedPeriod,
                interventionTag = "STANDARD",
                rationaleCode = "LANE_5B_AUTO_COMMIT",
                wonDeltaMinor = effectiveFunctionalKrw,
                currencyCode = amount.unitCode,
                verifiedAcks = emptyList(),
                authorityActId = committed.actId,
                recordedAtUtc = effNow,
            )
            LaneRouteDecision(
                lane = ApprovalLane.COMMIT_5B,
                cardPattern = null,
                urgencyTier = UrgencyTier.ROUTINE,
                reasonCode = "REVERSIBLE_INTERNAL_5B",
                committedEventId = committed.eventId,
                committedActId = committed.actId,
            )
        }
    }

    // =========================================================================
    // 1. Spec 4C v1 Deterministic 5A-5D Lane Router
    // =========================================================================

    fun routeAction(req: LaneRouteRequest): LaneRouteDecision {
        // Hard Precedence-0a: BT-02 image/PDF/OCR intake refusal BEFORE any DB access or model call.
        Bt05DisabledBranchGuard.detectDisabledBranch(req.actionSpec.moduleId, req.actionSpec.recordType, req.extraMetadata, emptySet())?.let { branch ->
            Bt05DisabledBranchGuard.assertBranchEnabled(branch)
        }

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
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, req.entityId)

                val shadowPolicy = loadEntityShadowPolicy(conn, req.entityId)
                // Hard Precedence-0b: Per-entity BT-05 disabled_branches refusal BEFORE any DB write or model call.
                Bt05DisabledBranchGuard.detectDisabledBranch(
                    moduleId = req.actionSpec.moduleId,
                    recordType = req.actionSpec.recordType,
                    extraMetadata = req.extraMetadata,
                    disabledBranches = shadowPolicy.disabledBranches,
                )?.let { branch ->
                    Bt05DisabledBranchGuard.assertBranchEnabled(branch, shadowPolicy.disabledBranches)
                }
                if (shadowPolicy.applicationFrozen) {
                    conn.commit()
                    return blockDecision(
                        "ERR_APPLICATION_FROZEN",
                        "POLICY_VIOLATION",
                        "APPLICATION_FROZEN_${shadowPolicy.freezeReasonCode ?: "LOCKED"}",
                    )
                }

                val dbNow = conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
                    ps.executeQuery().use { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
                }
                val chainLastAt = conn.prepareStatement(
                    "SELECT MAX(last_recorded_at) FROM t3.entity_chain_head WHERE entity_id = ?",
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
                }
                var expiryNow = if (req.nowUtc.isAfter(dbNow)) req.nowUtc else dbNow
                if (chainLastAt != null && chainLastAt.isAfter(expiryNow)) expiryNow = chainLastAt
                val windowNow = if (chainLastAt != null && chainLastAt.isAfter(req.nowUtc)) chainLastAt else req.nowUtc

                // Precedence 1 (FB-1.3): Staff AI session scope pinning (1 entity always; 1 work_unit on write/draft).
                if (req.originSurface == OriginSurface.STAFF_WORKSPACE_R6 || req.staffAiSession != null) {
                    val sess = req.staffAiSession
                    if (sess == null) {
                        conn.commit()
                        return blockDecision("ERR_AUTHZ_EMPTY_FILTER", "ACCESS_DENIED", "FB13_STAFF_AI_SESSION_REQUIRED")
                    }
                    try {
                        StaffAiAndSplittingGuard.assertStaffAiSessionScopeWithDb(
                            conn = conn,
                            session = sess,
                            actor = req.actor,
                            targetEntityId = req.entityId,
                            featureFlags = req.featureFlags,
                            nowUtc = expiryNow,
                        )
                    } catch (e: Layer0Error) {
                        conn.commit()
                        return blockDecision(e.code, "ACCESS_DENIED", "FB13_STAFF_AI_SCOPE_DENIED")
                    }
                    if (sess.mode == StaffAiMode.READ_ONLY_QUERY) {
                        conn.commit()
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
                    conn.commit()
                    return blockDecision("ERR_CLOSED_PERIOD_LOCKED", "POLICY_VIOLATION", "WR01_CLOSED_PERIOD_$periodState")
                }

                // Precedence 1: Locked 2-year rule (B-11) — uncommitted Plan-First plan_id hard-blocks child calls.
                var committedPlanTier: PlanTier? = null
                if (req.executionPlanId != null) {
                    val planInfo = loadExecutionPlanState(conn, req.entityId, req.executionPlanId)
                    if (planInfo == null || planInfo.second != "ACTIVE_COMMITTED") {
                        conn.commit()
                        return blockDecision("ERR_PLAN_NOT_COMMITTED", "POLICY_VIOLATION", "UNCOMMITTED_EXECUTION_PLAN")
                    }
                    committedPlanTier = PlanTier.valueOf(planInfo.first)
                }

                // Precedence 1: Agent/seat active check (G3-B10: verify live human holding + ACTIVE credential).
                val activeSeatOk = isActorOrSponsorSeatActive(conn, req.entityId, req.actor, expiryNow)
                if (!activeSeatOk) {
                    conn.commit()
                    return blockDecision("ERR_SEAT_ABOLISHED_OR_INACTIVE", "ACCESS_DENIED", "SEAT_ABOLISHED_OR_INACTIVE")
                }

                // Precedence 1 (B-05): Mandatory DB-backed rolling 24h-30d (counterparty, contract) splitting block.
                if (req.functionalKrwAmount > 0L) {
                    try {
                        val splitTarget = resolveAuthoritativeCounterpartiesAndContract(
                            rootNode = null,
                            legs = emptyList(),
                            callerCounterpartyId = req.counterpartyId,
                            callerContractId = req.contractId,
                            extraPayload = req.extraMetadata,
                        )
                        for (cp in splitTarget.counterparties) {
                            val rules = resolveMandatorySplittingPolicies(
                                conn = conn,
                                entityId = req.entityId,
                                counterpartyId = cp,
                                contractId = splitTarget.contractId,
                                req24hCap = req.rolling24hCapKrwMinor,
                                req30dCap = req.rolling30dCapKrwMinor,
                                packId = req.actionSpec.packId,
                                recordType = req.actionSpec.recordType,
                                currencyCode = req.amount.unitCode,
                                actor = req.actor,
                            )
                            for (rule in rules) {
                                StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                                    conn = conn,
                                    entityId = req.entityId,
                                    counterpartyId = cp,
                                    contractId = rule.contractScope,
                                    functionalKrwMinor = req.functionalKrwAmount,
                                    rolling24hCapMinor = rule.rolling24hCapMinor,
                                    rolling30dCapMinor = rule.rolling30dCapMinor,
                                    actor = req.actor,
                                    nowUtc = windowNow,
                                )
                            }
                        }
                    } catch (e: Layer0Error) {
                        conn.commit()
                        return blockDecision(e.code, "POLICY_VIOLATION", "FB13_SPLITTING_HARD_BLOCK")
                    } catch (_: ArithmeticException) {
                        conn.commit()
                        return blockDecision("ERR_TRANSACTION_SPLITTING_BLOCKED", "POLICY_VIOLATION", "FB13_SPLITTING_OVERFLOW_BLOCK")
                    }
                }

                // Precedence 1: Entitlement check (`LIVE` + `eval_passed` + `RUNG_1_READ` block).
                val ent = loadEntitlementForRouter(conn, req.entityId, req.actionSpec.moduleId)
                if (ent == null) {
                    conn.commit()
                    return blockDecision("ERR_MODULE_NOT_LIVE", "ACCESS_DENIED", "MODULE_NOT_PROVISIONED")
                }
                if (ent.activationState != "LIVE" || !ent.evalPassed) {
                    conn.commit()
                    return blockDecision("ERR_MODULE_NOT_LIVE", "ACCESS_DENIED", "MODULE_NOT_LIVE")
                }
                if (ent.evalRung == "RUNG_1_READ") {
                    conn.commit()
                    return blockDecision("ERR_RUNG1_READ_ONLY_MODULE", "ACCESS_DENIED", "A04_RUNG1_READ_ONLY")
                }

                // Precedence 2 (Transient C-13): Mirror staleness (> max_staleness_seconds in BESIDE_ERP_OVERLAY).
                if (req.ledgerMode == "BESIDE_ERP_OVERLAY") {
                    if (isMirrorStale(conn, req.entityId, req.subledgerDomain, windowNow)) {
                        conn.commit()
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

                // Related-party Commercial Act Art. 398 check across ALL resolved counterparties (PR30-M04).
                val routeCps = resolveAuthoritativeCounterpartiesAndContract(
                    rootNode = null,
                    legs = emptyList(),
                    callerCounterpartyId = req.counterpartyId,
                    callerContractId = req.contractId,
                    extraPayload = req.extraMetadata,
                ).counterparties
                val rp398 = req.isRelatedParty398 ||
                    routeCps.any { cp -> CommercialAct398Guard.lookupRelatedPartyInterest(conn, req.entityId, cp).isRelatedParty }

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
                    conn.commit()
                    return LaneRouteDecision(
                        lane = ApprovalLane.STAGE_5D_CFO_2FA,
                        cardPattern = pattern,
                        urgencyTier = urgency,
                        reasonCode = if (rp398) "COMM398_RELATED_PARTY_5D" else "MANDATORY_5D_ESCALATION",
                    )
                }

                // Staff AI Workspace R6 drafts ALWAYS stage onto Approval Desk (never auto-commit 5A/5B).
                if (req.originSurface == OriginSurface.STAFF_WORKSPACE_R6) {
                    conn.commit()
                    return LaneRouteDecision(
                        lane = ApprovalLane.STAGE_5C_DEPT,
                        cardPattern = CardPattern.STANDARD,
                        urgencyTier = UrgencyTier.ROUTINE,
                        reasonCode = "R6_WORKSPACE_MUST_STAGE",
                    )
                }

                val untaintedForAuto = UntaintedPayload.isEligibleForLane5A(req.taint)

                // Tier-B Plan-First plans are hard-blocked from unlocking COMMIT_5A; binding external contracts stay Card 1 STANDARD (Minor #1).
                if (committedPlanTier == PlanTier.TIER_B_DEPT_FRAMING) {
                    conn.commit()
                    return LaneRouteDecision(
                        lane = ApprovalLane.STAGE_5C_DEPT,
                        cardPattern = if (req.requiredHighRiskChecks.isEmpty() && !req.hasC05Conflict && !req.actionSpec.isBindingExternalContract && untaintedForAuto) {
                            CardPattern.SIGN_BATCH
                        } else {
                            CardPattern.STANDARD
                        },
                        urgencyTier = UrgencyTier.ROUTINE,
                        reasonCode = "TIER_B_PLAN_STAYS_5C",
                    )
                }

                val gradMandateBinding = if (ent.autonomyPolicyClass == "OUTCOME_GATED_CRUTCH") {
                    A04AutonomyEngine.parseGraduatedMandateBinding(ent.graduationEvidenceJson, req.actionSpec.actionSpec)
                } else {
                    null
                }
                val a04CrutchPermitted = when (ent.autonomyPolicyClass) {
                    "ORACLE_ELIGIBLE" -> true
                    "LAW_PHYSICS_PERMANENT" -> false
                    "OUTCOME_GATED_CRUTCH" -> req.actionSpec.actionSpec in ent.graduatedActionSpecs
                    else -> false
                }
                // G3-B09: For OUTCOME_GATED_CRUTCH, COMMIT_5A MUST strictly pin to the exact graduated (mandate_id, valid_from_seq, pack_id)!
                val a04CrutchMandatePinned = ent.autonomyPolicyClass != "OUTCOME_GATED_CRUTCH" ||
                    (gradMandateBinding != null && gradMandateBinding.packId == req.actionSpec.packId)

                // B-04: Explicit closed internal-origin UntaintedPayload<T> allow-list (replaces negative !EXTERNAL_UNTRUSTED).
                val cleanForAuto = untaintedForAuto &&
                    req.selectorComplete &&
                    !req.hasC05Conflict &&
                    !req.actionSpec.isBindingExternalContract &&
                    req.requiredHighRiskChecks.isEmpty() &&
                    a04CrutchPermitted

                // Lane 5A: Standing 5D blanket mandate match (enforcing per-tx, rolling caps, UntaintedPayload<T>, G3-B09 pinning, and shadow simulation).
                if (cleanForAuto && a04CrutchMandatePinned && req.actionSpec.allowsAutoMandate) {
                    val safeReq = UntaintedPayload.wrapOrThrow(req, req.taint).value
                    val matchedMandate = findMatchingBlanketMandate(
                        conn = conn,
                        entityId = safeReq.entityId,
                        packId = safeReq.actionSpec.packId,
                        moduleId = safeReq.actionSpec.moduleId,
                        recordType = safeReq.actionSpec.recordType,
                        cashDirection = safeReq.cashDirection,
                        counterpartyId = safeReq.counterpartyId,
                        itemId = safeReq.itemId,
                        amountMinor = safeReq.amount.amountMinor,
                        currencyCode = safeReq.amount.unitCode,
                        unitScale = safeReq.amount.unitScale,
                        expiryNow = expiryNow,
                        windowNow = windowNow,
                        requiredMandateId = gradMandateBinding?.mandateId,
                        requiredMandateValidFromSeq = gradMandateBinding?.mandateValidFromSeq,
                    )
                    if (matchedMandate != null) {
                        if (shadowPolicy.shadowYear5aSimulate) {
                            val simId = recordLane5aSimulationInTx(
                                conn = conn,
                                entityId = safeReq.entityId,
                                moduleId = safeReq.actionSpec.moduleId,
                                recordType = safeReq.actionSpec.recordType,
                                counterpartyId = safeReq.counterpartyId,
                                amountMinor = safeReq.amount.amountMinor,
                                currencyCode = safeReq.amount.unitCode,
                                matchedMandateId = matchedMandate,
                                taintOrigin = safeReq.taint.origin.name,
                                wouldCommit5a = true,
                                reasonCode = "SHADOW_YEAR_5A_SIMULATION_ONLY",
                                simulatedAtUtc = windowNow,
                            )
                            conn.commit()
                            return LaneRouteDecision(
                                lane = ApprovalLane.STAGE_5C_DEPT,
                                cardPattern = CardPattern.STANDARD,
                                urgencyTier = UrgencyTier.ROUTINE,
                                matchedMandateId = matchedMandate,
                                reasonCode = "SHADOW_YEAR_5A_SIMULATION_ONLY",
                                simulatedOnly = true,
                                simulationLogId = simId,
                            )
                        }
                        conn.commit()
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
                        if (isWithinQuotaPolicy(conn, req.entityId, "LANE_5B_VELOCITY", req.actionSpec.moduleId, req.amount.unitCode, req.amount.amountMinor, expiryNow, windowNow, unitScale = req.amount.unitScale)) {
                            conn.commit()
                            return LaneRouteDecision(
                                lane = ApprovalLane.COMMIT_5B,
                                cardPattern = null,
                                urgencyTier = UrgencyTier.ROUTINE,
                                reasonCode = "REVERSIBLE_INTERNAL_5B",
                            )
                        }
                        conn.commit()
                        return LaneRouteDecision(
                            lane = ApprovalLane.STAGE_5C_DEPT,
                            cardPattern = CardPattern.STANDARD,
                            urgencyTier = UrgencyTier.CASH_BLOCKING,
                            reasonCode = "LANE5B_VELOCITY_CAP_EXCEEDED_STAGE_5C",
                        )
                    }
                    conn.commit()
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
                    untaintedForAuto
                conn.commit()
                return LaneRouteDecision(
                    lane = ApprovalLane.STAGE_5C_DEPT,
                    cardPattern = if (batchEligible) CardPattern.SIGN_BATCH else CardPattern.STANDARD,
                    urgencyTier = if (req.hasC05Conflict) UrgencyTier.CASH_BLOCKING else UrgencyTier.ROUTINE,
                    reasonCode = if (batchEligible) "STAGE_5C_BATCH_ELIGIBLE" else "STAGE_5C_SINGLE_ITEM",
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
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

        return writeGate.withEntityChainTx(req.entityId, requestedNowUtc = req.nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            val effNow = tx.effNow
            val shadowPolicy = loadEntityShadowPolicy(exec, req.entityId)
            if (shadowPolicy.applicationFrozen) {
                throw Layer0Error(
                    "ERR_APPLICATION_FROZEN",
                    "Entity '${req.entityId.value}' application is frozen (${shadowPolicy.freezeReasonCode})",
                )
            }
            val seatInfo = tx.verifyActiveHumanSeatInfo(req.actor)
            val verifiedPrincipal = seatInfo.principalKeyId
            val managerCompartments = seatInfo.compartments

            val sp = loadProposalForUpdate(exec, req.entityId, req.proposalId)
            if (sp.status != "PENDING_APPROVAL") {
                throw Layer0Error("ERR_PROPOSAL_NOT_PENDING", "Proposal ${req.proposalId} status=${sp.status}")
            }
            // G2-M11(c) + G3-B07: Reject ALL dedicated-endpoint system record types and Card 5U unwind proposals on generic Card 1 & Card 4!
            if (sp.recordType in DEDICATED_ENDPOINT_SYSTEM_RECORD_TYPES || sp.isUnwindCard) {
                throw Layer0Error(
                    "ERR_USE_DEDICATED_CARD_ENDPOINT",
                    "Proposal ${req.proposalId} (recordType='${sp.recordType}', isUnwindCard=${sp.isUnwindCard}) must be processed via its dedicated workflow endpoint (G3-B07)",
                )
            }
            if (sp.proposalContentSha256 != req.expectedContentSha256) {
                throw Layer0Error("ERR_WYSIWYS_MISMATCH", "Stale UI content digest for proposal ${req.proposalId}")
            }

            val rootNode = CanonicalJson.mapper.readTree(sp.bundlePayloadJson)
            assertPlanChild5cStageCommittedInTx(exec, req.entityId, req.proposalId, rootNode)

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

            val stagedPeriodStr = rootNode.get("attributed_period")?.asText()
            val stagedBookId = rootNode.get("book_id")?.asText() ?: req.bookId
            val effectivePeriod = if (stagedPeriodStr != null) PeriodId(stagedPeriodStr) else req.attributedPeriod
            val effectiveBookId = stagedBookId

            Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, req.entityId, req.bookId, req.attributedPeriod)
            Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, req.entityId, effectiveBookId, effectivePeriod)
            tx.assertPeriodProvisioned(effectivePeriod)

            if (sp.proposerPersonTokenId != null && sp.proposerPersonTokenId == req.actor.personTokenId) {
                throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "maker == checker on person_token_id")
            }
            if (sp.proposerPrincipalKeyId != null && sp.proposerPrincipalKeyId == verifiedPrincipal) {
                throw Layer0Error("ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER", "maker == checker on principal_key_id")
            }

            val parsedLegs = parseStagedLegs(rootNode.get("legs"))
            // CG4-AD-B08 + G3-M06: Run BT-05 disabled-branch detection across FULL staged payload, edited payload, and extraMetadata
            // (so non-account fields like intake_format=PDF or staged fields cannot be missed or shadowed by caller extraMetadata!).
            val stagedPayloadMap: Map<String, Any?> = rootNode.get("payload")
                ?.takeIf { it.isObject }
                ?.let { node ->
                    @Suppress("UNCHECKED_CAST")
                    CanonicalJson.mapper.convertValue(node, Map::class.java) as Map<String, Any?>
                } ?: emptyMap()
            val signBranchMeta = LinkedHashMap<String, Any?>(req.extraMetadata).apply {
                val mergedAccountCodes = linkedSetOf<String>()
                fun collectAccountFields(map: Map<String, Any?>?) {
                    if (map == null) return
                    map["account_or_bin_id"]?.toString()?.trim()?.takeIf { it.isNotEmpty() }?.let { mergedAccountCodes.add(it) }
                    (map["account_codes"] as? Collection<*>)?.forEach {
                        it?.toString()?.trim()?.takeIf { s -> s.isNotEmpty() }?.let { s -> mergedAccountCodes.add(s) }
                    }
                }
                collectAccountFields(req.extraMetadata)
                collectAccountFields(stagedPayloadMap)
                collectAccountFields(req.humanEditedPayload)
                putAll(stagedPayloadMap)
                req.humanEditedPayload?.let { putAll(it) }
                if (mergedAccountCodes.isNotEmpty()) {
                    put("account_codes", mergedAccountCodes.toList())
                }
            }
            for (metaView in listOf(stagedPayloadMap, signBranchMeta, req.extraMetadata)) {
                Bt05DisabledBranchGuard.detectDisabledBranch(
                    moduleId = sp.moduleId.orEmpty(),
                    recordType = sp.recordType,
                    extraMetadata = metaView,
                    disabledBranches = shadowPolicy.disabledBranches,
                    legs = parsedLegs,
                )?.let { branch ->
                    Bt05DisabledBranchGuard.assertBranchEnabled(branch, shadowPolicy.disabledBranches)
                }
            }
            WriteGate.assertBalancedLegs(parsedLegs)
            // PR30-B10: Check closed-period lock for EVERY leg's bookId on Card 1!
            for (legBook in parsedLegs.map { it.bookId }.distinct()) {
                if (legBook != effectiveBookId) {
                    Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, req.entityId, legBook, effectivePeriod)
                }
            }
            val compartmentId = rootNode.get("compartment_id")?.asText() ?: "DEFAULT"
            if (compartmentId != "DEFAULT" && compartmentId !in managerCompartments) {
                throw Layer0Error(
                    "ERR_COMPARTMENT_ACCESS_DENIED",
                    "Actor seat '${req.actor.seatId}' lacks compartment '$compartmentId' (allowed=$managerCompartments)",
                )
            }

            // G3-B04(c,d) + G3-M06: Reject mixed-currency/mixed-scale legs and derive native-currency exposure strictly per proposal currency & scale!
            val proposalScale = resolveProposalCurrencyScale(sp.currencyCode, parsedLegs)
            val effectiveExposure = if (sp.currencyCode == "KRW") {
                maxOf(sp.exposureMinor, sumPositiveCurrencyExposure(parsedLegs))
            } else {
                maxOf(sp.exposureMinor, sumPositiveTxnCurrencyExposure(parsedLegs, sp.currencyCode))
            }
            verifyEntitlementAndAuthorityMatrixInTx(
                exec = exec,
                entityId = req.entityId,
                moduleId = sp.moduleId,
                packId = sp.primaryPackId,
                recordType = sp.recordType,
                currencyCode = sp.currencyCode,
                minorUnitScale = proposalScale,
                exposureMinor = effectiveExposure,
                actor = req.actor,
                seatInfo = seatInfo,
                effNow = effNow,
            )

            if (checkCasDriftAndInvalidateInTx(tx, req.entityId, sp, req.actor.copy(principalKeyId = verifiedPrincipal))) {
                tx.commitEarlyAndThrow(
                    Layer0Error(
                        "ERR_CAS_RECORD_HEAD_MUTATED",
                        "record_head mutated concurrently for proposal ${req.proposalId}; proposal marked SUPERSEDED_INVALIDATED",
                    ),
                )
            }

            val splitTarget = resolveAuthoritativeCounterpartiesAndContract(
                rootNode = rootNode,
                legs = parsedLegs,
                callerCounterpartyId = req.counterpartyId,
                callerContractId = req.contractId,
                extraPayload = req.humanEditedPayload,
            )
            val counterparties = splitTarget.counterparties
            var isRelatedParty398 = false
            val allRelatedPartyRecusedSeats = hashSetOf<String>()
            for (cp in counterparties) {
                val rpInterest = CommercialAct398Guard.lookupRelatedPartyInterest(exec, req.entityId, cp)
                if (rpInterest.isRelatedParty) {
                    isRelatedParty398 = true
                    allRelatedPartyRecusedSeats.addAll(rpInterest.interestedSeatIds)
                    CommercialAct398Guard.assertNotRecused(rpInterest, req.actor, verifiedPrincipal)
                    // G2-B07: Never permit inline humanEditedPayload to mutate terms of an Art. 398 board-approved proposal!
                    if (req.humanEditedPayload != null) {
                        throw Layer0Error(
                            "ERR_COMM398_EDIT_REQUIRES_NEW_RESOLUTION",
                            "Commercial Act Art. 398 related-party proposal ${req.proposalId} cannot be edited inline via humanEditedPayload; re-stage and obtain a fresh 2/3 board resolution",
                        )
                    }
                    assertComm398QuorumApprovedInTx(
                        exec = exec,
                        entityId = req.entityId,
                        proposalId = req.proposalId,
                        counterpartyId = cp,
                        expectedProposalContentSha256 = sp.proposalContentSha256,
                        expectedExposureMinor = effectiveExposure,
                        expectedCurrencyCode = sp.currencyCode,
                    )
                }
            }
            // G3-B06(a): Enforce active CFO 5D seat authority (or disinterested executive Board 5D seat ONLY when CFO is recused) on Art. 398 commits!
            if (isRelatedParty398) {
                val isCfoApprover = req.actor.seatId == "SEAT_CFO" ||
                    seatInfo.seatCode.equals("CFO", ignoreCase = true) ||
                    seatInfo.roleTags.any { it.equals("CFO", ignoreCase = true) }
                val cfoIsRecused = "SEAT_CFO" in allRelatedPartyRecusedSeats
                val isDisinterestedBoardExec = cfoIsRecused && (
                    req.actor.seatId in setOf("SEAT_CEO", "SEAT_DIR_IND") ||
                        seatInfo.seatCode.uppercase() in setOf("CEO", "DIR_IND", "DIRECTOR") ||
                        seatInfo.roleTags.any { it.equals("BOARD_DIRECTOR", ignoreCase = true) }
                    )
                if (!isCfoApprover && !isDisinterestedBoardExec) {
                    throw Layer0Error(
                        "ERR_CFO_5D_REQUIRED",
                        "Commercial Act Art. 398 related-party 5D commit requires active CFO seat authority (got '${req.actor.seatId}') (G3-B06)",
                    )
                }
            }

            val combinedRequiredAcks = LinkedHashSet<HighRiskCheckField>(req.requiredHighRiskChecks)
            for (ackKey in sp.requiredHighRiskAcks) {
                val matched = HighRiskCheckField.entries.firstOrNull { it.ackKey == ackKey || it.name == ackKey }
                    ?: throw Layer0Error(
                        "ERR_UNKNOWN_HIGH_RISK_ACK_KEY",
                        "Unknown required high-risk acknowledgement key '$ackKey' on proposal ${req.proposalId} (PR30-B10)",
                    )
                combinedRequiredAcks.add(matched)
            }
            AntiSurveillanceAndF12Guard.assertHighRiskChecksSatisfied(combinedRequiredAcks, req.highRiskConfirmations)

            // B-05 + PR30-B04: Mandatory DB-backed rolling 24h-30d splitting guard using authoritative functional KRW conversion!
            val effectiveContractId = splitTarget.contractId
            val effectiveFunctionalKrw = resolveAuthoritativeFunctionalKrwExposure(
                currencyCode = sp.currencyCode,
                nativeExposureMinor = effectiveExposure,
                legs = parsedLegs,
                explicitFunctionalKrw = req.functionalKrwAmount,
                requireWhenCounterpartiesPresent = counterparties.isNotEmpty() && effectiveExposure > 0L,
            )
            if (effectiveFunctionalKrw > 0L) {
                for (cp in counterparties) {
                    val rules = resolveMandatorySplittingPolicies(
                        exec = exec,
                        entityId = req.entityId,
                        counterpartyId = cp,
                        contractId = effectiveContractId,
                        req24hCap = req.rolling24hCapMinor,
                        req30dCap = req.rolling30dCapMinor,
                        packId = sp.primaryPackId,
                        recordType = sp.recordType,
                        currencyCode = sp.currencyCode,
                        actor = req.actor,
                    )
                    for (rule in rules) {
                        StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                            exec = exec,
                            entityId = req.entityId,
                            counterpartyId = cp,
                            contractId = rule.contractScope,
                            functionalKrwMinor = effectiveFunctionalKrw,
                            rolling24hCapMinor = rule.rolling24hCapMinor,
                            rolling30dCapMinor = rule.rolling30dCapMinor,
                            actor = req.actor,
                            nowUtc = effNow,
                        )
                    }
                }
            }

            val occurredOn = LocalDate.parse(rootNode.get("occurred_on")?.asText() ?: effNow.atZone(KST).toLocalDate().toString())
            val draftTaint = parseTaintEnvelope(sp.taintEnvelopeJson)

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

            // CG4-AD-B04 + CG4-AD-B05: Escalate in-tx §398 related-party approvals to 5D+2FA and require
            // cryptographic WebAuthn WYSIWYS verification (boolean hw2faVerified bypass permanently removed).
            val needsHardware2fa = sp.requires2fa || sp.uiLaneLabel == "5D" || effectiveSpotOverride || isRelatedParty398
            if (needsHardware2fa) {
                val assertion = req.passkeyAssertion
                    ?: throw Layer0Error(
                        "ERR_2FA_REQUIRED",
                        "Lane 5D / Card 5O / Art. 398 approval requires cryptographic WebAuthn P-256 Passkey WYSIWYS verification (CG4-AD-B04)",
                    )
                authService.verifyWebAuthnWysiwysInTx(
                    exec, req.entityId, req.actor, verifiedPrincipal, wysiwysSha, assertion,
                    req.expectedRpId, req.expectedOrigin, req.tlsVersion,
                )
            } else if (req.passkeyAssertion != null) {
                authService.verifyWebAuthnWysiwysInTx(
                    exec, req.entityId, req.actor, verifiedPrincipal, wysiwysSha, req.passkeyAssertion,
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

            val committed = tx.commitEventWithAct(
                bundleSha256 = sp.proposalContentSha256,
                actKind = if (interventionTag == "SPOT_OVERRIDE") "SIGN:SPOT_OVERRIDE" else "SIGN:SINGLE_ITEM",
                outcome = "COMMITTED",
                uiLaneLabel = if (needsHardware2fa) "5D" else sp.uiLaneLabel,
                stagedProposalId = req.proposalId,
                signatureScope = "SINGLE_ITEM",
                authorityBasis = if (interventionTag == "SPOT_OVERRIDE") "SPOT_OVERRIDE_5D" else "B3A_AUTHORITY_MATRIX",
                signerSawText = signerSawDoc,
                signerSawSha256 = wysiwysSha,
                highRiskAcksJson = CanonicalJson.serialize(req.highRiskConfirmations.toCanonicalMap()),
                actor = req.actor.copy(principalKeyId = verifiedPrincipal, hw2faVerified = (req.passkeyAssertion != null)),
                occurredOn = occurredOn,
                attributedPeriod = effectivePeriod,
                bookId = effectiveBookId,
                packId = sp.primaryPackId,
                recordType = sp.recordType,
                recordId = recId,
                status = "APPROVED_COMMITTED",
                compartmentId = compartmentId,
                interventionTag = interventionTag,
                payloadJson = finalPayloadJson,
                textEnvelopesJson = envelopesJson,
                taint = draftTaint,
                legs = parsedLegs,
            )
            val actId = committed.actId
            val eventId = committed.eventId
            val seq = committed.recordedSeq

            tx.rebindStagedFieldKeys(req.proposalId, eventId)
            tx.markProposalApprovedCommitted(req.proposalId)

            if (effectiveFunctionalKrw > 0L) {
                for (cp in counterparties) {
                    StaffAiAndSplittingGuard.recordSpendInTx(
                        exec = exec,
                        entityId = req.entityId,
                        counterpartyId = cp,
                        contractId = effectiveContractId,
                        recordType = sp.recordType,
                        functionalKrwMinor = effectiveFunctionalKrw,
                        recordedAtUtc = effNow,
                        eventId = eventId,
                        stagedProposalId = req.proposalId,
                        authorityActId = actId,
                    )
                }
            }

            recordObjectInterventionInTx(
                exec = exec,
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

            // B-02: Commit fenced B-07 team preference strictly into canonical `core_memory.b3b_playbook_card` via MemoryDeskPort SPI.
            var createdCardId: String? = null
            if (synthesizedPrecedent != null) {
                val optIn = req.precedentOptIn!!
                val cardId = "prec_${UUID.randomUUID().toString().take(12)}"
                createdCardId = requireMemoryPort().commitOneTapPrecedent(
                    exec = exec,
                    cmd = PrecedentCommitCommand(
                        cardId = cardId,
                        entityId = req.entityId,
                        workflowCategory = optIn.workflowCategory.name,
                        moduleId = optIn.moduleId,
                        compartmentId = synthesizedPrecedent.normalizedCompartmentId,
                        scopeFilter = synthesizedPrecedent.normalizedScope,
                        validFromLocalDate = effNow.atZone(KST).toLocalDate(),
                        validToLocalDate = synthesizedPrecedent.validToKst,
                        structuredDiffField = synthesizedPrecedent.structuredDiffField,
                        structuredDiffValue = synthesizedPrecedent.structuredDiffValue,
                        proseRuleText = synthesizedPrecedent.proseRuleKo,
                        writeGateLane = optIn.targetWriteGateLane.name,
                        createdBySeatId = req.actor.seatId!!,
                        sourceApprovalActId = actId,
                        sourceEventId = eventId,
                        recordedSeq = seq,
                    ),
                )
            }

            incrementAggregateCardLoadInTx(
                exec = exec,
                entityId = req.entityId,
                dateKst = effNow.atZone(KST).toLocalDate(),
                moduleId = sp.moduleId ?: "CORE",
                urgencyTier = UrgencyTier.valueOf(sp.urgencyTier),
                cardType = effectiveCardPattern,
                clearedDelta = 1,
            )

            SingleItemSignResult(
                t3ActId = actId,
                eventId = eventId,
                interventionTag = interventionTag,
                wysiwysSha256 = wysiwysSha,
                createdPrecedentCardId = createdCardId,
            )
        }
    }

    /**
     * B-07 1-click temporal revert routed strictly through `MemoryDeskPort` SPI onto `core_memory.b3b_playbook_card`.
     * Restricted strictly to the creating seat, its parent seat in `t1_org_seat`, `SEAT_ACCT_LEAD`, or `SEAT_CFO`.
     */
    fun revertTeamPrecedent(
        entityId: EntityId,
        cardId: String,
        actor: ActorRef,
        attributedPeriod: PeriodId,
        nowUtc: Instant = Instant.now(),
    ): UUID {
        return writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            EntityFreezeGuard.assertNotFrozen(exec, entityId)
            val effNow = tx.effNow
            val seatInfo = tx.verifyActiveHumanSeatInfo(actor)
            val verifiedPrincipal = seatInfo.principalKeyId
            Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, entityId, "STATUTORY", attributedPeriod)
            tx.assertPeriodProvisioned(attributedPeriod)

            val port = requireMemoryPort()
            val cur = port.loadActivePrecedentForUpdate(exec, entityId, cardId)
                ?: throw Layer0Error("ERR_PRECEDENT_NOT_FOUND", "No active precedent card '$cardId'")
            if (cur.lifecycleState == "REVOKED") {
                throw Layer0Error("ERR_PRECEDENT_ALREADY_REVOKED", "Precedent '$cardId' already revoked")
            }

            val createdBySeat = cur.createdBySeatId
            val callerSeat = actor.seatId!!
            val authorized = callerSeat == createdBySeat ||
                callerSeat in setOf("SEAT_ACCT_LEAD", "SEAT_CFO") ||
                seatInfo.seatCode.uppercase() in setOf("CFO", "ACCT_LEAD") ||
                (createdBySeat != null && isParentSeatInOrgGraph(exec, entityId, childSeatId = createdBySeat, candidateParentSeatId = callerSeat))
            if (!authorized) {
                throw Layer0Error(
                    "ERR_PRECEDENT_REVERT_UNAUTHORIZED",
                    "Seat '$callerSeat' is not authorized to revert precedent '$cardId' owned by '$createdBySeat'",
                )
            }

            val payloadJson = CanonicalJson.serialize(mapOf("action" to "REVOKE_B07_PRECEDENT", "card_id" to cardId))
            val recId = UUID.nameUUIDFromBytes("prec_rev:${entityId.value}:$cardId".toByteArray())
            val committed = tx.commitEventWithAct(
                actKind = "SYS:B07_PRECEDENT_REVOKE",
                outcome = "COMMITTED",
                uiLaneLabel = "5C",
                authorityBasis = "B07_ONETAP_REVERT",
                actor = actor.copy(principalKeyId = verifiedPrincipal),
                occurredOn = effNow.atZone(KST).toLocalDate(),
                attributedPeriod = attributedPeriod,
                bookId = "STATUTORY",
                packId = "sys.core",
                recordType = "sys.precedent_revoke",
                recordId = recId,
                status = "REVOKED",
                compartmentId = cur.compartmentId.ifBlank { "GOV" },
                payloadJson = payloadJson,
            )
            port.revertOneTapPrecedent(
                exec = exec,
                entityId = entityId,
                cardId = cardId,
                revokeSeq = committed.recordedSeq,
                revokeActId = committed.actId,
            )
            committed.actId
        }
    }

    /**
     * Weekly B-07 one-tap precedent digest (Spec 4C §3.2 Fence 3: Monday 08:30 KST past-7-day audit list)
     * queried strictly through `MemoryDeskPort` SPI from `core_memory.b3b_playbook_card`.
     */
    fun queryWeeklyPrecedentDigest(entityId: EntityId, nowUtc: Instant = Instant.now()): List<PrecedentCardRecord> {
        val sinceUtc = nowUtc.minusSeconds(7L * 86_400L)
        return requireMemoryPort().queryWeeklyPrecedentDigest(writerPool, entityId, sinceUtc).map { snap ->
            val category = runCatching { WorkflowCategory.valueOf(snap.workflowCategory) }
                .getOrDefault(WorkflowCategory.NON_STATUTORY_TEAM_OPS)
            PrecedentCardRecord(
                rowId = snap.rowId,
                cardId = snap.cardId,
                entityId = snap.entityId,
                workflowCategory = category,
                moduleId = snap.moduleId,
                lifecycleState = snap.lifecycleState,
                ratificationChannel = snap.ratificationChannel,
                compartmentId = snap.compartmentId,
                scopeFilter = snap.scopeFilter,
                validFromKst = snap.validFromLocalDate,
                validToKst = snap.validToLocalDate,
                proseRuleKo = snap.proseRuleText,
                sourceApprovalActId = snap.sourceApprovalActId,
                sourceEventId = snap.sourceEventId,
                revokedByActId = snap.revokedByActId,
            )
        }
    }

    // =========================================================================
    // 4. Card Type 2 (Single-TX Atomic sign_batch with C5 15/25 & Cumulative Splitting)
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
        rolling24hCapMinor: Long? = null,
        rolling30dCapMinor: Long? = null,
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

        val decisionsById = itemDecisions.associateBy { it.proposalId }

        return writeGate.signBatch(
            entityId = entityId,
            itemDecisions = itemDecisions,
            actor = actor,
            originSurface = originSurface,
            maxBatchSize = uiChunkLimit,
            precedentOptIn = null,
            nowUtc = nowUtc,
            preCommitValidator = { batchTx, lockedSnapshots, effNow ->
                val exec = batchTx.moduleExecutor()
                val shadowPolicy = loadEntityShadowPolicy(exec, entityId)
                if (shadowPolicy.applicationFrozen) {
                    throw Layer0Error("ERR_APPLICATION_FROZEN", "Entity '${entityId.value}' application is frozen (${shadowPolicy.freezeReasonCode})")
                }
                val seatInfo = batchTx.verifyActiveHumanSeatInfo(actor)
                val verifiedPrincipal = seatInfo.principalKeyId
                val approverSeatId = actor.seatId
                    ?: throw Layer0Error("ERR_EXCEEDS_AUTHORITY_CAP", "Missing seat_id for batch authority check")

                data class BucketMeta(
                    val counterpartyId: String,
                    val contractId: String?,
                    val itemTuples: LinkedHashSet<Triple<String, String, String>>,
                    var cumulativeMinor: Long,
                )

                data class BatchMatrixKey(
                    val packId: String,
                    val recordType: String,
                    val currencyCode: String,
                    val minorUnitScale: Short,
                )

                val cumulativeBuckets = linkedMapOf<Pair<String, String>, BucketMeta>()
                val anyContractTotalsByCp = linkedMapOf<String, Long>()
                val batchMatrixTotals = linkedMapOf<BatchMatrixKey, Long>()
                val verifiedLiveModules = hashSetOf<String>()
                for (snap in lockedSnapshots) {
                    if (snap.recordType in DEDICATED_ENDPOINT_SYSTEM_RECORD_TYPES) {
                        throw Layer0Error(
                            "ERR_USE_DEDICATED_CARD_ENDPOINT",
                            "Batch item ${snap.proposalId} (recordType='${snap.recordType}') requires its dedicated workflow endpoint (G3-B07)",
                        )
                    }
                    val dec = decisionsById.getValue(snap.proposalId)
                    val node = CanonicalJson.mapper.readTree(snap.bundlePayloadJson)
                    assertPlanChild5cStageCommittedInTx(exec, entityId, snap.proposalId, node)
                    val legs = parseStagedLegs(node.get("legs"))
                    val snapPayloadNode = node.get("payload")
                    val snapBranchMeta: Map<String, Any?> = snapPayloadNode
                        ?.takeIf { it.isObject }
                        ?.let { pn ->
                            @Suppress("UNCHECKED_CAST")
                            CanonicalJson.mapper.convertValue(pn, Map::class.java) as Map<String, Any?>
                        } ?: emptyMap()
                    Bt05DisabledBranchGuard.detectDisabledBranch(
                        moduleId = snap.moduleId.orEmpty(),
                        recordType = snap.recordType,
                        extraMetadata = snapBranchMeta,
                        disabledBranches = shadowPolicy.disabledBranches,
                        legs = legs,
                    )?.let { branch ->
                        Bt05DisabledBranchGuard.assertBranchEnabled(branch, shadowPolicy.disabledBranches)
                    }
                    val splitTarget = resolveAuthoritativeCounterpartiesAndContract(
                        rootNode = node,
                        legs = legs,
                        callerCounterpartyId = itemCounterparties[snap.proposalId],
                        callerContractId = null,
                    )
                    for (cp in splitTarget.counterparties) {
                        val rp = CommercialAct398Guard.lookupRelatedPartyInterest(exec, entityId, cp)
                        if (rp.isRelatedParty) {
                            CommercialAct398Guard.assertNotRecused(rp, actor, verifiedPrincipal)
                            throw Layer0Error("ERR_BATCH_FORBIDDEN_ITEM", "Commercial Act Art. 398 related-party item forbidden in sign_batch")
                        }
                    }
                    if (dec.decision.equals("APPROVE", ignoreCase = true)) {
                        // G2-B06: Enforce LIVE + eval_passed + non-RUNG_1_READ module entitlement on EVERY approved batch item!
                        if (!snap.moduleId.isNullOrBlank() && verifiedLiveModules.add(snap.moduleId!!)) {
                            val ent = loadEntitlementForRouter(exec, entityId, snap.moduleId!!)
                            if (ent == null || ent.activationState != "LIVE" || !ent.evalPassed) {
                                throw Layer0Error(
                                    "ERR_MODULE_NOT_LIVE",
                                    "Module '${snap.moduleId}' is not LIVE with eval_passed=true for sign_batch",
                                )
                            }
                            if (ent.evalRung == "RUNG_1_READ") {
                                throw Layer0Error(
                                    "ERR_RUNG1_READ_ONLY_FORBIDDEN",
                                    "Module '${snap.moduleId}' is locked at RUNG_1_READ and cannot commit via sign_batch",
                                )
                            }
                        }
                        val pStr = node.get("attributed_period")?.asText()
                        val bId = node.get("book_id")?.asText() ?: "STATUTORY"
                        if (pStr != null) {
                            val per = PeriodId(pStr)
                            Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, entityId, bId, per)
                            for (legBook in legs.map { it.bookId }.distinct()) {
                                if (legBook != bId) Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, entityId, legBook, per)
                            }
                        }
                        // G2-B06 + G3-B04(c,d): Reject mixed-currency/scale legs, resolve exact scale, derive native & KRW exposure!
                        val snapScale = resolveProposalCurrencyScale(snap.currencyCode, legs)
                        val effectiveNativeExposure = if (snap.currencyCode == "KRW") {
                            maxOf(snap.exposureMinor, sumPositiveCurrencyExposure(legs))
                        } else {
                            maxOf(snap.exposureMinor, sumPositiveTxnCurrencyExposure(legs, snap.currencyCode))
                        }
                        val matrixKey = BatchMatrixKey(snap.primaryPackId, snap.recordType, snap.currencyCode, snapScale)
                        batchMatrixTotals[matrixKey] = try {
                            Math.addExact(batchMatrixTotals[matrixKey] ?: 0L, effectiveNativeExposure)
                        } catch (_: ArithmeticException) {
                            throw Layer0Error("ERR_EXCEEDS_AUTHORITY_CAP", "Batch cumulative exposure overflow for $matrixKey")
                        }
                        val effectiveFunctionalKrw = resolveAuthoritativeFunctionalKrwExposure(
                            currencyCode = snap.currencyCode,
                            nativeExposureMinor = effectiveNativeExposure,
                            legs = legs,
                            explicitFunctionalKrw = null,
                            requireWhenCounterpartiesPresent = splitTarget.counterparties.isNotEmpty() && effectiveNativeExposure > 0L,
                        )
                        if (effectiveFunctionalKrw > 0L) {
                            val rawContract = splitTarget.contractId
                            val normContract = CanonicalJson.normalizeNfc(rawContract.orEmpty()).trim().ifEmpty { StaffAiAndSplittingGuard.NO_CONTRACT_BUCKET }
                            val tuple = Triple(snap.primaryPackId, snap.recordType, snap.currencyCode)
                            for (cp in splitTarget.counterparties) {
                                val normCp = CanonicalJson.normalizeNfc(cp).trim()
                                val bucketKey = normCp to normContract
                                val existing = cumulativeBuckets[bucketKey]
                                if (existing == null) {
                                    cumulativeBuckets[bucketKey] = BucketMeta(
                                        counterpartyId = cp,
                                        contractId = rawContract,
                                        itemTuples = linkedSetOf(tuple),
                                        cumulativeMinor = effectiveFunctionalKrw,
                                    )
                                } else {
                                    existing.itemTuples.add(tuple)
                                    existing.cumulativeMinor = try {
                                        Math.addExact(existing.cumulativeMinor, effectiveFunctionalKrw)
                                    } catch (_: ArithmeticException) {
                                        throw Layer0Error("ERR_TRANSACTION_SPLITTING_BLOCKED", "Batch cumulative exposure overflow for ($normCp, $normContract)")
                                    }
                                }
                                anyContractTotalsByCp[normCp] = try {
                                    Math.addExact(anyContractTotalsByCp[normCp] ?: 0L, effectiveFunctionalKrw)
                                } catch (_: ArithmeticException) {
                                    throw Layer0Error("ERR_TRANSACTION_SPLITTING_BLOCKED", "Batch cumulative all-contract exposure overflow for ($normCp, __ANY__)")
                                }
                            }
                        }
                    }
                }

                // G2-B06 + G3-B04(a,b,d): Enforce batchTupleTotal <= maxSingle, exact (currency_code, minor_unit_scale) parity,
                // AND rolling 24h prior usage computed from committed leg-derived exposure (never understated sp.exposure_minor)!
                val since24h = effNow.minus(Duration.ofHours(24))
                for ((matrixKey, batchTupleTotal) in batchMatrixTotals) {
                    val (mPack, mRecType, mCcy, mScale) = matrixKey
                    val caps = exec.queryReadOnly(
                        """
                        SELECT max_amount_minor, max_24h_amount_minor
                        FROM public.b3a_authority_matrix
                        WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ?
                          AND currency_code = ? AND minor_unit_scale = ? AND valid_to_seq IS NULL
                        ORDER BY valid_from_seq DESC LIMIT 1
                        """.trimIndent(),
                        binder = { ps ->
                            ps.setString(1, entityId.value)
                            ps.setString(2, approverSeatId)
                            ps.setString(3, mPack)
                            ps.setString(4, mRecType)
                            ps.setString(5, mCcy)
                            ps.setShort(6, mScale)
                        },
                    ) { rs ->
                        if (!rs.next()) null else rs.getLong("max_amount_minor") to rs.getLong("max_24h_amount_minor")
                    } ?: throw Layer0Error(
                        "ERR_EXCEEDS_AUTHORITY_CAP",
                        "Seat '$approverSeatId' has no active b3a_authority_matrix entry for batch ($mPack, $mRecType, $mCcy, scale=$mScale)",
                    )
                    val (maxSingle, max24h) = caps
                    if (batchTupleTotal > maxSingle) {
                        throw Layer0Error(
                            "ERR_EXCEEDS_AUTHORITY_CAP",
                            "Batch total leg-derived exposure $batchTupleTotal exceeds single-approval cap $maxSingle for seat '$approverSeatId' ($mPack/$mRecType/$mCcy/scale=$mScale) (G3-B04)",
                        )
                    }
                    val prior24hBig = queryPrior24hCommittedExposureBig(
                        exec = exec,
                        entityId = entityId,
                        seatId = approverSeatId,
                        packId = mPack,
                        recordType = mRecType,
                        currencyCode = mCcy,
                        minorUnitScale = mScale,
                        since24h = since24h,
                        effNow = effNow,
                    )
                    val total24hBig = prior24hBig.add(BigInteger.valueOf(batchTupleTotal))
                    if (total24hBig > BigInteger.valueOf(max24h)) {
                        throw Layer0Error(
                            "ERR_EXCEEDS_AUTHORITY_CAP",
                            "Batch 24h cumulative exposure $total24hBig exceeds max_24h_amount_minor $max24h for seat '$approverSeatId' ($mPack/$mRecType/$mCcy/scale=$mScale)",
                        )
                    }
                }

                // B-05 + CG4-AD-B06: Resolve and enforce mandatory splitting policies for EVERY distinct (packId, recordType, currencyCode) tuple in each bucket.
                val checkedWildcardScopes = hashSetOf<Triple<String, Long, Long>>()
                for ((_, meta) in cumulativeBuckets) {
                    val normCp = CanonicalJson.normalizeNfc(meta.counterpartyId).trim()
                    val checkedExactScopes = hashSetOf<Pair<Long, Long>>()
                    for ((packId, recordType, currencyCode) in meta.itemTuples) {
                        val rules = resolveMandatorySplittingPolicies(
                            exec = exec,
                            entityId = entityId,
                            counterpartyId = meta.counterpartyId,
                            contractId = meta.contractId,
                            req24hCap = rolling24hCapMinor,
                            req30dCap = rolling30dCapMinor,
                            packId = packId,
                            recordType = recordType,
                            currencyCode = currencyCode,
                            actor = actor,
                        )
                        for (rule in rules) {
                            val isWildcard = rule.contractScope == WILDCARD_POLICY_KEY
                            if (isWildcard) {
                                if (!checkedWildcardScopes.add(Triple(normCp, rule.rolling24hCapMinor, rule.rolling30dCapMinor))) {
                                    continue
                                }
                            } else {
                                if (!checkedExactScopes.add(rule.rolling24hCapMinor to rule.rolling30dCapMinor)) {
                                    continue
                                }
                            }
                            val batchExposure = if (isWildcard) anyContractTotalsByCp.getValue(normCp) else meta.cumulativeMinor
                            StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                                exec = exec,
                                entityId = entityId,
                                counterpartyId = meta.counterpartyId,
                                contractId = rule.contractScope,
                                functionalKrwMinor = batchExposure,
                                rolling24hCapMinor = rule.rolling24hCapMinor,
                                rolling30dCapMinor = rule.rolling30dCapMinor,
                                actor = actor,
                                nowUtc = effNow,
                            )
                        }
                    }
                }
            },
            postCommitHook = { batchTx, res, lockedSnapshots, effNow ->
                val exec = batchTx.moduleExecutor()
                val snapById = lockedSnapshots.associateBy { it.proposalId }
                val committed = res.outcomes.filter { it.outcome == "COMMITTED" && it.eventId != null }
                val moduleCounts = linkedMapOf<Pair<String, UrgencyTier>, Int>()
                for (item in committed) {
                    val snap = snapById.getValue(item.proposalId)
                    val modId = snap.moduleId ?: "CORE"
                    val urgency = UrgencyTier.valueOf(snap.urgencyTier)
                    val bundleNode = CanonicalJson.mapper.readTree(snap.bundlePayloadJson)
                    val legs = parseStagedLegs(bundleNode.get("legs"))
                    val expMinor = if (snap.currencyCode == "KRW") {
                        maxOf(snap.exposureMinor, sumPositiveCurrencyExposure(legs))
                    } else {
                        maxOf(snap.exposureMinor, sumPositiveTxnCurrencyExposure(legs, snap.currencyCode))
                    }
                    val pStr = bundleNode.get("attributed_period")?.asText()
                        ?: effNow.atZone(KST).toLocalDate().toString().substring(0, 7)

                    recordObjectInterventionInTx(
                        exec = exec,
                        entityId = entityId,
                        moduleId = modId,
                        recordType = snap.recordType,
                        eventId = item.eventId!!,
                        attributedPeriod = PeriodId(pStr),
                        interventionTag = "STANDARD",
                        rationaleCode = "BATCH_APPROVED",
                        wonDeltaMinor = expMinor,
                        currencyCode = snap.currencyCode,
                        verifiedAcks = emptyList(),
                        authorityActId = item.t3ActId!!,
                        recordedAtUtc = effNow,
                    )
                    val splitTarget = resolveAuthoritativeCounterpartiesAndContract(
                        rootNode = bundleNode,
                        legs = legs,
                        callerCounterpartyId = itemCounterparties[item.proposalId],
                        callerContractId = null,
                    )
                    val functionalKrw = resolveAuthoritativeFunctionalKrwExposure(
                        currencyCode = snap.currencyCode,
                        nativeExposureMinor = expMinor,
                        legs = legs,
                        explicitFunctionalKrw = null,
                        requireWhenCounterpartiesPresent = splitTarget.counterparties.isNotEmpty() && expMinor > 0L,
                    )
                    if (functionalKrw > 0L) {
                        for (cp in splitTarget.counterparties) {
                            StaffAiAndSplittingGuard.recordSpendInTx(
                                exec = exec,
                                entityId = entityId,
                                counterpartyId = cp,
                                contractId = splitTarget.contractId,
                                recordType = snap.recordType,
                                functionalKrwMinor = functionalKrw,
                                recordedAtUtc = effNow,
                                eventId = item.eventId,
                                stagedProposalId = item.proposalId,
                                authorityActId = item.t3ActId!!,
                            )
                        }
                    }
                    val key = modId to urgency
                    moduleCounts[key] = (moduleCounts[key] ?: 0) + 1
                }
                val dateKst = effNow.atZone(KST).toLocalDate()
                for ((key, count) in moduleCounts) {
                    incrementAggregateCardLoadInTx(
                        exec = exec,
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
            },
        )
    }

    // =========================================================================
    // 5. Card Type 3 (Plan-First: Tier A / Tier B, LIFETIME quota, B-11 2-yr lock)
    // =========================================================================

    fun stagePlanFirstCard(req: PlanFirstRequest): Pair<UUID, UUID> {
        if (req.allowedSteps.isEmpty()) throw Layer0Error("ERR_INVALID_PLAN", "Execution plan requires >= 1 allowed step")
        if (!req.validToUtc.isAfter(req.validFromUtc)) throw Layer0Error("ERR_INVALID_PLAN", "valid_to_utc must be after valid_from_utc")
        if (req.aggregateCap.amountMinor <= 0L) throw Layer0Error("ERR_INVALID_PLAN", "aggregateCap must be > 0")
        if (req.planTier != PlanTier.TIER_B_DEPT_FRAMING) {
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

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, req.entityId)
                val shadowPolicy = loadEntityShadowPolicy(conn, req.entityId)
                Bt05DisabledBranchGuard.detectDisabledBranch(req.moduleId, "sys.execution_plan", emptyMap(), shadowPolicy.disabledBranches)?.let { branch ->
                    Bt05DisabledBranchGuard.assertBranchEnabled(branch, shadowPolicy.disabledBranches)
                }
                for (step in req.allowedSteps) {
                    Bt05DisabledBranchGuard.detectDisabledBranch(req.moduleId, step.recordType, emptyMap(), shadowPolicy.disabledBranches)?.let { branch ->
                        Bt05DisabledBranchGuard.assertBranchEnabled(branch, shadowPolicy.disabledBranches)
                    }
                }
                if (shadowPolicy.applicationFrozen) {
                    throw Layer0Error("ERR_APPLICATION_FROZEN", "Entity '${req.entityId.value}' application is frozen (${shadowPolicy.freezeReasonCode})")
                }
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
                    if (ent.autonomyPolicyClass == "OUTCOME_GATED_CRUTCH") {
                        val badStep = req.allowedSteps.firstOrNull { st ->
                            (st.actionSpec != null && st.actionSpec != st.recordType) || st.recordType !in ent.graduatedActionSpecs
                        }
                        if (badStep != null) {
                            throw Layer0Error(
                                "ERR_A04_GRADUATION_BAR_UNMET",
                                "Crutch module '${req.moduleId}' step (recordType='${badStep.recordType}', actionSpec='${badStep.actionSpec}') is not graduated (G3-B05)",
                            )
                        }
                    }
                }
                if (req.planTier == PlanTier.TIER_A_MANDATE_CHILD) {
                    val parentValidFromSeq = verifyParentMandateContainment(
                        conn = conn,
                        entityId = req.entityId,
                        parentMandateId = req.parentMandateId!!,
                        aggregateCapMinor = req.aggregateCap.amountMinor,
                        currencyCode = req.aggregateCap.unitCode,
                        minorUnitScale = req.aggregateCap.unitScale,
                        planValidToUtc = req.validToUtc,
                        allowedSteps = req.allowedSteps,
                        nowUtc = req.nowUtc,
                    )
                    assertCrutchGraduatedMandateBinding(
                        moduleId = req.moduleId,
                        ent = ent,
                        parentMandateId = req.parentMandateId,
                        parentValidFromSeq = parentValidFromSeq,
                        steps = req.allowedSteps,
                    )
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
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

        // Major #3: Insert execution_plan inside WriteGate chain TX; compensate/invalidate staged_proposal on ANY failure
        // so zero orphan PENDING_APPROVAL proposal can ever survive a failed plan insert.
        try {
            return writeGate.withEntityChainTx(req.entityId, requestedNowUtc = req.nowUtc) { tx ->
                val exec = tx.moduleExecutor()
                if (req.planTier == PlanTier.TIER_A_MANDATE_CHILD) {
                    val parentValidFromSeq = verifyParentMandateContainment(
                        exec = exec,
                        entityId = req.entityId,
                        parentMandateId = req.parentMandateId!!,
                        aggregateCapMinor = req.aggregateCap.amountMinor,
                        currencyCode = req.aggregateCap.unitCode,
                        minorUnitScale = req.aggregateCap.unitScale,
                        planValidToUtc = req.validToUtc,
                        allowedSteps = req.allowedSteps,
                        nowUtc = tx.effNow,
                    )
                    val entInTx = loadEntitlementForRouter(exec, req.entityId, req.moduleId)
                    assertCrutchGraduatedMandateBinding(
                        moduleId = req.moduleId,
                        ent = entInTx,
                        parentMandateId = req.parentMandateId,
                        parentValidFromSeq = parentValidFromSeq,
                        steps = req.allowedSteps,
                    )
                }
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    """
                    INSERT INTO approval_desk.execution_plan (
                        plan_id, entity_id, staged_proposal_id, plan_tier, plan_title_ko,
                        parent_mandate_id, aggregate_cap_minor, currency_code, minor_unit_scale,
                        allowed_steps_json, interrupt_triggers, valid_from_utc, valid_to_utc,
                        replay_verified, status, created_at_utc, updated_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?,?,?::jsonb,?,?,?,?,'PENDING_APPROVAL',?,?)
                    """.trimIndent(),
                ) { ps ->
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
                    ps.setArray(11, exec.createArrayOf("text", req.interruptTriggers.toTypedArray()))
                    ps.setTimestamp(12, Timestamp.from(req.validFromUtc))
                    ps.setTimestamp(13, Timestamp.from(req.validToUtc))
                    ps.setBoolean(14, req.replayVerified)
                    ps.setTimestamp(15, Timestamp.from(tx.effNow))
                    ps.setTimestamp(16, Timestamp.from(tx.effNow))
                }
                planId to proposalId
            }
        } catch (e: Throwable) {
            runCatching {
                writeGate.withEntityChainTx(req.entityId, requestedNowUtc = req.nowUtc) { compTx ->
                    compTx.invalidateProposalCas(proposalId)
                    val compSha = CanonicalJson.sha256Tagged(
                        CanonicalJson.serialize(
                            mapOf(
                                "action" to "PLAN_FIRST_STAGE_COMPENSATED",
                                "plan_id" to planId.toString(),
                                "proposal_id" to proposalId.toString(),
                                "reason" to (e.message ?: e::class.java.simpleName),
                            ),
                        ),
                    )
                    compTx.sealAct(
                        bundleSha256 = compSha,
                        actKind = "SYS:PLAN_FIRST_STAGE_COMPENSATED",
                        outcome = "COMPENSATED",
                        uiLaneLabel = uiLane,
                        committedIds = listOf(proposalId.toString()),
                        stagedProposalId = proposalId,
                        authorityBasis = "PLAN_FIRST_COMPENSATION",
                        actor = ActorRef(ActorKind.SYSTEM_SCHEDULER, "system:plan_first_compensator"),
                        actPayloadSha256 = compSha,
                        bumpRecordedSeq = false,
                    )
                }
            }.onFailure { compErr -> e.addSuppressed(compErr) }
            throw e
        }
    }

    /**
     * Previews the exact canonical `SignerSawCanonicalDoc_V1` document and SHA-256 digest for approving
     * an execution plan (PR30-B10 + G2-m05: authenticates caller seat & compartment, binds currency, scale,
     * parent mandate, validity window, and all allowed steps).
     */
    fun previewPlanFirstWysiwysDoc(entityId: EntityId, planId: UUID, caller: ActorRef): Pair<String, String> {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                val dbNow = authoritativeClockNow(conn)
                val callerInfo = WriteGate.verifyActiveHumanSeatInfo(conn, entityId, caller, dbNow)
                val isCfo = caller.seatId == "SEAT_CFO" ||
                    callerInfo.seatCode.equals("CFO", ignoreCase = true) ||
                    callerInfo.roleTags.any { it.equals("CFO", ignoreCase = true) }
                val doc = conn.prepareStatement(
                    """
                    SELECT ep.plan_tier, ep.parent_mandate_id, ep.aggregate_cap_minor, ep.currency_code,
                           ep.minor_unit_scale, ep.valid_from_utc, ep.valid_to_utc, ep.allowed_steps_json::text,
                           COALESCE(sp.bundle_payload_json->>'compartment_id', 'OPS') AS compartment_id
                    FROM approval_desk.execution_plan ep
                    LEFT JOIN public.staged_proposal sp
                      ON sp.entity_id = ep.entity_id AND sp.proposal_id = ep.staged_proposal_id
                    WHERE ep.entity_id = ? AND ep.plan_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, planId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) throw Layer0Error("ERR_PLAN_NOT_FOUND", "Unknown execution_plan $planId")
                        val planComp = rs.getString("compartment_id")
                        if (planComp != "DEFAULT" && planComp !in callerInfo.compartments && !isCfo) {
                            throw Layer0Error(
                                "ERR_COMPARTMENT_ACCESS_DENIED",
                                "Actor seat '${caller.seatId}' lacks compartment '$planComp' to preview plan $planId",
                            )
                        }
                        buildPlanFirstWysiwysDoc(
                            entityId = entityId,
                            planId = planId,
                            planTier = PlanTier.valueOf(rs.getString("plan_tier")),
                            aggregateCapMinor = rs.getLong("aggregate_cap_minor"),
                            currencyCode = rs.getString("currency_code"),
                            minorUnitScale = rs.getShort("minor_unit_scale"),
                            parentMandateId = rs.getString("parent_mandate_id"),
                            validFromUtc = rs.getTimestamp("valid_from_utc").toInstant(),
                            validToUtc = rs.getTimestamp("valid_to_utc").toInstant(),
                            allowedSteps = parsePlanSteps(rs.getString("allowed_steps_json")),
                        )
                    }
                }
                conn.rollback()
                return doc to CanonicalJson.sha256Tagged(doc)
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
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
    ): UUID = writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
        val exec = tx.moduleExecutor()
        val effNow = tx.effNow
        val shadowPolicy = loadEntityShadowPolicy(exec, entityId)
        if (shadowPolicy.applicationFrozen) {
            throw Layer0Error("ERR_APPLICATION_FROZEN", "Entity '${entityId.value}' application is frozen (${shadowPolicy.freezeReasonCode})")
        }
        val seatInfo = tx.verifyActiveHumanSeatInfo(approver)
        val verifiedPrincipal = seatInfo.principalKeyId
        Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, entityId, "STATUTORY", attributedPeriod)
        tx.assertPeriodProvisioned(attributedPeriod)

        val plan = exec.queryModuleOwnedForUpdate(
            "approval_desk",
            "SELECT * FROM approval_desk.execution_plan WHERE entity_id = ? AND plan_id = ? FOR UPDATE",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, planId)
            },
        ) { rs ->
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
                "valid_from" to rs.getTimestamp("valid_from_utc").toInstant(),
                "valid_to" to rs.getTimestamp("valid_to_utc").toInstant(),
                "replay_verified" to rs.getBoolean("replay_verified"),
                "allowed_steps_json" to rs.getString("allowed_steps_json"),
            )
        }
        val tier = plan["tier"] as PlanTier
        val proposalId = plan["proposal_id"] as UUID
        val sp = loadProposalForUpdate(exec, entityId, proposalId)
        // PR30-B06: Strictly enforce PENDING_APPROVAL on staged_proposal so REJECTED / HELD_BY_UNWIND / SUPERSEDED_INVALIDATED proposals can never activate a plan!
        if (sp.status != "PENDING_APPROVAL") {
            throw Layer0Error(
                "ERR_PROPOSAL_NOT_PENDING",
                "Plan staged_proposal $proposalId status=${sp.status} (expected PENDING_APPROVAL)",
            )
        }
        if (sp.proposerPersonTokenId == approver.personTokenId || sp.proposerPrincipalKeyId == verifiedPrincipal) {
            throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "Plan approver cannot equal proposer")
        }
        val validTo = plan["valid_to"] as Instant
        if (effNow.isAfter(validTo)) {
            throw Layer0Error("ERR_PLAN_EXPIRED", "Execution plan $planId already expired at $validTo")
        }

        val planModuleId = sp.moduleId
        val ent = planModuleId?.let { loadEntitlementForRouter(exec, entityId, it) }
        if (planModuleId != null && (ent == null || ent.activationState != "LIVE" || !ent.evalPassed)) {
            throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module '$planModuleId' is not LIVE with eval_passed=true")
        }
        val isCfo = approver.seatId == "SEAT_CFO" ||
            seatInfo.seatCode.equals("CFO", ignoreCase = true) ||
            seatInfo.roleTags.any { it.equals("CFO", ignoreCase = true) }
        val steps = parsePlanSteps(plan["allowed_steps_json"] as String)
        val cap = plan["cap"] as Long
        val ccy = plan["ccy"] as String
        val planScale = plan["scale"] as Short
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
            if (ent != null && ent.autonomyPolicyClass == "OUTCOME_GATED_CRUTCH") {
                // G2-M11(d) + G3-B05(c): Require step.actionSpec (when present) to match step.recordType AND step.recordType to be graduated!
                val ungraduated = steps.firstOrNull { st ->
                    (st.actionSpec != null && st.actionSpec != st.recordType) || st.recordType !in ent.graduatedActionSpecs
                }
                if (ungraduated != null) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Crutch module '$planModuleId' step (recordType='${ungraduated.recordType}', actionSpec='${ungraduated.actionSpec}') is not graduated for Tier-A plan (graduated=${ent.graduatedActionSpecs}) (G3-B05)",
                    )
                }
            }
        } else {
            // M-03 + G3-B04(b,d): Zero isCfo/isModuleOwner bypass — EVERY Tier-B plan approver MUST satisfy BOTH
            // max_amount_minor AND max_24h_amount_minor for exact (currency_code, minor_unit_scale) with leg-derived 24h usage!
            val approverSeatId = approver.seatId
                ?: throw Layer0Error("ERR_EXCEEDS_AUTHORITY_CAP", "Missing seat_id for Tier-B plan authority check")
            val since24h = effNow.minus(Duration.ofHours(24))
            for (step in steps) {
                val matrixCaps = exec.queryReadOnly(
                    """
                    SELECT max_amount_minor, max_24h_amount_minor
                    FROM public.b3a_authority_matrix
                    WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ?
                      AND currency_code = ? AND minor_unit_scale = ? AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, approverSeatId)
                        ps.setString(3, step.packId)
                        ps.setString(4, step.recordType)
                        ps.setString(5, ccy)
                        ps.setShort(6, planScale)
                    },
                ) { rs -> if (!rs.next()) null else rs.getLong("max_amount_minor") to rs.getLong("max_24h_amount_minor") }
                    ?: throw Layer0Error(
                        "ERR_EXCEEDS_AUTHORITY_CAP",
                        "Seat '$approverSeatId' has no active b3a_authority_matrix entry for Tier-B plan step (${step.packId}/${step.recordType}/$ccy/scale=$planScale)",
                    )
                val (maxSingle, max24h) = matrixCaps
                if (cap > maxSingle || cap > max24h) {
                    throw Layer0Error(
                        "ERR_EXCEEDS_AUTHORITY_CAP",
                        "Tier-B plan cap $cap exceeds b3a_authority_matrix (single=$maxSingle, 24h=$max24h) for seat '$approverSeatId' on ${step.packId}/${step.recordType}",
                    )
                }
                val priorStepBig = queryPrior24hCommittedExposureBig(
                    exec = exec,
                    entityId = entityId,
                    seatId = approverSeatId,
                    packId = step.packId,
                    recordType = step.recordType,
                    currencyCode = ccy,
                    minorUnitScale = planScale,
                    since24h = since24h,
                    effNow = effNow,
                )
                val priorPlanBig = queryPrior24hCommittedExposureBig(
                    exec = exec,
                    entityId = entityId,
                    seatId = approverSeatId,
                    packId = "sys.core",
                    recordType = "sys.execution_plan",
                    currencyCode = ccy,
                    minorUnitScale = planScale,
                    since24h = since24h,
                    effNow = effNow,
                )
                val total24hBig = priorStepBig.add(priorPlanBig).add(BigInteger.valueOf(cap))
                if (total24hBig > BigInteger.valueOf(max24h)) {
                    throw Layer0Error(
                        "ERR_EXCEEDS_AUTHORITY_CAP",
                        "Tier-B 24h cumulative exposure $total24hBig exceeds max_24h_amount_minor $max24h for seat '$approverSeatId'",
                    )
                }
            }
        }
        if (tier == PlanTier.TIER_A_STANDALONE_5D) {
            if (!(plan["replay_verified"] as Boolean)) {
                throw Layer0Error("ERR_PLAN_5A_REQUIRES_5D_MANDATE", "TIER_A_STANDALONE_5D requires 12-month shadow replay")
            }
            // PR30-B10 + G3-B05(a): Require a post-fallback DB-sealed TWELVE_MONTH_REPLAY certificate per allowed step's (module_id, pack_id, action_spec)!
            val modId = planModuleId
                ?: throw Layer0Error("ERR_PLAN_5A_REQUIRES_5D_MANDATE", "TIER_A_STANDALONE_5D requires a concrete module_id")
            val latestFallback = exec.queryReadOnly(
                "SELECT MAX(triggered_at_utc) FROM approval_desk.a04_fallback_log WHERE entity_id = ? AND module_id = ?",
                binder = { ps -> ps.setString(1, entityId.value); ps.setString(2, modId) },
            ) { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
            for (step in steps) {
                val stepActionSpec = step.actionSpec ?: step.recordType
                val hasReplayCert = exec.queryReadOnly(
                    """
                    SELECT certified_at_utc
                    FROM approval_desk.a04_replay_certificate
                    WHERE entity_id = ?
                      AND module_id = ?
                      AND pack_id = ?
                      AND action_spec = ?
                      AND cert_kind = 'TWELVE_MONTH_REPLAY'
                    ORDER BY certified_at_utc DESC LIMIT 1
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, modId)
                        ps.setString(3, step.packId)
                        ps.setString(4, stepActionSpec)
                    },
                ) { rs ->
                    if (!rs.next()) {
                        false
                    } else {
                        val certAt = rs.getTimestamp(1).toInstant()
                        latestFallback == null || certAt.isAfter(latestFallback)
                    }
                }
                if (!hasReplayCert) {
                    throw Layer0Error(
                        "ERR_PLAN_5A_REQUIRES_5D_MANDATE",
                        "TIER_A_STANDALONE_5D requires an authoritative DB-sealed TWELVE_MONTH_REPLAY certificate for (module='$modId', pack='${step.packId}', action_spec='$stepActionSpec') (G3-B05)",
                    )
                }
            }
        }
        if (tier == PlanTier.TIER_A_MANDATE_CHILD) {
            val parentMandateId = plan["parent_mandate_id"] as String
            val parentValidFromSeq = verifyParentMandateContainment(
                exec = exec,
                entityId = entityId,
                parentMandateId = parentMandateId,
                aggregateCapMinor = cap,
                currencyCode = ccy,
                minorUnitScale = planScale,
                planValidToUtc = validTo,
                allowedSteps = steps,
                nowUtc = effNow,
            )
            assertCrutchGraduatedMandateBinding(
                moduleId = planModuleId,
                ent = ent,
                parentMandateId = parentMandateId,
                parentValidFromSeq = parentValidFromSeq,
                steps = steps,
            )
        }

        // PR30-B10: Bind currency, scale, parent mandate, validity window, and all allowed steps into signed WYSIWYS doc!
        val wysiwysDoc = buildPlanFirstWysiwysDoc(
            entityId = entityId,
            planId = planId,
            planTier = tier,
            aggregateCapMinor = cap,
            currencyCode = ccy,
            minorUnitScale = plan["scale"] as Short,
            parentMandateId = plan["parent_mandate_id"] as? String,
            validFromUtc = plan["valid_from"] as Instant,
            validToUtc = validTo,
            allowedSteps = steps,
        )
        val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
        val is5D = tier != PlanTier.TIER_B_DEPT_FRAMING
        if (is5D) {
            // CG4-AD-B04: Tier-A Plan-First requires cryptographic WebAuthn Passkey WYSIWYS assertion (boolean hw2faVerified bypass removed).
            val assertion = passkeyAssertion
                ?: throw Layer0Error("ERR_2FA_REQUIRED", "Tier-A Plan-First requires cryptographic Lane 5D WebAuthn Passkey WYSIWYS verification (CG4-AD-B04)")
            authService.verifyWebAuthnWysiwysInTx(
                exec, entityId, approver, verifiedPrincipal, wysiwysSha, assertion, expectedRpId, expectedOrigin, tlsVersion,
            )
        } else if (passkeyAssertion != null) {
            authService.verifyWebAuthnWysiwysInTx(
                exec, entityId, approver, verifiedPrincipal, wysiwysSha, passkeyAssertion, expectedRpId, expectedOrigin, tlsVersion,
            )
        }

        val payloadJson = CanonicalJson.serialize(
            mapOf("plan_id" to planId.toString(), "plan_tier" to tier.name, "aggregate_cap_minor" to cap),
        )
        val receipt = tx.commitEventWithAct(
            actKind = "SIGN:PLAN_FIRST",
            outcome = "COMMITTED",
            uiLaneLabel = if (is5D) "5D" else "5C",
            stagedProposalId = proposalId,
            signatureScope = if (is5D) "STANDING_RULE" else "SINGLE_ITEM",
            authorityBasis = if (is5D) "PLAN_FIRST_TIER_A_5D" else "PLAN_FIRST_TIER_B_5C",
            signerSawText = wysiwysDoc,
            signerSawSha256 = wysiwysSha,
            actor = approver.copy(principalKeyId = verifiedPrincipal, hw2faVerified = (passkeyAssertion != null)),
            occurredOn = effNow.atZone(KST).toLocalDate(),
            attributedPeriod = attributedPeriod,
            bookId = "STATUTORY",
            packId = "sys.core",
            recordType = "sys.execution_plan",
            recordId = planId,
            versionNo = 1,
            status = "ACTIVE_COMMITTED",
            compartmentId = "OPS",
            payloadJson = payloadJson,
        )
        val actId = receipt.actId
        val eventId = receipt.eventId
        val seq = receipt.recordedSeq

        tx.registerLifetimeQuotaPolicy(
            counterNamespace = "EXECUTION_PLAN",
            scopeKey = planId.toString(),
            limitMinor = cap,
            unitCode = ccy,
            unitScale = plan["scale"] as Short,
            breachAction = "BLOCK",
            parentScopeKey = plan["parent_mandate_id"] as? String,
            validToUtc = validTo,
            validFromSeq = seq,
            windowKind = "LIFETIME",
        )

        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            UPDATE approval_desk.execution_plan
            SET status = 'ACTIVE_COMMITTED', committed_event_id = ?, approval_act_id = ?, updated_at_utc = ?
            WHERE plan_id = ?
            """.trimIndent(),
        ) { ps ->
            ps.setObject(1, eventId)
            ps.setObject(2, actId)
            ps.setTimestamp(3, Timestamp.from(effNow))
            ps.setObject(4, planId)
        }
        tx.markProposalApprovedCommitted(proposalId)

        actId
    }

    /**
     * Executes a child call-off under an approved execution plan (M-03):
     * - Enforces locked 2-year rule (`ERR_PLAN_NOT_COMMITTED` if plan is PENDING_APPROVAL or HALTED_INTERRUPT).
     * - Enforces `ERR_PLAN_5A_REQUIRES_5D_MANDATE` if a Tier-B plan requests COMMIT_5A or parent mandate expired.
     * - Respects B-04 `shadow_year_5a_simulate` dry-run mode (0 live `event`/`ledger_leg` commits during shadow year).
     * - Atomically commits a REAL business `WriteGate` event (+ balanced legs if supplied), records `splitting_spend_ledger`
     *   & `object_intervention_log`, and consumes core LIFETIME `quota_ledger_entry`/`quota_counter` via `WriteGateTx`.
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
        attributedPeriod: PeriodId? = null,
        bookId: String = "STATUTORY",
        compartmentId: String = "OPS",
        legs: List<LedgerLegInput> = emptyList(),
        stepPayload: Map<String, Any?> = emptyMap(),
        taint: TaintEnvelope = TaintEnvelope(),
        itemId: String? = null,
        functionalKrwAmount: Long? = null,
    ): LaneRouteDecision {
        StaffAiAndSplittingGuard.assertNoDirectWorkspaceCommitOrSign(originSurface, "COMMIT")
        CanonicalJson.assertNoFloats(stepPayload)
        AntiSurveillanceAndF12Guard.assertNoSurveillanceOrPhase1HeldTelemetry(stepPayload, "plan_child.payload")
        CanonicalJson.assertStructuredPayloadOnly(stepPayload, "plan_child.payload")
        if (amountMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Plan child step amountMinor must be > 0, got $amountMinor")
        }
        WriteGate.assertBalancedLegs(legs)
        if (requestedLane !in setOf(ApprovalLane.COMMIT_5A, ApprovalLane.STAGE_5C_DEPT)) {
            throw Layer0Error(
                "ERR_PLAN_UNSUPPORTED_LANE",
                "Plan child execution only supports COMMIT_5A or STAGE_5C_DEPT (got $requestedLane)",
            )
        }

        val childRecordId = UUID.randomUUID()
        val preflightStageBundle = if (requestedLane == ApprovalLane.STAGE_5C_DEPT) {
            buildTierAPlanChildStageBundleIfEligible(
                entityId = entityId,
                planId = planId,
                actor = actor,
                partyId = partyId,
                amountMinor = amountMinor,
                unitPriceDriftBps = unitPriceDriftBps,
                nowUtc = nowUtc,
                attributedPeriod = attributedPeriod,
                bookId = bookId,
                compartmentId = compartmentId,
                legs = legs,
                stepPayload = stepPayload,
                taint = taint,
                itemId = itemId,
                childRecordId = childRecordId,
                functionalKrwAmount = functionalKrwAmount,
            )
        } else {
            null
        }
        val preStagedProposalId: UUID? = preflightStageBundle?.let { pendingStage ->
            writeGate.submit(pendingStage).stagedProposalId
                ?: throw Layer0Error("ERR_STAGE_PROPOSAL_FAILED", "Tier-A 5C child step failed to stage proposal")
        }

        try {
            return writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
                val exec = tx.moduleExecutor()
                val effNow = tx.effNow
                fun invalidatePreStagedInTxIfPresent(reason: String) {
                    val pid = preStagedProposalId ?: return
                    sealPlanChildCompensationInTx(tx, entityId, planId, pid, reason)
                }
            val shadowPolicy = loadEntityShadowPolicy(exec, entityId)
            if (shadowPolicy.applicationFrozen) {
                throw Layer0Error("ERR_APPLICATION_FROZEN", "Entity '${entityId.value}' application is frozen (${shadowPolicy.freezeReasonCode})")
            }
            when (actor.actorKind) {
                ActorKind.HUMAN -> tx.verifyActiveHumanSeat(actor)
                ActorKind.AGENT -> {
                    if (!isActorOrSponsorSeatActive(exec, entityId, actor, effNow)) {
                        throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Actor '${actor.actorId}' seat/sponsor holding is inactive or revoked")
                    }
                }
                else -> throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Unsupported actor kind '${actor.actorKind}' on plan child execution")
            }

            val plan = exec.queryModuleOwnedForUpdate(
                "approval_desk",
                """
                SELECT ep.plan_tier, ep.parent_mandate_id, ep.aggregate_cap_minor, ep.consumed_minor,
                       ep.currency_code, ep.minor_unit_scale, ep.allowed_steps_json,
                       ep.valid_from_utc, ep.valid_to_utc, ep.status, ep.committed_event_id,
                       sp.module_id, sp.bundle_payload_json->>'attributed_period' AS staged_period
                FROM approval_desk.execution_plan ep
                LEFT JOIN public.staged_proposal sp
                  ON sp.entity_id = ep.entity_id AND sp.proposal_id = ep.staged_proposal_id
                WHERE ep.entity_id = ? AND ep.plan_id = ?
                FOR UPDATE OF ep
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, planId)
                },
            ) { rs ->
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
                    "committed_event_id" to (rs.getObject("committed_event_id") as? UUID),
                    "module_id" to rs.getString("module_id"),
                    "staged_period" to rs.getString("staged_period"),
                )
            }
            if (plan["status"] != "ACTIVE_COMMITTED") {
                throw Layer0Error("ERR_PLAN_NOT_COMMITTED", "Locked B-11 rule: zero speculative work while plan $planId status=${plan["status"]}")
            }
            val tier = plan["tier"] as PlanTier
            // G2-B09(a): Reject unsupported lanes and honor explicit STAGE_5C_DEPT requests on Tier-A plans!
            if (requestedLane !in setOf(ApprovalLane.COMMIT_5A, ApprovalLane.STAGE_5C_DEPT)) {
                throw Layer0Error(
                    "ERR_PLAN_UNSUPPORTED_LANE",
                    "Plan child execution only supports COMMIT_5A or STAGE_5C_DEPT (got $requestedLane)",
                )
            }
            if (tier == PlanTier.TIER_B_DEPT_FRAMING && requestedLane == ApprovalLane.COMMIT_5A) {
                throw Layer0Error("ERR_PLAN_5A_REQUIRES_5D_MANDATE", "Tier-B 5C budget plan cannot unlock COMMIT_5A")
            }
            val effectiveLane = if (tier == PlanTier.TIER_B_DEPT_FRAMING || requestedLane == ApprovalLane.STAGE_5C_DEPT) {
                ApprovalLane.STAGE_5C_DEPT
            } else {
                ApprovalLane.COMMIT_5A
            }
            val planModuleId = plan["module_id"] as? String
            val planEnt = if (planModuleId != null) {
                val ent = loadEntitlementForRouter(exec, entityId, planModuleId)
                if (ent == null || ent.activationState != "LIVE" || !ent.evalPassed) {
                    throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module '$planModuleId' is not LIVE/eval_passed for plan child execution")
                }
                if (ent.evalRung == "RUNG_1_READ") {
                    throw Layer0Error("ERR_RUNG1_READ_ONLY_FORBIDDEN", "Module '$planModuleId' is locked at RUNG_1_READ and cannot execute plan steps")
                }
                if (effectiveLane == ApprovalLane.COMMIT_5A && ent.autonomyPolicyClass == "LAW_PHYSICS_PERMANENT") {
                    throw Layer0Error("ERR_A04_LAW_PHYSICS_PERMANENT_LOCK", "Module '$planModuleId' is LAW_PHYSICS_PERMANENT")
                }
                ent
            } else {
                null
            }
            val safeStepPayload: Map<String, Any?> = if (effectiveLane == ApprovalLane.COMMIT_5A) {
                UntaintedPayload.wrapOrThrow(stepPayload, taint).value
            } else {
                stepPayload
            }
            val validFrom = plan["valid_from"] as Instant
            val validTo = plan["valid_to"] as Instant
            if (effNow.isBefore(validFrom)) {
                throw Layer0Error("ERR_PLAN_NOT_YET_ACTIVE", "Plan $planId is not active until $validFrom")
            }
            if (effNow.isAfter(validTo)) {
                throw Layer0Error("ERR_PLAN_EXPIRED", "Plan $planId expired at $validTo")
            }
            data class ParentMandateRuntime(
                val mandateId: String,
                val validFromSeq: Long,
                val rollingCapMinor: Long,
                val windowKind: String,
                val currencyCode: String,
                val minorUnitScale: Short,
            )
            var parentMandateInfo: ParentMandateRuntime? = null
            if (tier == PlanTier.TIER_A_MANDATE_CHILD) {
                val parentMandateId = plan["parent_mandate_id"] as String
                val parentRow = exec.queryReadOnly(
                    """
                    SELECT valid_from_seq, valid_to_utc, rolling_cap_minor, window_kind, currency_code, minor_unit_scale
                    FROM public.b3a_blanket_mandate
                    WHERE entity_id = ? AND mandate_id = ? AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, parentMandateId)
                    },
                ) { rs ->
                    if (!rs.next()) {
                        null
                    } else {
                        val pValidTo = rs.getTimestamp("valid_to_utc")?.toInstant()
                        if (pValidTo != null && effNow.isAfter(pValidTo)) {
                            null
                        } else {
                            ParentMandateRuntime(
                                mandateId = parentMandateId,
                                validFromSeq = rs.getLong("valid_from_seq"),
                                rollingCapMinor = rs.getLong("rolling_cap_minor"),
                                windowKind = rs.getString("window_kind"),
                                currencyCode = rs.getString("currency_code"),
                                minorUnitScale = rs.getShort("minor_unit_scale"),
                            )
                        }
                    }
                } ?: throw Layer0Error("ERR_PLAN_5A_REQUIRES_5D_MANDATE", "Parent 5D mandate '$parentMandateId' is revoked or expired")
                parentMandateInfo = parentRow
            }

            @Suppress("UNCHECKED_CAST")
            val steps = plan["steps"] as List<PlanAllowedStep>
            val matchingStep = steps.firstOrNull { partyId in it.allowedPartyIds }
            if (matchingStep == null) {
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    "UPDATE approval_desk.execution_plan SET status = 'HALTED_INTERRUPT', updated_at_utc = ? WHERE plan_id = ?",
                ) { ps ->
                    ps.setTimestamp(1, Timestamp.from(effNow))
                    ps.setObject(2, planId)
                }
                invalidatePreStagedInTxIfPresent("PLAN_INTERRUPT_UNLISTED_COUNTERPARTY")
                return@withEntityChainTx LaneRouteDecision(
                    lane = ApprovalLane.STAGE_5C_DEPT,
                    cardPattern = CardPattern.STANDARD,
                    urgencyTier = UrgencyTier.CASH_BLOCKING,
                    reasonCode = "PLAN_INTERRUPT_UNLISTED_COUNTERPARTY",
                )
            }
            // G2-M11(d) + G3-B05(c): Require step.actionSpec (when present) to match matchingStep.recordType AND matchingStep.recordType to be graduated!
            if (effectiveLane == ApprovalLane.COMMIT_5A && planEnt != null && planEnt.autonomyPolicyClass == "OUTCOME_GATED_CRUTCH") {
                if ((matchingStep.actionSpec != null && matchingStep.actionSpec != matchingStep.recordType) ||
                    matchingStep.recordType !in planEnt.graduatedActionSpecs
                ) {
                    throw Layer0Error(
                        "ERR_A04_GRADUATION_BAR_UNMET",
                        "Crutch module '$planModuleId' step (recordType='${matchingStep.recordType}', actionSpec='${matchingStep.actionSpec}') fell back or is not graduated for COMMIT_5A (G3-B05)",
                    )
                }
            }
            if (tier == PlanTier.TIER_A_MANDATE_CHILD && planEnt != null && planEnt.autonomyPolicyClass == "OUTCOME_GATED_CRUTCH") {
                val pInfo = parentMandateInfo!!
                assertCrutchGraduatedMandateBinding(
                    moduleId = planModuleId,
                    ent = planEnt,
                    parentMandateId = pInfo.mandateId,
                    parentValidFromSeq = pInfo.validFromSeq,
                    steps = listOf(matchingStep),
                )
            }
            // G3-B05(d): Forbid cash legs (isCashLeg=true OR COA CASH account) on COMMIT_5A plan child execution!
            if (effectiveLane == ApprovalLane.COMMIT_5A) {
                val badCashLeg = legs.firstOrNull {
                    it.isCashLeg || isCoaCashAccount(exec, entityId, shadowPolicy.coaPackId, it.accountOrBinId)
                }
                if (badCashLeg != null) {
                    throw Layer0Error(
                        "ERR_PLAN_5A_CASH_LEG_FORBIDDEN",
                        "COMMIT_5A plan child execution forbids cash leg '${badCashLeg.accountOrBinId}' (isCashLeg=${badCashLeg.isCashLeg}) (G3-B05)",
                    )
                }
            }
            Bt05DisabledBranchGuard.detectDisabledBranch(
                moduleId = planModuleId.orEmpty(),
                recordType = matchingStep.recordType,
                extraMetadata = stepPayload,
                disabledBranches = shadowPolicy.disabledBranches,
                legs = legs,
            )?.let { branch ->
                Bt05DisabledBranchGuard.assertBranchEnabled(branch, shadowPolicy.disabledBranches)
            }
            // Commercial Act Art. 398 guard: post-approval related-party additions MUST block plan auto-execution before shadow-sim/COMMIT_5A!
            val stepSplitTarget = resolveAuthoritativeCounterpartiesAndContract(
                rootNode = null,
                legs = legs,
                callerCounterpartyId = partyId,
                callerContractId = matchingStep.masterContractId,
                extraPayload = stepPayload,
            )
            val stepCounterparties = linkedSetOf(CanonicalJson.normalizeNfc(partyId).trim()).apply {
                addAll(stepSplitTarget.counterparties)
            }
            for (cp in stepCounterparties) {
                val rpInterest = CommercialAct398Guard.lookupRelatedPartyInterest(exec, entityId, cp)
                if (rpInterest.isRelatedParty) {
                    throw Layer0Error(
                        "ERR_COMM398_RELATED_PARTY_REQUIRES_5D_BOARD",
                        "Commercial Act Art. 398 related-party '$cp' cannot auto-execute via plan child step; requires 5D board resolution",
                    )
                }
            }
            if (stepCounterparties.any { it !in matchingStep.allowedPartyIds }) {
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    "UPDATE approval_desk.execution_plan SET status = 'HALTED_INTERRUPT', updated_at_utc = ? WHERE plan_id = ?",
                ) { ps ->
                    ps.setTimestamp(1, Timestamp.from(effNow))
                    ps.setObject(2, planId)
                }
                invalidatePreStagedInTxIfPresent("PLAN_INTERRUPT_UNLISTED_COUNTERPARTY")
                return@withEntityChainTx LaneRouteDecision(
                    lane = ApprovalLane.STAGE_5C_DEPT,
                    cardPattern = CardPattern.STANDARD,
                    urgencyTier = UrgencyTier.CASH_BLOCKING,
                    reasonCode = "PLAN_INTERRUPT_UNLISTED_COUNTERPARTY",
                )
            }
            val ccy = plan["ccy"] as String
            val scale = plan["scale"] as Short
            // PR30-B04 + G2-B09(b): Bind every currency leg denomination AND minor_unit_scale to plan (ccy, scale)!
            val mismatchedLegCcy = legs.firstOrNull {
                it.resourceClass == "CURRENCY" &&
                    (it.amount.unitCode != ccy || it.amount.unitScale != scale)
            }
            if (mismatchedLegCcy != null) {
                throw Layer0Error(
                    "ERR_PLAN_CURRENCY_MISMATCH",
                    "Plan child leg currency/scale (${mismatchedLegCcy.amount.unitCode}/scale=${mismatchedLegCcy.amount.unitScale}) mismatches plan ($ccy/scale=$scale)",
                )
            }
            val effectiveAmountMinor = maxOf(amountMinor, sumPositiveTxnCurrencyExposure(legs, ccy))
            if (abs(unitPriceDriftBps.toLong()) > matchingStep.maxUnitPriceDriftBps.toLong() || effectiveAmountMinor > matchingStep.perStepCapMinor) {
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    "UPDATE approval_desk.execution_plan SET status = 'HALTED_INTERRUPT', updated_at_utc = ? WHERE plan_id = ?",
                ) { ps ->
                    ps.setTimestamp(1, Timestamp.from(effNow))
                    ps.setObject(2, planId)
                }
                invalidatePreStagedInTxIfPresent("PLAN_INTERRUPT_PRICE_OR_STEP_CAP_BREACH")
                return@withEntityChainTx LaneRouteDecision(
                    lane = ApprovalLane.STAGE_5C_DEPT,
                    cardPattern = CardPattern.STANDARD,
                    urgencyTier = UrgencyTier.CASH_BLOCKING,
                    reasonCode = "PLAN_INTERRUPT_PRICE_OR_STEP_CAP_BREACH",
                )
            }

            val effPeriod = attributedPeriod
                ?: (plan["staged_period"] as? String)?.let { PeriodId(it) }
                ?: PeriodId(effNow.atZone(KST).toLocalDate().toString().substring(0, 7))
            Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, entityId, bookId, effPeriod)
            for (legBook in legs.map { it.bookId }.distinct()) {
                if (legBook != bookId) {
                    Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, entityId, legBook, effPeriod)
                }
            }
            tx.assertPeriodProvisioned(effPeriod)

            val newConsumed = Math.addExact(plan["consumed"] as Long, effectiveAmountMinor)
            val cap = plan["cap"] as Long
            if (newConsumed > cap) {
                throw Layer0Error("ERR_PLAN_LIFETIME_CAP_EXCEEDED", "LIFETIME tranche $newConsumed exceeds plan cap $cap")
            }

            // PR30-B10: Reject conflicting itemId parameter vs stepPayload["item_id"]!
            val argItemId = itemId?.trim()?.takeIf { it.isNotEmpty() }
            val payloadItemId = safeStepPayload["item_id"]?.toString()?.trim()?.takeIf { it.isNotEmpty() }
            if (argItemId != null && payloadItemId != null && argItemId != payloadItemId) {
                throw Layer0Error(
                    "ERR_PLAN_ITEM_MISMATCH",
                    "Plan child itemId '$argItemId' contradicts stepPayload['item_id'] '$payloadItemId'",
                )
            }
            val effectiveItemId = argItemId ?: payloadItemId
            // G2-M11(d) + G3-M07: Validate leg item_ids AND reject blank item_id on item-bearing (INVENTORY_LOT) legs when allowedItemIds is non-empty!
            val legItemIds = legs.map { it.itemId.trim() }.filter { it.isNotEmpty() }
            val blankInventoryLeg = legs.any { it.resourceClass == "INVENTORY_LOT" && it.itemId.trim().isEmpty() }
            if (matchingStep.allowedItemIds.isNotEmpty() &&
                (effectiveItemId == null || effectiveItemId !in matchingStep.allowedItemIds || blankInventoryLeg || legItemIds.any { it !in matchingStep.allowedItemIds })
            ) {
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    "UPDATE approval_desk.execution_plan SET status = 'HALTED_INTERRUPT', updated_at_utc = ? WHERE plan_id = ?",
                ) { ps ->
                    ps.setTimestamp(1, Timestamp.from(effNow))
                    ps.setObject(2, planId)
                }
                invalidatePreStagedInTxIfPresent("PLAN_INTERRUPT_UNLISTED_ITEM")
                return@withEntityChainTx LaneRouteDecision(
                    lane = ApprovalLane.STAGE_5C_DEPT,
                    cardPattern = CardPattern.STANDARD,
                    urgencyTier = UrgencyTier.CASH_BLOCKING,
                    reasonCode = "PLAN_INTERRUPT_UNLISTED_ITEM",
                )
            }

            // B-05 + PR30-B04: Mandatory DB splitting-cap enforcement using authoritative functional KRW conversion!
            val effectiveStepContractId = stepSplitTarget.contractId ?: matchingStep.masterContractId
            val effectiveFunctionalKrw = resolveAuthoritativeFunctionalKrwExposure(
                currencyCode = ccy,
                nativeExposureMinor = effectiveAmountMinor,
                legs = legs,
                explicitFunctionalKrw = functionalKrwAmount,
                requireWhenCounterpartiesPresent = stepCounterparties.isNotEmpty(),
            )
            for (cp in stepCounterparties) {
                val rules = resolveMandatorySplittingPolicies(
                    exec = exec,
                    entityId = entityId,
                    counterpartyId = cp,
                    contractId = effectiveStepContractId,
                    req24hCap = null,
                    req30dCap = null,
                    packId = matchingStep.packId,
                    recordType = matchingStep.recordType,
                    currencyCode = ccy,
                    actor = actor,
                )
                for (rule in rules) {
                    StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                        exec = exec,
                        entityId = entityId,
                        counterpartyId = cp,
                        contractId = rule.contractScope,
                        functionalKrwMinor = effectiveFunctionalKrw,
                        rolling24hCapMinor = rule.rolling24hCapMinor,
                        rolling30dCapMinor = rule.rolling30dCapMinor,
                        actor = actor,
                        nowUtc = effNow,
                    )
                }
            }

            // B-04: In shadow year, Lane 5A plan child call-offs simulate ONLY (0 live event/ledger_leg writes).
            if (effectiveLane == ApprovalLane.COMMIT_5A && shadowPolicy.shadowYear5aSimulate) {
                val simId = recordLane5aSimulationInTx(
                    exec = exec,
                    entityId = entityId,
                    moduleId = planModuleId ?: "OPS-01",
                    recordType = matchingStep.recordType,
                    counterpartyId = partyId,
                    amountMinor = effectiveAmountMinor,
                    currencyCode = ccy,
                    matchedMandateId = plan["parent_mandate_id"] as? String ?: "PLAN:$planId",
                    taintOrigin = OriginTaint.INTERNAL_TRUSTED.name,
                    wouldCommit5a = true,
                    reasonCode = "SHADOW_YEAR_5A_SIMULATION_ONLY",
                    simulatedAtUtc = effNow,
                )
                return@withEntityChainTx LaneRouteDecision(
                    lane = ApprovalLane.STAGE_5C_DEPT,
                    cardPattern = CardPattern.STANDARD,
                    urgencyTier = UrgencyTier.ROUTINE,
                    matchedMandateId = plan["parent_mandate_id"] as? String,
                    reasonCode = "SHADOW_YEAR_5A_SIMULATION_ONLY",
                    simulatedOnly = true,
                    simulationLogId = simId,
                )
            }

            // G2-M11(d) + G3-B05(b) + G3-M07: Enforce parent 5D mandate currency/scale parity & rolling cap BEFORE committing/staging
            // (covering BOTH COMMIT_5A AND Tier-A STAGE_5C_DEPT child steps!).
            if (parentMandateInfo != null) {
                val pInfo = parentMandateInfo!!
                if (pInfo.currencyCode != ccy || pInfo.minorUnitScale != scale) {
                    throw Layer0Error(
                        "ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
                        "Parent 5D mandate '${pInfo.mandateId}' (${pInfo.currencyCode}/scale=${pInfo.minorUnitScale}) mismatches plan ($ccy/scale=$scale) (G3-B05)",
                    )
                }
                val pWindowStart = computeWindowStartUtc(pInfo.windowKind, effNow)
                val parentQuotaPrior = exec.queryReadOnly(
                    """
                    SELECT COALESCE(SUM(delta_minor), 0)
                    FROM public.quota_ledger_entry
                    WHERE entity_id = ? AND counter_namespace = 'BLANKET_MANDATE' AND scope_key = ?
                      AND unit_code = ? AND unit_scale = ? AND entry_kind = 'CONSUME'
                      AND recorded_at >= ? AND recorded_at <= ?
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, pInfo.mandateId)
                        ps.setString(3, ccy)
                        ps.setShort(4, scale)
                        ps.setTimestamp(5, Timestamp.from(pWindowStart))
                        ps.setTimestamp(6, Timestamp.from(effNow))
                    },
                ) { rs -> rs.next(); rs.getLong(1) }
                val parentProjected = try {
                    Math.addExact(parentQuotaPrior, effectiveAmountMinor)
                } catch (_: ArithmeticException) {
                    throw Layer0Error("ERR_CHILD_TRANCHE_EXCEEDS_PARENT", "Parent mandate rolling quota overflow")
                }
                if (parentProjected > pInfo.rollingCapMinor ||
                    !isWithinQuotaPolicy(exec, entityId, "BLANKET_MANDATE", pInfo.mandateId, ccy, effectiveAmountMinor, effNow, effNow, unitScale = scale)
                ) {
                    throw Layer0Error(
                        "ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
                        "Parent 5D mandate '${pInfo.mandateId}' rolling quota ($parentProjected) exceeds cap ${pInfo.rollingCapMinor}",
                    )
                }
            }

            if (effectiveLane == ApprovalLane.STAGE_5C_DEPT && tier != PlanTier.TIER_B_DEPT_FRAMING && preStagedProposalId == null) {
                throw Layer0Error(
                    "ERR_PLAN_CONCURRENT_STATE_CHANGE",
                    "Tier-A plan $planId became eligible concurrently during STAGE_5C_DEPT; retry to stage proposal before quota debit",
                )
            }
            if (preStagedProposalId != null) {
                val stagedStatus = exec.queryReadOnly(
                    "SELECT status FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?",
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setObject(2, preStagedProposalId)
                    },
                ) { rs -> if (rs.next()) rs.getString("status") else null }
                if (stagedStatus != "PENDING_APPROVAL") {
                    throw Layer0Error(
                        "ERR_PLAN_CONCURRENT_STATE_CHANGE",
                        "Pre-staged plan child proposal $preStagedProposalId is no longer PENDING_APPROVAL (status=$stagedStatus); aborting before STAGE:PLAN_CHILD_5C and quota debit",
                    )
                }
            }

            val nextStatus = if (newConsumed == cap) "EXHAUSTED" else "ACTIVE_COMMITTED"
            val mergedPayload = LinkedHashMap<String, Any?>(safeStepPayload).apply {
                put("plan_id", planId.toString())
                put("party_id", partyId)
                put("master_contract_id", matchingStep.masterContractId)
                put("amount_minor", effectiveAmountMinor)
                put("unit_price_drift_bps", unitPriceDriftBps)
                put("new_consumed_minor", newConsumed)
                if (preStagedProposalId != null) {
                    put("staged_proposal_id", preStagedProposalId.toString())
                }
            }
            val committed = tx.commitEventWithAct(
                actKind = if (effectiveLane == ApprovalLane.COMMIT_5A) "COMMIT:PLAN_CHILD_5A" else "STAGE:PLAN_CHILD_5C",
                outcome = "COMMITTED",
                uiLaneLabel = if (effectiveLane == ApprovalLane.COMMIT_5A) "5A" else "5C",
                stagedProposalId = if (effectiveLane == ApprovalLane.STAGE_5C_DEPT) preStagedProposalId else null,
                authorityBasis = "EXECUTION_PLAN_LIFETIME_QUOTA",
                actor = actor,
                occurredOn = effNow.atZone(KST).toLocalDate(),
                attributedPeriod = effPeriod,
                bookId = bookId,
                packId = matchingStep.packId,
                recordType = matchingStep.recordType,
                recordId = childRecordId,
                status = if (effectiveLane == ApprovalLane.COMMIT_5A) "COMMITTED" else "STAGED_5C",
                compartmentId = compartmentId,
                parentEventId = plan["committed_event_id"] as? UUID,
                payloadJson = CanonicalJson.serialize(mergedPayload),
                // PR30-B10: Preserve caller taint envelope on Tier-B 5C staged child events (never strip to clean TaintEnvelope()).
                taint = taint,
                legs = if (effectiveLane == ApprovalLane.COMMIT_5A) legs else emptyList(),
            )

            tx.consumeLifetimeQuotaTranche(
                counterNamespace = "EXECUTION_PLAN",
                scopeKey = planId.toString(),
                windowBucket = "LIFETIME",
                unitCode = ccy,
                unitScale = scale,
                deltaMinor = effectiveAmountMinor,
                recordedSeq = committed.recordedSeq,
                authorityActId = committed.actId,
            )
            // G2-M11(d) + G3-M07: Atomically debit parent 5D blanket mandate quota alongside child plan quota!
            if (parentMandateInfo != null) {
                val pInfo = parentMandateInfo!!
                tx.consumeLifetimeQuotaTranche(
                    counterNamespace = "BLANKET_MANDATE",
                    scopeKey = pInfo.mandateId,
                    windowBucket = pInfo.windowKind,
                    unitCode = ccy,
                    unitScale = scale,
                    deltaMinor = effectiveAmountMinor,
                    recordedSeq = committed.recordedSeq,
                    authorityActId = committed.actId,
                )
            }

            if (effectiveLane == ApprovalLane.COMMIT_5A) {
                for (cp in stepCounterparties) {
                    StaffAiAndSplittingGuard.recordSpendInTx(
                        exec = exec,
                        entityId = entityId,
                        counterpartyId = cp,
                        contractId = effectiveStepContractId,
                        recordType = matchingStep.recordType,
                        functionalKrwMinor = effectiveFunctionalKrw,
                        recordedAtUtc = effNow,
                        eventId = committed.eventId,
                        stagedProposalId = null,
                        authorityActId = committed.actId,
                    )
                }
            }

            recordObjectInterventionInTx(
                exec = exec,
                entityId = entityId,
                moduleId = planModuleId ?: "OPS-01",
                recordType = matchingStep.recordType,
                eventId = committed.eventId,
                attributedPeriod = effPeriod,
                interventionTag = "STANDARD",
                rationaleCode = if (effectiveLane == ApprovalLane.COMMIT_5A) "PLAN_CHILD_5A_COMMIT" else "PLAN_CHILD_5C_STAGE",
                wonDeltaMinor = effectiveAmountMinor,
                currencyCode = ccy,
                verifiedAcks = emptyList(),
                authorityActId = committed.actId,
                recordedAtUtc = effNow,
            )

            exec.executeModuleOwnedWrite(
                "approval_desk",
                "UPDATE approval_desk.execution_plan SET consumed_minor = ?, status = ?, updated_at_utc = ? WHERE plan_id = ?",
            ) { ps ->
                ps.setLong(1, newConsumed)
                ps.setString(2, nextStatus)
                ps.setTimestamp(3, Timestamp.from(effNow))
                ps.setObject(4, planId)
            }

            LaneRouteDecision(
                lane = effectiveLane,
                cardPattern = if (effectiveLane == ApprovalLane.COMMIT_5A) null else CardPattern.SIGN_BATCH,
                urgencyTier = UrgencyTier.ROUTINE,
                reasonCode = if (effectiveLane == ApprovalLane.COMMIT_5A) "PLAN_TIER_A_AUTO_5A" else "PLAN_TIER_B_STAGE_5C",
                committedEventId = committed.eventId,
                committedActId = committed.actId,
                stagedProposalId = preStagedProposalId,
            )
            }
        } catch (e: Throwable) {
            if (preStagedProposalId != null) {
                compensatePlanChildStagedProposal(entityId, planId, preStagedProposalId, nowUtc, e)
            }
            throw e
        }
    }

    private fun buildTierAPlanChildStageBundleIfEligible(
        entityId: EntityId,
        planId: UUID,
        actor: ActorRef,
        partyId: String,
        amountMinor: Long,
        unitPriceDriftBps: Int,
        nowUtc: Instant,
        attributedPeriod: PeriodId?,
        bookId: String,
        compartmentId: String,
        legs: List<LedgerLegInput>,
        stepPayload: Map<String, Any?>,
        taint: TaintEnvelope,
        itemId: String?,
        childRecordId: UUID,
        functionalKrwAmount: Long?,
    ): SubmitBundle? {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                val shadowPolicy = loadEntityShadowPolicy(conn, entityId)
                if (shadowPolicy.applicationFrozen) {
                    conn.commit()
                    return null
                }
                val lastRecordedAt = conn.prepareStatement(
                    "SELECT last_recorded_at FROM t3.entity_chain_head WHERE entity_id = ? AND chain_id = 'default'",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
                }
                val preflightNow = if (lastRecordedAt != null && nowUtc.isBefore(lastRecordedAt)) lastRecordedAt else nowUtc
                if (actor.actorKind !in setOf(ActorKind.HUMAN, ActorKind.AGENT) ||
                    !isActorOrSponsorSeatActive(conn, entityId, actor, preflightNow)
                ) {
                    conn.commit()
                    return null
                }
                val planRow = conn.prepareStatement(
                    """
                    SELECT ep.plan_tier, ep.parent_mandate_id, ep.aggregate_cap_minor, ep.consumed_minor,
                           ep.currency_code, ep.minor_unit_scale, ep.allowed_steps_json,
                           ep.valid_from_utc, ep.valid_to_utc, ep.status,
                           sp.module_id, sp.bundle_payload_json->>'attributed_period' AS staged_period
                    FROM approval_desk.execution_plan ep
                    LEFT JOIN public.staged_proposal sp
                      ON sp.entity_id = ep.entity_id AND sp.proposal_id = ep.staged_proposal_id
                    WHERE ep.entity_id = ? AND ep.plan_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, planId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) {
                            null
                        } else {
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
                                "staged_period" to rs.getString("staged_period"),
                            )
                        }
                    }
                }
                if (planRow == null || planRow["status"] != "ACTIVE_COMMITTED") {
                    conn.commit()
                    return null
                }
                val tier = planRow["tier"] as PlanTier
                if (tier == PlanTier.TIER_B_DEPT_FRAMING) {
                    conn.commit()
                    return null
                }
                val planModuleId = planRow["module_id"] as? String
                val planEnt = if (planModuleId != null) {
                    val ent = loadEntitlementForRouter(conn, entityId, planModuleId)
                    if (ent == null || ent.activationState != "LIVE" || !ent.evalPassed || ent.evalRung == "RUNG_1_READ") {
                        conn.commit()
                        return null
                    }
                    ent
                } else {
                    null
                }
                val validFrom = planRow["valid_from"] as Instant
                val validTo = planRow["valid_to"] as Instant
                if (preflightNow.isBefore(validFrom) || preflightNow.isAfter(validTo)) {
                    conn.commit()
                    return null
                }
                val parentMandateId = planRow["parent_mandate_id"] as? String
                if (parentMandateId == null) {
                    conn.commit()
                    return null
                }
                data class PreflightParentMandate(
                    val validFromSeq: Long,
                    val rollingCapMinor: Long,
                    val windowKind: String,
                    val currencyCode: String,
                    val minorUnitScale: Short,
                )
                val parentMandate = conn.prepareStatement(
                    """
                    SELECT valid_from_seq, valid_to_utc, rolling_cap_minor, window_kind, currency_code, minor_unit_scale
                    FROM public.b3a_blanket_mandate
                    WHERE entity_id = ? AND mandate_id = ? AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, parentMandateId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) {
                            null
                        } else {
                            val pValidTo = rs.getTimestamp("valid_to_utc")?.toInstant()
                            if (pValidTo != null && preflightNow.isAfter(pValidTo)) {
                                null
                            } else {
                                PreflightParentMandate(
                                    validFromSeq = rs.getLong("valid_from_seq"),
                                    rollingCapMinor = rs.getLong("rolling_cap_minor"),
                                    windowKind = rs.getString("window_kind"),
                                    currencyCode = rs.getString("currency_code"),
                                    minorUnitScale = rs.getShort("minor_unit_scale"),
                                )
                            }
                        }
                    }
                }
                if (parentMandate == null) {
                    conn.commit()
                    return null
                }
                @Suppress("UNCHECKED_CAST")
                val steps = planRow["steps"] as List<PlanAllowedStep>
                val matchingStep = steps.firstOrNull { partyId in it.allowedPartyIds }
                if (matchingStep == null) {
                    conn.commit()
                    return null
                }
                if (planEnt != null && planEnt.autonomyPolicyClass == "OUTCOME_GATED_CRUTCH") {
                    val binding = A04AutonomyEngine.parseGraduatedMandateBinding(planEnt.graduationEvidenceJson, matchingStep.recordType)
                    if (binding == null ||
                        binding.mandateId != parentMandateId ||
                        binding.mandateValidFromSeq != parentMandate.validFromSeq ||
                        binding.packId != matchingStep.packId
                    ) {
                        conn.commit()
                        return null
                    }
                }
                val disabledBranch = Bt05DisabledBranchGuard.detectDisabledBranch(
                    moduleId = planModuleId.orEmpty(),
                    recordType = matchingStep.recordType,
                    extraMetadata = stepPayload,
                    disabledBranches = shadowPolicy.disabledBranches,
                    legs = legs,
                )
                if (disabledBranch != null && disabledBranch in shadowPolicy.disabledBranches) {
                    conn.commit()
                    return null
                }
                val stepSplitTarget = resolveAuthoritativeCounterpartiesAndContract(
                    rootNode = null,
                    legs = legs,
                    callerCounterpartyId = partyId,
                    callerContractId = matchingStep.masterContractId,
                    extraPayload = stepPayload,
                )
                val stepCounterparties = linkedSetOf(CanonicalJson.normalizeNfc(partyId).trim()).apply {
                    addAll(stepSplitTarget.counterparties)
                }
                if (stepCounterparties.any { it !in matchingStep.allowedPartyIds }) {
                    conn.commit()
                    return null
                }
                for (cp in stepCounterparties) {
                    if (CommercialAct398Guard.lookupRelatedPartyInterest(conn, entityId, cp).isRelatedParty) {
                        conn.commit()
                        return null
                    }
                }
                val ccy = planRow["ccy"] as String
                val scale = planRow["scale"] as Short
                if (parentMandate.currencyCode != ccy || parentMandate.minorUnitScale != scale) {
                    conn.commit()
                    return null
                }
                val mismatchedLegCcy = legs.firstOrNull {
                    it.resourceClass == "CURRENCY" &&
                        (it.amount.unitCode != ccy || it.amount.unitScale != scale)
                }
                if (mismatchedLegCcy != null) {
                    conn.commit()
                    return null
                }
                val effectiveAmountMinor = maxOf(amountMinor, sumPositiveTxnCurrencyExposure(legs, ccy))
                if (abs(unitPriceDriftBps.toLong()) > matchingStep.maxUnitPriceDriftBps.toLong() ||
                    effectiveAmountMinor > matchingStep.perStepCapMinor
                ) {
                    conn.commit()
                    return null
                }
                val projectedConsumed = try {
                    Math.addExact(planRow["consumed"] as Long, effectiveAmountMinor)
                } catch (_: ArithmeticException) {
                    conn.commit()
                    return null
                }
                if (projectedConsumed > (planRow["cap"] as Long)) {
                    conn.commit()
                    return null
                }
                val argItemId = itemId?.trim()?.takeIf { it.isNotEmpty() }
                val payloadItemId = stepPayload["item_id"]?.toString()?.trim()?.takeIf { it.isNotEmpty() }
                if (argItemId != null && payloadItemId != null && argItemId != payloadItemId) {
                    conn.commit()
                    return null
                }
                val effectiveItemId = argItemId ?: payloadItemId
                val legItemIds = legs.map { it.itemId.trim() }.filter { it.isNotEmpty() }
                val blankInventoryLeg = legs.any { it.resourceClass == "INVENTORY_LOT" && it.itemId.trim().isEmpty() }
                if (matchingStep.allowedItemIds.isNotEmpty() &&
                    (effectiveItemId == null || effectiveItemId !in matchingStep.allowedItemIds || blankInventoryLeg || legItemIds.any { it !in matchingStep.allowedItemIds })
                ) {
                    conn.commit()
                    return null
                }
                val effPeriod = attributedPeriod
                    ?: (planRow["staged_period"] as? String)?.let { PeriodId(it) }
                    ?: PeriodId(preflightNow.atZone(KST).toLocalDate().toString().substring(0, 7))
                if (Wr01ClosedPeriodGuard.queryPeriodState(conn, entityId, bookId, effPeriod) != "OPEN") {
                    conn.commit()
                    return null
                }
                for (legBook in legs.map { it.bookId }.distinct()) {
                    if (legBook != bookId && Wr01ClosedPeriodGuard.queryPeriodState(conn, entityId, legBook, effPeriod) != "OPEN") {
                        conn.commit()
                        return null
                    }
                }
                val periodProvisioned = conn.prepareStatement("SELECT public.fn_period_partitions_provisioned(?)").use { ps ->
                    ps.setString(1, effPeriod.value)
                    ps.executeQuery().use { rs -> rs.next() && rs.getBoolean(1) }
                }
                if (!periodProvisioned) {
                    conn.commit()
                    return null
                }
                val effectiveStepContractId = stepSplitTarget.contractId ?: matchingStep.masterContractId
                val effectiveFunctionalKrw = try {
                    resolveAuthoritativeFunctionalKrwExposure(
                        currencyCode = ccy,
                        nativeExposureMinor = effectiveAmountMinor,
                        legs = legs,
                        explicitFunctionalKrw = functionalKrwAmount,
                        requireWhenCounterpartiesPresent = stepCounterparties.isNotEmpty(),
                    )
                } catch (_: Layer0Error) {
                    conn.commit()
                    return null
                }
                try {
                    for (cp in stepCounterparties.sorted()) {
                        val rules = resolveMandatorySplittingPolicies(
                            conn = conn,
                            entityId = entityId,
                            counterpartyId = cp,
                            contractId = effectiveStepContractId,
                            req24hCap = null,
                            req30dCap = null,
                            packId = matchingStep.packId,
                            recordType = matchingStep.recordType,
                            currencyCode = ccy,
                            actor = actor,
                        )
                        for (rule in rules) {
                            StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                                conn = conn,
                                entityId = entityId,
                                counterpartyId = cp,
                                contractId = rule.contractScope,
                                functionalKrwMinor = effectiveFunctionalKrw,
                                rolling24hCapMinor = rule.rolling24hCapMinor,
                                rolling30dCapMinor = rule.rolling30dCapMinor,
                                actor = actor,
                                nowUtc = preflightNow,
                            )
                        }
                    }
                } catch (_: Layer0Error) {
                    conn.commit()
                    return null
                }
                val pWindowStart = computeWindowStartUtc(parentMandate.windowKind, preflightNow)
                val parentQuotaPrior = conn.prepareStatement(
                    """
                    SELECT COALESCE(SUM(delta_minor), 0)
                    FROM public.quota_ledger_entry
                    WHERE entity_id = ? AND counter_namespace = 'BLANKET_MANDATE' AND scope_key = ?
                      AND unit_code = ? AND unit_scale = ? AND entry_kind = 'CONSUME'
                      AND recorded_at >= ? AND recorded_at <= ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, parentMandateId)
                    ps.setString(3, ccy)
                    ps.setShort(4, scale)
                    ps.setTimestamp(5, Timestamp.from(pWindowStart))
                    ps.setTimestamp(6, Timestamp.from(preflightNow))
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                val parentProjected = try {
                    Math.addExact(parentQuotaPrior, effectiveAmountMinor)
                } catch (_: ArithmeticException) {
                    conn.commit()
                    return null
                }
                if (parentProjected > parentMandate.rollingCapMinor ||
                    !isWithinQuotaPolicy(conn, entityId, "BLANKET_MANDATE", parentMandateId, ccy, effectiveAmountMinor, preflightNow, preflightNow, unitScale = scale)
                ) {
                    conn.commit()
                    return null
                }
                val stagedPayload = LinkedHashMap<String, Any?>(stepPayload).apply {
                    put("plan_child_stage_5c", true)
                    put("plan_id", planId.toString())
                    put("party_id", partyId)
                    put("master_contract_id", matchingStep.masterContractId)
                    put("amount_minor", effectiveAmountMinor)
                    put("unit_price_drift_bps", unitPriceDriftBps)
                }
                conn.commit()
                return SubmitBundle(
                    entityId = entityId,
                    actor = actor,
                    packId = matchingStep.packId,
                    moduleId = planModuleId ?: "OPS-01",
                    recordType = matchingStep.recordType,
                    recordId = childRecordId,
                    occurredOn = preflightNow.atZone(KST).toLocalDate(),
                    attributedPeriod = effPeriod,
                    bookId = bookId,
                    compartmentId = compartmentId,
                    stageAsProposal = true,
                    uiLaneLabel = "5C",
                    exposureMinor = effectiveAmountMinor,
                    currencyCode = ccy,
                    payload = stagedPayload,
                    taint = taint,
                    legs = legs,
                    nowUtc = nowUtc,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    private fun sealPlanChildCompensationInTx(
        tx: WriteGate.WriteGateTx,
        entityId: EntityId,
        planId: UUID,
        proposalId: UUID,
        reason: String,
    ) {
        val currentStatus = tx.moduleExecutor().queryReadOnly(
            "SELECT status FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, proposalId)
            },
        ) { rs -> if (rs.next()) rs.getString("status") else null }
        if (currentStatus != "PENDING_APPROVAL") {
            return
        }
        val updated = tx.invalidateProposalCas(proposalId)
        if (updated == 0) {
            return
        }
        val compSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "action" to "PLAN_CHILD_5C_STAGE_COMPENSATED",
                    "plan_id" to planId.toString(),
                    "proposal_id" to proposalId.toString(),
                    "reason" to reason,
                ),
            ),
        )
        tx.sealAct(
            bundleSha256 = compSha,
            actKind = "SYS:PLAN_CHILD_5C_STAGE_COMPENSATED",
            outcome = "COMPENSATED",
            uiLaneLabel = "5C",
            committedIds = listOf(proposalId.toString()),
            stagedProposalId = proposalId,
            authorityBasis = "PLAN_CHILD_COMPENSATION",
            actor = ActorRef(ActorKind.SYSTEM_SCHEDULER, "system:plan_child_compensator"),
            actPayloadSha256 = compSha,
            bumpRecordedSeq = false,
        )
    }

    private fun compensatePlanChildStagedProposal(
        entityId: EntityId,
        planId: UUID,
        proposalId: UUID,
        nowUtc: Instant,
        cause: Throwable,
    ) {
        runCatching {
            writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { compTx ->
                sealPlanChildCompensationInTx(
                    compTx,
                    entityId,
                    planId,
                    proposalId,
                    cause.message ?: cause::class.java.simpleName,
                )
            }
        }.onFailure { compErr -> cause.addSuppressed(compErr) }
    }

    // =========================================================================
    // 6. Card Type 4 (Options-First: persists declined_options_json[] + outcome_watch_json)
    // =========================================================================

    fun signOptionsFirstCard(req: OptionsFirstSignRequest): OptionsFirstSignResult {
        Bt05DisabledBranchGuard.detectDisabledBranch(req.moduleId, req.recordType, emptyMap(), emptySet())?.let { branch ->
            Bt05DisabledBranchGuard.assertBranchEnabled(branch)
        }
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
        WriteGate.assertBalancedLegs(chosen.legs)

        return writeGate.withEntityChainTx(req.entityId, requestedNowUtc = req.nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            val effNow = tx.effNow
            val shadowPolicy = loadEntityShadowPolicy(exec, req.entityId)
            if (shadowPolicy.applicationFrozen) {
                throw Layer0Error("ERR_APPLICATION_FROZEN", "Entity '${req.entityId.value}' application is frozen (${shadowPolicy.freezeReasonCode})")
            }
            val seatInfo = tx.verifyActiveHumanSeatInfo(req.actor)
            val verifiedPrincipal = seatInfo.principalKeyId
            val managerCompartments = seatInfo.compartments

            val sp = loadProposalForUpdate(exec, req.entityId, req.proposalId)
            if (sp.status != "PENDING_APPROVAL") {
                throw Layer0Error("ERR_PROPOSAL_NOT_PENDING", "Proposal ${req.proposalId} status=${sp.status}")
            }
            // G2-M11(c) + G3-B07: Reject ALL dedicated-endpoint system record types and Card 5U unwind proposals on generic Card 1 & Card 4!
            if (sp.recordType in DEDICATED_ENDPOINT_SYSTEM_RECORD_TYPES || sp.isUnwindCard) {
                throw Layer0Error(
                    "ERR_USE_DEDICATED_CARD_ENDPOINT",
                    "Proposal ${req.proposalId} (recordType='${sp.recordType}', isUnwindCard=${sp.isUnwindCard}) must be processed via its dedicated workflow endpoint (G3-B07)",
                )
            }
            if (sp.proposalContentSha256 != req.expectedContentSha256) {
                throw Layer0Error("ERR_WYSIWYS_MISMATCH", "Stale UI content digest for Options-First proposal ${req.proposalId}")
            }
            if (sp.proposerPersonTokenId == req.actor.personTokenId || sp.proposerPrincipalKeyId == verifiedPrincipal) {
                throw Layer0Error("ERR_MAKER_CHECKER_VIOLATION", "maker == checker on Options-First card")
            }

            val rootNode = CanonicalJson.mapper.readTree(sp.bundlePayloadJson)
            assertPlanChild5cStageCommittedInTx(exec, req.entityId, req.proposalId, rootNode)
            val stagedPeriodStr = rootNode.get("attributed_period")?.asText()
            val stagedBookId = rootNode.get("book_id")?.asText() ?: req.bookId
            val effectivePeriod = if (stagedPeriodStr != null) PeriodId(stagedPeriodStr) else req.attributedPeriod
            val effectiveBookId = stagedBookId

            Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, req.entityId, req.bookId, req.attributedPeriod)
            Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, req.entityId, effectiveBookId, effectivePeriod)
            // PR30-B10 + G2-B04: Check closed-period lock for EVERY distinct leg bookId against effectivePeriod!
            for (legBook in chosen.legs.map { it.bookId }.distinct()) {
                if (legBook != effectiveBookId) {
                    Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(exec, req.entityId, legBook, effectivePeriod)
                }
            }
            tx.assertPeriodProvisioned(effectivePeriod)

            // Validate caller counterparty/contract binding against staged proposal before options-staging check.
            val splitTarget = resolveAuthoritativeCounterpartiesAndContract(
                rootNode = rootNode,
                legs = chosen.legs,
                callerCounterpartyId = req.counterpartyId,
                callerContractId = req.contractId,
                extraPayload = chosen.payload,
            )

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

            // PR30-B10 + G3-M08: Card 4 REQUIRES a staged preflighted `options` array binding BOTH chosen AND ALL declined options!
            val stagedOptionsNode = rootNode.get("payload")?.get("options")?.takeIf { it.isArray }
                ?: rootNode.get("options")?.takeIf { it.isArray }
                ?: throw Layer0Error(
                    "ERR_OPTIONS_NOT_STAGED",
                    "Card Type 4 Options-First proposal ${req.proposalId} must carry a staged preflighted 'options' array (G3-M08)",
                )
            if (stagedOptionsNode.size() != req.options.size) {
                throw Layer0Error(
                    "ERR_WYSIWYS_MISMATCH",
                    "Options-First candidate count (${req.options.size}) diverges from staged options count (${stagedOptionsNode.size()}) (G3-M08)",
                )
            }
            val stagedByCode = linkedMapOf<String, com.fasterxml.jackson.databind.JsonNode>()
            for (optNode in stagedOptionsNode) {
                val code = optNode.takeIf { it.isObject }?.get("option_code")?.takeIf { it.isTextual }?.asText()?.trim()
                if (code.isNullOrEmpty() || code in stagedByCode) {
                    throw Layer0Error("ERR_WYSIWYS_MISMATCH", "Malformed or duplicate option_code in staged proposal options (G3-M08)")
                }
                stagedByCode[code] = optNode
            }
            for (cand in req.options) {
                val matchedStaged = stagedByCode[cand.optionCode]
                    ?: throw Layer0Error(
                        "ERR_WYSIWYS_MISMATCH",
                        "Option '${cand.optionCode}' does not exist in staged proposal options (G3-M08)",
                    )
                val stagedPayloadNode = matchedStaged.get("payload")
                if (stagedPayloadNode != null && !stagedPayloadNode.isNull) {
                    val expectedPayloadJson = CanonicalJson.serialize(
                        CanonicalJson.mapper.convertValue(stagedPayloadNode, Map::class.java),
                    )
                    val actualPayloadJson = CanonicalJson.serialize(cand.payload)
                    if (expectedPayloadJson != actualPayloadJson) {
                        throw Layer0Error(
                            "ERR_WYSIWYS_MISMATCH",
                            "Option '${cand.optionCode}' payload diverges from staged proposal option payload (G3-M08)",
                        )
                    }
                } else if (cand.payload.isNotEmpty()) {
                    throw Layer0Error(
                        "ERR_WYSIWYS_MISMATCH",
                        "Option '${cand.optionCode}' supplies unstaged payload not present on staged proposal option (G3-M08)",
                    )
                }
                val stagedLegsNode = matchedStaged.get("legs")
                if (stagedLegsNode != null && stagedLegsNode.isArray) {
                    val stagedOptionLegs = parseStagedLegs(stagedLegsNode)
                    if (stagedOptionLegs != cand.legs) {
                        throw Layer0Error(
                            "ERR_WYSIWYS_MISMATCH",
                            "Option '${cand.optionCode}' legs diverge from staged proposal option legs (G3-M08)",
                        )
                    }
                } else if (cand.legs.isNotEmpty()) {
                    throw Layer0Error(
                        "ERR_WYSIWYS_MISMATCH",
                        "Option '${cand.optionCode}' supplies unstaged legs not present on staged proposal option (G3-M08)",
                    )
                }
                val stagedPreflight = matchedStaged.get("preflight_bundle_sha256")?.takeIf { it.isTextual }?.asText()
                if (stagedPreflight != null && stagedPreflight != cand.preflightBundleSha256) {
                    throw Layer0Error(
                        "ERR_WYSIWYS_MISMATCH",
                        "Option '${cand.optionCode}' preflightBundleSha256 diverges from staged proposal option (G3-M08)",
                    )
                }
                val stagedImpact = matchedStaged.get("won_impact_minor")?.takeIf { it.isIntegralNumber }?.asLong()
                if (stagedImpact != null && stagedImpact != cand.wonImpactMinor) {
                    throw Layer0Error(
                        "ERR_WYSIWYS_MISMATCH",
                        "Option '${cand.optionCode}' wonImpactMinor (${cand.wonImpactMinor}) diverges from staged ($stagedImpact) (G3-M08)",
                    )
                }
            }

            val effectiveModuleId = sp.moduleId ?: req.moduleId
            Bt05DisabledBranchGuard.detectDisabledBranch(
                moduleId = effectiveModuleId,
                recordType = sp.recordType,
                extraMetadata = chosen.payload,
                disabledBranches = shadowPolicy.disabledBranches,
                legs = chosen.legs,
            )?.let { branch ->
                Bt05DisabledBranchGuard.assertBranchEnabled(branch, shadowPolicy.disabledBranches)
            }
            val optScale = resolveProposalCurrencyScale(sp.currencyCode, chosen.legs)
            val legDebitExposure = if (sp.currencyCode == "KRW") {
                sumPositiveCurrencyExposure(chosen.legs)
            } else {
                sumPositiveTxnCurrencyExposure(chosen.legs, sp.currencyCode)
            }
            if (chosen.wonImpactMinor == Long.MIN_VALUE) {
                throw Layer0Error("ERR_INVALID_AMOUNT", "chosen.wonImpactMinor Long.MIN_VALUE overflow")
            }
            val effectiveExposure = maxOf(sp.exposureMinor, abs(chosen.wonImpactMinor), legDebitExposure)
            verifyEntitlementAndAuthorityMatrixInTx(
                exec = exec,
                entityId = req.entityId,
                moduleId = effectiveModuleId,
                packId = sp.primaryPackId,
                recordType = sp.recordType,
                currencyCode = sp.currencyCode,
                minorUnitScale = optScale,
                exposureMinor = effectiveExposure,
                actor = req.actor,
                seatInfo = seatInfo,
                effNow = effNow,
            )

            if (checkCasDriftAndInvalidateInTx(tx, req.entityId, sp, req.actor.copy(principalKeyId = verifiedPrincipal))) {
                tx.commitEarlyAndThrow(
                    Layer0Error(
                        "ERR_CAS_RECORD_HEAD_MUTATED",
                        "record_head mutated concurrently for Options-First proposal ${req.proposalId}",
                    ),
                )
            }

            val combinedRequiredAcks = LinkedHashSet<HighRiskCheckField>(req.requiredHighRiskChecks)
            for (ackKey in sp.requiredHighRiskAcks) {
                val matched = HighRiskCheckField.entries.firstOrNull { it.ackKey == ackKey || it.name == ackKey }
                    ?: throw Layer0Error(
                        "ERR_UNKNOWN_HIGH_RISK_ACK_KEY",
                        "Unknown required high-risk acknowledgement key '$ackKey' on Options-First proposal ${req.proposalId} (PR30-B10)",
                    )
                combinedRequiredAcks.add(matched)
            }
            AntiSurveillanceAndF12Guard.assertHighRiskChecksSatisfied(combinedRequiredAcks, req.highRiskConfirmations)

            val counterparties = splitTarget.counterparties
            var isRelatedParty398 = false
            val optRecusedSeats = hashSetOf<String>()
            for (cp in counterparties) {
                val rpInterest = CommercialAct398Guard.lookupRelatedPartyInterest(exec, req.entityId, cp)
                if (rpInterest.isRelatedParty) {
                    isRelatedParty398 = true
                    optRecusedSeats.addAll(rpInterest.interestedSeatIds)
                    CommercialAct398Guard.assertNotRecused(rpInterest, req.actor, verifiedPrincipal)
                    assertComm398QuorumApprovedInTx(
                        exec = exec,
                        entityId = req.entityId,
                        proposalId = req.proposalId,
                        counterpartyId = cp,
                        expectedProposalContentSha256 = sp.proposalContentSha256,
                        expectedExposureMinor = effectiveExposure,
                        expectedCurrencyCode = sp.currencyCode,
                    )
                }
            }
            if (isRelatedParty398) {
                val isCfoApprover = req.actor.seatId == "SEAT_CFO" ||
                    seatInfo.seatCode.equals("CFO", ignoreCase = true) ||
                    seatInfo.roleTags.any { it.equals("CFO", ignoreCase = true) }
                val cfoIsRecused = "SEAT_CFO" in optRecusedSeats
                val isDisinterestedBoardExec = cfoIsRecused && (
                    req.actor.seatId in setOf("SEAT_CEO", "SEAT_DIR_IND") ||
                        seatInfo.seatCode.uppercase() in setOf("CEO", "DIR_IND", "DIRECTOR") ||
                        seatInfo.roleTags.any { it.equals("BOARD_DIRECTOR", ignoreCase = true) }
                    )
                if (!isCfoApprover && !isDisinterestedBoardExec) {
                    throw Layer0Error(
                        "ERR_CFO_5D_REQUIRED",
                        "Commercial Act Art. 398 related-party 5D Options-First commit requires active CFO seat authority (got '${req.actor.seatId}') (G3-B06)",
                    )
                }
            }
            // PR30-B04: Enforce authoritative functional KRW conversion on Card 4 Options-First splitting guard!
            val effectiveContractId = splitTarget.contractId
            val effectiveFunctionalKrw = resolveAuthoritativeFunctionalKrwExposure(
                currencyCode = sp.currencyCode,
                nativeExposureMinor = effectiveExposure,
                legs = chosen.legs,
                explicitFunctionalKrw = req.functionalKrwAmount,
                requireWhenCounterpartiesPresent = counterparties.isNotEmpty() && effectiveExposure > 0L,
            )
            if (effectiveFunctionalKrw > 0L) {
                for (cp in counterparties) {
                    val rules = resolveMandatorySplittingPolicies(
                        exec = exec,
                        entityId = req.entityId,
                        counterpartyId = cp,
                        contractId = effectiveContractId,
                        req24hCap = req.rolling24hCapMinor,
                        req30dCap = req.rolling30dCapMinor,
                        packId = sp.primaryPackId,
                        recordType = sp.recordType,
                        currencyCode = sp.currencyCode,
                        actor = req.actor,
                    )
                    for (rule in rules) {
                        StaffAiAndSplittingGuard.assertNoTransactionSplitting(
                            exec = exec,
                            entityId = req.entityId,
                            counterpartyId = cp,
                            contractId = rule.contractScope,
                            functionalKrwMinor = effectiveFunctionalKrw,
                            rolling24hCapMinor = rule.rolling24hCapMinor,
                            rolling30dCapMinor = rule.rolling30dCapMinor,
                            actor = req.actor,
                            nowUtc = effNow,
                        )
                    }
                }
            }

            val draftTaint = parseTaintEnvelope(sp.taintEnvelopeJson)
            val envelopesJson = rootNode.get("staged_text_envelopes")?.let { CanonicalJson.mapper.writeValueAsString(it) } ?: "{}"
            val effectiveInterventionTag = if (sp.isSpotOverride) "SPOT_OVERRIDE" else "STANDARD"
            // G2-B05: Cryptographically bind chosen.payload, chosen.legs, and req.outcomeWatch into Card 4 WYSIWYS!
            val wysiwysDoc = buildOptionsFirstWysiwysDoc(
                entityId = req.entityId,
                proposalId = req.proposalId,
                proposalContentSha256 = sp.proposalContentSha256,
                chosen = chosen,
                declined = declined,
                outcomeWatch = req.outcomeWatch,
                rationaleCode = req.rationaleCode,
            )
            val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
            // CG4-AD-B04 + CG4-AD-B05: Escalate in-tx §398 to 5D+2FA and require cryptographic WebAuthn WYSIWYS.
            val needs2fa = sp.requires2fa || sp.uiLaneLabel == "5D" || sp.isSpotOverride || isRelatedParty398
            if (needs2fa) {
                val assertion = req.passkeyAssertion
                    ?: throw Layer0Error(
                        "ERR_2FA_REQUIRED",
                        "High-cap 5D / SPOT_OVERRIDE / Art. 398 Options-First card requires cryptographic WebAuthn Passkey WYSIWYS verification (CG4-AD-B04)",
                    )
                authService.verifyWebAuthnWysiwysInTx(
                    exec, req.entityId, req.actor, verifiedPrincipal, wysiwysSha, assertion,
                    req.expectedRpId, req.expectedOrigin, req.tlsVersion,
                )
            } else if (req.passkeyAssertion != null) {
                authService.verifyWebAuthnWysiwysInTx(
                    exec, req.entityId, req.actor, verifiedPrincipal, wysiwysSha, req.passkeyAssertion,
                    req.expectedRpId, req.expectedOrigin, req.tlsVersion,
                )
            }

            val recId = sp.recordId ?: UUID.randomUUID()
            val payloadMap = LinkedHashMap<String, Any?>(chosen.payload).apply {
                put("chosen_option_code", chosen.optionCode)
                put("won_impact_minor", chosen.wonImpactMinor)
                put("margin_bps_delta", chosen.marginBpsDelta)
                put("rationale_code", req.rationaleCode)
            }
            val payloadJson = CanonicalJson.serialize(payloadMap)
            val declinedJson = CanonicalJson.serialize(declined.map { it.toCanonicalMap() })
            val outcomeWatchJson = CanonicalJson.serialize(req.outcomeWatch.toCanonicalMap())
            val receipt = tx.commitEventWithAct(
                bundleSha256 = sp.proposalContentSha256,
                actKind = "SIGN:OPTIONS_FIRST",
                outcome = "COMMITTED",
                uiLaneLabel = if (needs2fa) "5D" else sp.uiLaneLabel,
                stagedProposalId = req.proposalId,
                signatureScope = "SINGLE_ITEM",
                authorityBasis = "OPTIONS_FIRST_DECISION",
                signerSawText = wysiwysDoc,
                signerSawSha256 = wysiwysSha,
                highRiskAcksJson = CanonicalJson.serialize(req.highRiskConfirmations.toCanonicalMap()),
                actor = req.actor.copy(principalKeyId = verifiedPrincipal, hw2faVerified = (req.passkeyAssertion != null)),
                occurredOn = effNow.atZone(KST).toLocalDate(),
                attributedPeriod = effectivePeriod,
                bookId = effectiveBookId,
                packId = sp.primaryPackId,
                recordType = sp.recordType,
                recordId = recId,
                status = "APPROVED_COMMITTED",
                compartmentId = stagedCompartment,
                declinedOptionsJson = declinedJson,
                outcomeWatchJson = outcomeWatchJson,
                interventionTag = effectiveInterventionTag,
                payloadJson = payloadJson,
                textEnvelopesJson = envelopesJson,
                taint = draftTaint,
                legs = chosen.legs,
            )
            val actId = receipt.actId
            val eventId = receipt.eventId
            tx.rebindStagedFieldKeys(req.proposalId, eventId)
            tx.markProposalApprovedCommitted(req.proposalId)

            if (effectiveFunctionalKrw > 0L) {
                for (cp in counterparties) {
                    StaffAiAndSplittingGuard.recordSpendInTx(
                        exec = exec,
                        entityId = req.entityId,
                        counterpartyId = cp,
                        contractId = effectiveContractId,
                        recordType = sp.recordType,
                        functionalKrwMinor = effectiveFunctionalKrw,
                        recordedAtUtc = effNow,
                        eventId = eventId,
                        stagedProposalId = req.proposalId,
                        authorityActId = actId,
                    )
                }
            }
            recordObjectInterventionInTx(
                exec = exec,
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
                exec = exec,
                entityId = req.entityId,
                dateKst = effNow.atZone(KST).toLocalDate(),
                moduleId = sp.moduleId ?: req.moduleId,
                urgencyTier = UrgencyTier.valueOf(sp.urgencyTier),
                cardType = CardPattern.OPTIONS_FIRST,
                clearedDelta = 1,
            )
            OptionsFirstSignResult(
                t3ActId = actId,
                eventId = eventId,
                chosenOptionCode = chosen.optionCode,
                declinedOptionCodes = declined.map { it.optionCode },
                wysiwysSha256 = wysiwysSha,
            )
        }
    }

    // =========================================================================
    // 7. Card 5U: r2d Minimal Accounting/AP Cascade Unwind (3-Graph + 9-Ground VAT + 3-State Payout)
    // =========================================================================

    private fun isVatRecordType(recordType: String): Boolean {
        val low = recordType.lowercase()
        return low.contains("vat") || low.contains("etax") || low.contains("tax_invoice")
    }

    private fun isVatAccountCode(accountCode: String): Boolean {
        val up = accountCode.trim().uppercase()
        return up.startsWith("1350") || up.startsWith("2550") || up.contains("VAT")
    }

    private fun expandGraphAFailClosed(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        seeds: Collection<UUID>,
    ): Set<UUID> {
        if (seeds.isEmpty()) return emptySet()
        val discovered = linkedSetOf<UUID>()
        discovered.addAll(seeds)
        var pass = 0
        while (pass < 6) {
            pass++
            val before = discovered.size
            val seedArr = discovered.toTypedArray()

            // 1. Recursive parent_event_id lineage (fail closed if depth exceeds 10).
            exec.queryReadOnly(
                """
                WITH RECURSIVE lineage(ev_id, depth, path) AS (
                    SELECT event_id, 0, ARRAY[event_id]
                    FROM public.event
                    WHERE entity_id = ? AND event_id = ANY(?)
                    UNION ALL
                    SELECT e.event_id, l.depth + 1, l.path || e.event_id
                    FROM public.event e
                    JOIN lineage l ON e.parent_event_id = l.ev_id
                    WHERE e.entity_id = ? AND l.depth < 11 AND NOT (e.event_id = ANY(l.path))
                )
                SELECT ev_id, depth FROM lineage ORDER BY depth ASC
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, entityId.value)
                    ps.setArray(2, exec.createArrayOf("uuid", seedArr))
                    ps.setString(3, entityId.value)
                },
            ) { rs ->
                while (rs.next()) {
                    if (rs.getInt("depth") > 10) {
                        throw Layer0Error("ERR_R2D_TRAVERSAL_BOUND_EXCEEDED", "Graph A parent_event_id lineage exceeded max depth 10")
                    }
                    discovered.add(rs.getObject("ev_id") as UUID)
                }
            }

            // 2. Recursive public.record_link traversal (fail closed if depth exceeds 10).
            // G3-B11: Exclude c.depth = 0 from (record_type, record_id) sibling expansion so unwinding v2 NEVER pulls in
            // earlier valid v1 events on the same record, and carry source min_seq across causal record_link hops!
            val currentArr = discovered.toTypedArray()
            exec.queryReadOnly(
                """
                WITH RECURSIVE rl_chain(rec_type, rec_id, min_seq, depth, path) AS (
                    SELECT e.record_type, e.record_id, MIN(e.recorded_seq), 0, ARRAY[e.record_type || ':' || e.record_id::text]
                    FROM public.event e
                    WHERE e.entity_id = ? AND e.event_id = ANY(?)
                    GROUP BY e.record_type, e.record_id
                    UNION ALL
                    SELECT rl.to_record_type, rl.to_record_id, c.min_seq, c.depth + 1, c.path || (rl.to_record_type || ':' || rl.to_record_id::text)
                    FROM public.record_link rl
                    JOIN rl_chain c
                      ON rl.entity_id = ?
                     AND rl.from_record_type = c.rec_type
                     AND rl.from_record_id = c.rec_id
                     AND rl.is_reversal = FALSE
                     AND rl.recorded_seq >= c.min_seq
                    WHERE c.depth < 11
                      AND NOT ((rl.to_record_type || ':' || rl.to_record_id::text) = ANY(c.path))
                )
                SELECT DISTINCT e2.event_id, c.depth
                FROM rl_chain c
                LEFT JOIN public.event e2
                  ON e2.entity_id = ?
                 AND e2.record_type = c.rec_type
                 AND e2.record_id = c.rec_id
                 AND e2.recorded_seq >= c.min_seq
                WHERE c.depth >= 1
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, entityId.value)
                    ps.setArray(2, exec.createArrayOf("uuid", currentArr))
                    ps.setString(3, entityId.value)
                    ps.setString(4, entityId.value)
                },
            ) { rs ->
                while (rs.next()) {
                    if (rs.getInt("depth") > 10) {
                        throw Layer0Error("ERR_R2D_TRAVERSAL_BOUND_EXCEEDED", "Graph A record_link traversal exceeded max depth 10")
                    }
                    (rs.getObject("event_id") as? UUID)?.let { discovered.add(it) }
                }
            }

            // 3. Recursive public.lot_genealogy traversal (fail closed if depth exceeds 10).
            val afterRlArr = discovered.toTypedArray()
            exec.queryReadOnly(
                """
                WITH RECURSIVE lot_chain(ev_id, prod_item, prod_lot, depth, path) AS (
                    SELECT lg.event_id, lg.produced_item_id, lg.produced_lot_id, 0, ARRAY[lg.edge_id]
                    FROM public.lot_genealogy lg
                    WHERE lg.entity_id = ?
                      AND (
                          lg.event_id = ANY(?)
                          OR lg.source_event_id = ANY(?)
                          OR EXISTS (
                              SELECT 1 FROM public.ledger_leg ll
                              WHERE ll.entity_id = lg.entity_id
                                AND ll.event_id = ANY(?)
                                AND ll.item_id <> ''
                                AND ll.lot_id <> ''
                                AND ll.item_id = lg.consumed_item_id
                                AND ll.lot_id = lg.consumed_lot_id
                          )
                      )
                    UNION ALL
                    SELECT lg2.event_id, lg2.produced_item_id, lg2.produced_lot_id, lc.depth + 1, lc.path || lg2.edge_id
                    FROM public.lot_genealogy lg2
                    JOIN lot_chain lc
                      ON lg2.entity_id = ?
                     AND (
                         lg2.source_event_id = lc.ev_id
                         OR (lg2.consumed_item_id = lc.prod_item AND lg2.consumed_lot_id = lc.prod_lot)
                     )
                    WHERE lc.depth < 11
                      AND NOT (lg2.edge_id = ANY(lc.path))
                )
                SELECT DISTINCT ev_id, depth FROM lot_chain
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, entityId.value)
                    ps.setArray(2, exec.createArrayOf("uuid", afterRlArr))
                    ps.setArray(3, exec.createArrayOf("uuid", afterRlArr))
                    ps.setArray(4, exec.createArrayOf("uuid", afterRlArr))
                    ps.setString(5, entityId.value)
                },
            ) { rs ->
                while (rs.next()) {
                    if (rs.getInt("depth") > 10) {
                        throw Layer0Error("ERR_R2D_TRAVERSAL_BOUND_EXCEEDED", "Graph A lot_genealogy traversal exceeded max depth 10")
                    }
                    discovered.add(rs.getObject("ev_id") as UUID)
                }
            }

            if (discovered.size == before) return discovered
        }
        // Pass 6 finished with growth still occurring -> fail closed instead of silently truncating!
        throw Layer0Error("ERR_R2D_TRAVERSAL_BOUND_EXCEEDED", "Graph A fixed-point expansion did not converge within 6 passes")
    }

    /**
     * Previews the deterministic, pre-signable `SignerSawCanonicalDoc_V1` document and SHA-256 digest
     * for a Card 5U r2d unwind request (Major #6).
     */
    fun previewR2dUnwindWysiwysDoc(req: R2dUnwindRequest): Pair<String, String> {
        val port = requireMemoryPort()
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, req.entityId)
                // PR30-M04 + G2-m05: Enforce active human seat verification against authoritative clock_timestamp()!
                val dbNow = authoritativeClockNow(conn)
                val (_, seatCompartments) = WriteGate.verifyActiveHumanSeat(conn, req.entityId, req.actor, dbNow)
                val isCfo = conn.prepareStatement(
                    """
                    SELECT seat_code, role_tags FROM public.t1_org_seat
                    WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setString(2, req.actor.seatId!!)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) {
                            false
                        } else {
                            @Suppress("UNCHECKED_CAST")
                            val tags = (rs.getArray("role_tags")?.array as? Array<String>)?.map { it.uppercase() }?.toSet() ?: emptySet()
                            req.actor.seatId == "SEAT_CFO" || rs.getString("seat_code").equals("CFO", ignoreCase = true) || "CFO" in tags
                        }
                    }
                }
                val exec = object : ModuleTxExecutor {
                    override val entityId: EntityId = req.entityId
                    override val effNow: Instant = req.nowUtc
                    override fun <T> queryReadOnly(sql: String, binder: (java.sql.PreparedStatement) -> Unit, mapper: (java.sql.ResultSet) -> T): T =
                        conn.prepareStatement(sql).use { ps -> binder(ps); ps.executeQuery().use(mapper) }
                    override fun executeModuleOwnedWrite(allowedSchema: String, sql: String, binder: (java.sql.PreparedStatement) -> Unit): Int =
                        throw Layer0Error("ERR_READ_ONLY", "previewR2dUnwindWysiwysDoc is strictly read-only")
                    override fun <T> queryModuleOwnedWriteReturning(
                        allowedSchema: String,
                        sql: String,
                        binder: (java.sql.PreparedStatement) -> Unit,
                        mapper: (java.sql.ResultSet) -> T,
                    ): T = throw Layer0Error("ERR_READ_ONLY", "previewR2dUnwindWysiwysDoc is strictly read-only")
                    override fun <T> queryModuleOwnedForUpdate(
                        allowedSchema: String,
                        sql: String,
                        binder: (java.sql.PreparedStatement) -> Unit,
                        mapper: (java.sql.ResultSet) -> T,
                    ): T = throw Layer0Error("ERR_READ_ONLY", "previewR2dUnwindWysiwysDoc is strictly read-only")
                    override fun advisoryXactLock(namespace: String, key: String) = Unit
                    override fun createArrayOf(typeName: String, elements: Array<out Any?>): java.sql.Array =
                        conn.createArrayOf(typeName, elements)
                }
                val rootRow = exec.queryReadOnly(
                    "SELECT attributed_period, book_id FROM public.event WHERE entity_id = ? AND event_id = ? LIMIT 1",
                    binder = { ps -> ps.setString(1, req.entityId.value); ps.setObject(2, req.rootEventId) },
                ) { rs ->
                    if (!rs.next()) throw Layer0Error("ERR_UNWIND_ROOT_NOT_FOUND", "Root event ${req.rootEventId} not found")
                    PeriodId(rs.getString(1)) to rs.getString(2)
                }
                val origState = Wr01ClosedPeriodGuard.queryPeriodState(exec, req.entityId, rootRow.second, rootRow.first)
                val targetPeriod = if (origState == "OPEN") rootRow.first else Wr01ClosedPeriodGuard.resolveNextOpenPeriod(exec, req.entityId, rootRow.second, rootRow.first)
                val affectedEvents = linkedSetOf<UUID>().apply { addAll(expandGraphAFailClosed(exec, req.entityId, listOf(req.rootEventId))) }
                val secondOrderEvents = linkedSetOf<UUID>()
                val taintedCardIds = linkedSetOf<String>()
                var frontier: Set<UUID> = affectedEvents.toSet()
                var iter = 0
                while (frontier.isNotEmpty() && iter < 5) {
                    iter++
                    val actIds = linkedSetOf<UUID>()
                    exec.queryReadOnly(
                        "SELECT DISTINCT authority_act_id FROM public.event WHERE entity_id = ? AND event_id = ANY(?)",
                        binder = { ps -> ps.setString(1, req.entityId.value); ps.setArray(2, exec.createArrayOf("uuid", frontier.toTypedArray())) },
                    ) { rs -> while (rs.next()) actIds.add(rs.getObject(1) as UUID) }
                    val newCards = port.findActivePrecedentsBySources(exec, req.entityId, frontier.toList(), actIds.toList()).filter { it !in taintedCardIds }
                    taintedCardIds.addAll(newCards)
                    val newlyFound = linkedSetOf<UUID>()
                    val tokens = linkedSetOf<String>().apply { addAll(newCards); frontier.forEach { add(it.toString()) } }
                    for (tok in tokens) {
                        val escaped = tok.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                        exec.queryReadOnly(
                            "SELECT event_id FROM public.event WHERE entity_id = ? AND context_provenance_json IS NOT NULL AND context_provenance_json::text LIKE ? ESCAPE '\\'",
                            binder = { ps -> ps.setString(1, req.entityId.value); ps.setString(2, "%\"$escaped\"%") },
                        ) { rs ->
                            while (rs.next()) {
                                val id = rs.getObject(1) as UUID
                                if (id !in affectedEvents && id !in secondOrderEvents) newlyFound.add(id)
                            }
                        }
                    }
                    val expanded = expandGraphAFailClosed(exec, req.entityId, newlyFound).filter { it !in affectedEvents && it !in secondOrderEvents }.toSet()
                    secondOrderEvents.addAll(expanded)
                    frontier = expanded
                }
                if (frontier.isNotEmpty()) {
                    throw Layer0Error("ERR_R2D_TRAVERSAL_BOUND_EXCEEDED", "Provenance cascade exceeded max 5 rounds with remaining frontier")
                }
                val allImpacted = (affectedEvents + secondOrderEvents).toList()
                val previewCompartments = linkedSetOf<String>()
                exec.queryReadOnly(
                    "SELECT DISTINCT compartment_id FROM public.event WHERE entity_id = ? AND event_id = ANY(?)",
                    binder = { ps -> ps.setString(1, req.entityId.value); ps.setArray(2, exec.createArrayOf("uuid", allImpacted.toTypedArray())) },
                ) { rs -> while (rs.next()) previewCompartments.add(rs.getString(1)) }
                val previewLegs = loadEventLegsWithPeriod(exec, req.entityId, allImpacted)
                previewLegs.forEach { previewCompartments.add(it.leg.compartmentId) }
                val missingPreviewComps = previewCompartments.filter { it != "DEFAULT" && it !in seatCompartments }
                if (missingPreviewComps.isNotEmpty() && !isCfo) {
                    throw Layer0Error(
                        "ERR_COMPARTMENT_ACCESS_DENIED",
                        "Actor seat '${req.actor.seatId}' lacks unwind preview compartment authority over $missingPreviewComps",
                    )
                }
                val dispatchedCount = exec.queryReadOnly(
                    "SELECT outbox_id, target_channel FROM public.outbound_dispatch_outbox WHERE entity_id = ? AND linked_event_id = ANY(?) AND status IN ('DISPATCHED', 'SENT')",
                    binder = { ps -> ps.setString(1, req.entityId.value); ps.setArray(2, exec.createArrayOf("uuid", allImpacted.toTypedArray())) },
                ) { rs ->
                    var count = 0
                    while (rs.next()) {
                        if (isCashPayoutOutboxChannel(rs.getString(2))) count++
                    }
                    count
                }
                val cashSettledCount = exec.queryReadOnly(
                    """
                    SELECT COUNT(*) FROM public.leg_settlement_alloc a
                    WHERE a.entity_id = ? AND a.is_cash_settlement = TRUE AND a.is_reversal = FALSE
                      AND (
                          EXISTS (SELECT 1 FROM public.ledger_leg l WHERE l.entity_id = a.entity_id AND l.attributed_period = a.settled_leg_period AND l.leg_id = a.settled_leg_id AND l.event_id = ANY(?))
                          OR EXISTS (SELECT 1 FROM public.ledger_leg l WHERE l.entity_id = a.entity_id AND l.attributed_period = a.settling_leg_period AND l.leg_id = a.settling_leg_id AND l.event_id = ANY(?))
                      )
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, req.entityId.value)
                        ps.setArray(2, exec.createArrayOf("uuid", allImpacted.toTypedArray()))
                        ps.setArray(3, exec.createArrayOf("uuid", allImpacted.toTypedArray()))
                    },
                ) { rs -> rs.next(); rs.getInt(1) }
                val directCash = previewLegs.any { it.leg.isCashLeg }
                val cardMode = if (dispatchedCount > 0 || cashSettledCount > 0 || directCash) "POST_CMS_RECOVERY_5D" else "STANDARD_REVERSAL"
                // G3-M09: Derive exact uncompensated event set before r2d WYSIWYS signing so signer binds exact reversal scope!
                val priorCompensatedPreview = loadPriorCompensatedEventIds(exec, req.entityId)
                val eventsForWysiwys = if (cardMode == "POST_CMS_RECOVERY_5D") {
                    allImpacted
                } else {
                    allImpacted.filter { it !in priorCompensatedPreview }
                }
                val targetBookPeriods = computeTargetBookPeriods(exec, req.entityId, rootRow.second, rootRow.first, previewLegs)
                val doc = buildR2dUnwindWysiwysDoc(
                    req.entityId, req.rootEventId, targetPeriod, cardMode, req.reasonCode,
                    req.vatAmendmentGround, eventsForWysiwys, targetBookPeriods,
                )
                conn.rollback()
                return doc to CanonicalJson.sha256Tagged(doc)
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    fun executeR2dUnwind(req: R2dUnwindRequest): R2dUnwindResult {
        StaffAiAndSplittingGuard.assertNoDirectWorkspaceCommitOrSign(req.originSurface, "SIGN")
        return writeGate.withEntityChainTx(req.entityId, requestedNowUtc = req.nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            EntityFreezeGuard.assertNotFrozen(exec, req.entityId)
            val effNow = tx.effNow
            val seatInfo = tx.verifyActiveHumanSeatInfo(req.actor)
            val verifiedPrincipal = seatInfo.principalKeyId
            val todayKst = effNow.atZone(KST).toLocalDate()
            val port = requireMemoryPort()

            val rootMeta = exec.queryReadOnly(
                """
                SELECT occurred_on, attributed_period, book_id, pack_id, compartment_id, record_type, authority_act_id
                FROM public.event
                WHERE entity_id = ? AND event_id = ?
                LIMIT 1
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setObject(2, req.rootEventId)
                },
            ) { rs ->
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
            val dbOccurredOn = rootMeta["occurred_on"] as LocalDate
            val dbOrigPeriod = rootMeta["attributed_period"] as PeriodId
            val dbBookId = rootMeta["book_id"] as String
            val dbPackId = rootMeta["pack_id"] as String
            val dbCompartmentId = rootMeta["compartment_id"] as String

            val alreadyReversed = exec.queryReadOnly(
                """
                SELECT 1 FROM public.event
                WHERE entity_id = ? AND target_ref = ?
                  AND record_type IN ('sys.r2d_reversal', 'sys.r2d_post_cms_recovery')
                UNION ALL
                SELECT 1 FROM approval_desk.r2d_unwind_packet
                WHERE entity_id = ?
                  AND (root_event_id = ? OR ? = ANY(compensated_event_ids))
                LIMIT 1
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setObject(2, req.rootEventId)
                    ps.setString(3, req.entityId.value)
                    ps.setObject(4, req.rootEventId)
                    ps.setObject(5, req.rootEventId)
                },
            ) { rs -> rs.next() }
            if (alreadyReversed) {
                throw Layer0Error("ERR_ALREADY_REVERSED", "Event ${req.rootEventId} was already unwound in a prior r2d packet")
            }

            val rootModuleId = exec.queryReadOnly(
                """
                SELECT sp.module_id FROM t3.sealed_act sa
                JOIN public.staged_proposal sp ON sp.proposal_id = sa.staged_proposal_id
                WHERE sa.act_id = ? AND sp.module_id IS NOT NULL
                LIMIT 1
                """.trimIndent(),
                binder = { ps -> ps.setObject(1, rootMeta["authority_act_id"] as UUID) },
            ) { rs -> if (rs.next()) rs.getString(1) else null }
                ?: if (dbPackId.contains("finance")) "FN-01" else dbPackId

            val origState = Wr01ClosedPeriodGuard.queryPeriodState(exec, req.entityId, dbBookId, dbOrigPeriod)

            // CG4-AD-B12: Fail-closed Graph A + provenance traversal BEFORE any proposal/outbox hold!
            val affectedEvents = linkedSetOf<UUID>()
            val secondOrderEvents = linkedSetOf<UUID>()
            val taintedCardIds = linkedSetOf<String>()

            affectedEvents.addAll(expandGraphAFailClosed(exec, req.entityId, listOf(req.rootEventId)))

            var frontier: Set<UUID> = affectedEvents.toSet()
            var iter = 0
            while (frontier.isNotEmpty() && iter < 5) {
                iter++
                val actIds = linkedSetOf<UUID>()
                exec.queryReadOnly(
                    "SELECT DISTINCT authority_act_id FROM public.event WHERE entity_id = ? AND event_id = ANY(?)",
                    binder = { ps ->
                        ps.setString(1, req.entityId.value)
                        ps.setArray(2, exec.createArrayOf("uuid", frontier.toTypedArray()))
                    },
                ) { rs ->
                    while (rs.next()) actIds.add(rs.getObject(1) as UUID)
                }
                val newCards = port.findActivePrecedentsBySources(
                    exec = exec,
                    entityId = req.entityId,
                    eventIds = frontier.toList(),
                    actIds = actIds.toList(),
                ).filter { it !in taintedCardIds }
                taintedCardIds.addAll(newCards)
                val newlyFoundSecondOrder = linkedSetOf<UUID>()
                val provenanceTokens = linkedSetOf<String>()
                provenanceTokens.addAll(newCards)
                frontier.forEach { provenanceTokens.add(it.toString()) }
                for (tok in provenanceTokens) {
                    val escaped = tok.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                    exec.queryReadOnly(
                        """
                        SELECT event_id
                        FROM public.event
                        WHERE entity_id = ? AND context_provenance_json IS NOT NULL
                          AND context_provenance_json::text LIKE ? ESCAPE '\'
                        """.trimIndent(),
                        binder = { ps ->
                            ps.setString(1, req.entityId.value)
                            ps.setString(2, "%\"$escaped\"%")
                        },
                    ) { rs ->
                        while (rs.next()) {
                            val id = rs.getObject(1) as UUID
                            if (id !in affectedEvents && id !in secondOrderEvents) {
                                newlyFoundSecondOrder.add(id)
                            }
                        }
                    }
                }
                val expandedSecond = expandGraphAFailClosed(exec, req.entityId, newlyFoundSecondOrder)
                    .filter { it !in affectedEvents && it !in secondOrderEvents }
                    .toSet()
                secondOrderEvents.addAll(expandedSecond)
                frontier = expandedSecond
            }
            if (frontier.isNotEmpty()) {
                throw Layer0Error(
                    "ERR_R2D_TRAVERSAL_BOUND_EXCEEDED",
                    "r2d provenance cascade exceeded max 5 rounds with ${frontier.size} unexpanded frontier event(s); fail-closed",
                )
            }
            val allImpactedEvents = (affectedEvents + secondOrderEvents).toList()

            // CG4-AD-B12: Inspect full impacted scope (compartments, VAT/filing status, cash boundary) and AUTHORIZE caller BEFORE any hold!
            val impactedCompartments = linkedSetOf<String>()
            val impactedRecordTypes = linkedSetOf<String>()
            val impactedBookPeriods = linkedSetOf<Pair<String, PeriodId>>()
            exec.queryReadOnly(
                """
                SELECT DISTINCT compartment_id, record_type, book_id, attributed_period
                FROM public.event
                WHERE entity_id = ? AND event_id = ANY(?)
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setArray(2, exec.createArrayOf("uuid", allImpactedEvents.toTypedArray()))
                },
            ) { rs ->
                while (rs.next()) {
                    impactedCompartments.add(rs.getString("compartment_id"))
                    impactedRecordTypes.add(rs.getString("record_type"))
                    impactedBookPeriods.add(rs.getString("book_id") to PeriodId(rs.getString("attributed_period")))
                }
            }
            val allImpactedLegs = loadEventLegsWithPeriod(exec, req.entityId, allImpactedEvents)
            for (lwp in allImpactedLegs) {
                impactedCompartments.add(lwp.leg.compartmentId)
                impactedBookPeriods.add(lwp.leg.bookId to lwp.attributedPeriod)
            }

            val isCfo = req.actor.seatId == "SEAT_CFO" ||
                seatInfo.seatCode.equals("CFO", ignoreCase = true) ||
                seatInfo.roleTags.any { it.equals("CFO", ignoreCase = true) }
            val missingCompartments = impactedCompartments.filter { it != "DEFAULT" && it !in seatInfo.compartments }
            if (missingCompartments.isNotEmpty() && !isCfo) {
                throw Layer0Error(
                    "ERR_COMPARTMENT_ACCESS_DENIED",
                    "Actor seat '${req.actor.seatId}' lacks unwind compartment authority over $missingCompartments (allowed=${seatInfo.compartments})",
                )
            }

            // Read-only pre-inspection of cash boundary (G2-M08(b): CMS/bank payout channels only) & authoritative VAT status BEFORE any hold!
            val preDispatchedCount = exec.queryReadOnly(
                "SELECT outbox_id, target_channel FROM public.outbound_dispatch_outbox WHERE entity_id = ? AND linked_event_id = ANY(?) AND status IN ('DISPATCHED', 'SENT')",
                binder = { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setArray(2, exec.createArrayOf("uuid", allImpactedEvents.toTypedArray()))
                },
            ) { rs ->
                var count = 0
                while (rs.next()) {
                    if (isCashPayoutOutboxChannel(rs.getString(2))) count++
                }
                count
            }
            val cashSettledCount = exec.queryReadOnly(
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
                binder = { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setArray(2, exec.createArrayOf("uuid", allImpactedEvents.toTypedArray()))
                    ps.setArray(3, exec.createArrayOf("uuid", allImpactedEvents.toTypedArray()))
                },
            ) { rs -> rs.next(); rs.getInt(1) }
            val directCashLegPresent = allImpactedLegs.any { it.leg.isCashLeg }
            val preCashCrossed = preDispatchedCount > 0 || cashSettledCount > 0 || directCashLegPresent

            // G3-M09: On State (iii) hard block (!forcePostCmsRecoveryMode), hold sibling proposals/outbox AND durably persist
            // r2d_bank_recall_alert BEFORE downstream target-period resolution (so a missing future OPEN period never blocks STOP BANK recall!).
            if (preCashCrossed && !req.forcePostCmsRecoveryMode) {
                val heldProposalIds = tx.holdOpenProposalsForUnwind(allImpactedEvents)
                val (heldOutboxIds, allDispatchedOutboxIds) = tx.inspectAndHoldOutboxForUnwind(allImpactedEvents)
                val dispatchedOutboxIds = filterCashPayoutOutboxIds(exec, req.entityId, allDispatchedOutboxIds)
                val holdSha = CanonicalJson.sha256Tagged(
                    CanonicalJson.serialize(
                        mapOf(
                            "root_event_id" to req.rootEventId.toString(),
                            "held_proposals" to heldProposalIds.map { it.toString() },
                            "held_outbox" to heldOutboxIds.map { it.toString() },
                            "dispatched_outbox" to dispatchedOutboxIds.map { it.toString() },
                            "direct_cash_leg_present" to directCashLegPresent,
                        ),
                    ),
                )
                tx.sealAct(
                    bundleSha256 = holdSha,
                    actKind = "SYS:R2D_CASH_BOUNDARY_HOLD",
                    outcome = "DENIED_CASH_ALREADY_DISPATCHED",
                    uiLaneLabel = "5D",
                    committedIds = listOf(req.rootEventId.toString()),
                    authorityBasis = "R2D_STATE_III_HARD_BLOCK",
                    actor = req.actor.copy(principalKeyId = verifiedPrincipal),
                    actPayloadSha256 = holdSha,
                    bumpRecordedSeq = false,
                )
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    """
                    INSERT INTO approval_desk.r2d_bank_recall_alert
                        (alert_id, entity_id, unwind_ref, root_ref, dispatched_refs, urgency_tier, alert_status, created_at_utc)
                    VALUES (?,?,NULL,?,?,?,'PENDING_TREASURY_ACTION',?)
                    ON CONFLICT (entity_id, root_ref) DO NOTHING
                    """.trimIndent(),
                ) { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, req.entityId.value)
                    ps.setObject(3, req.rootEventId)
                    ps.setArray(4, exec.createArrayOf("uuid", dispatchedOutboxIds.toTypedArray()))
                    ps.setString(5, UrgencyTier.STATUTORY_DEADLINE.name)
                    ps.setTimestamp(6, Timestamp.from(effNow))
                }
                tx.commitEarlyAndThrow(
                    Layer0Error(
                        "ERR_UNWIND_CASH_ALREADY_DISPATCHED",
                        "State (iii) HARD_BLOCK: cash already crossed CMS/bank boundary (outbox=$dispatchedOutboxIds, settled=$cashSettledCount, directCashLeg=$directCashLegPresent); sibling holds committed; issue STOP BANK TRANSMISSION alert and stage 5D recovery card",
                    ),
                )
            }

            // Downstream target period resolution (only reached when NOT early-blocked by State (iii) recall).
            val targetPeriod = if (origState == "OPEN") {
                dbOrigPeriod
            } else {
                Wr01ClosedPeriodGuard.resolveNextOpenPeriod(exec, req.entityId, dbBookId, dbOrigPeriod)
            }
            tx.assertPeriodProvisioned(targetPeriod)

            // G3-M09: Derive exact uncompensated event set under entity chain lock BEFORE r2d WYSIWYS verification!
            val priorReversedIdsLocked = loadPriorCompensatedEventIds(exec, req.entityId)
            val uncompensatedEventsLocked = allImpactedEvents.filter { it !in priorReversedIdsLocked }
            if (!preCashCrossed && uncompensatedEventsLocked.isEmpty()) {
                throw Layer0Error("ERR_ALREADY_REVERSED", "All impacted events for ${req.rootEventId} were already reversed")
            }

            // CG4-AD-B12 + PR30-B05: Derive VAT/filing status authoritatively across ALL impacted events/legs + public.period:
            // - Compute earliestOccurredOn across ALL impacted VAT-bearing events (not just root dbOccurredOn) for 10th-of-next-month deadline!
            // - Require CFO 5D WebAuthn UNCONDITIONALLY when authoritativeVatBearing && anyAffectedPeriodFiledLocked regardless of vatAmendmentGround!
            val impactedEventMeta = linkedMapOf<UUID, Pair<LocalDate, String>>()
            exec.queryReadOnly(
                "SELECT event_id, occurred_on, record_type FROM public.event WHERE entity_id = ? AND event_id = ANY(?)",
                binder = { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setArray(2, exec.createArrayOf("uuid", allImpactedEvents.toTypedArray()))
                },
            ) { rs ->
                while (rs.next()) {
                    impactedEventMeta[rs.getObject(1) as UUID] =
                        rs.getObject(2, LocalDate::class.java) to rs.getString(3)
                }
            }
            val vatLegEventIds = linkedSetOf<UUID>()
            exec.queryReadOnly(
                "SELECT DISTINCT event_id, account_or_bin_id FROM public.ledger_leg WHERE entity_id = ? AND event_id = ANY(?)",
                binder = { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setArray(2, exec.createArrayOf("uuid", allImpactedEvents.toTypedArray()))
                },
            ) { rs ->
                while (rs.next()) {
                    if (isVatAccountCode(rs.getString(2))) {
                        vatLegEventIds.add(rs.getObject(1) as UUID)
                    }
                }
            }
            val vatBearingDates = impactedEventMeta.entries
                .filter { (evId, pair) -> isVatRecordType(pair.second) || evId in vatLegEventIds }
                .map { it.value.first }
            val earliestVatOccurredOn = vatBearingDates.minOrNull() ?: dbOccurredOn
            val tenthOfNextMonth = earliestVatOccurredOn.plusMonths(1).withDayOfMonth(10)
            val authoritativeVatBearing = impactedRecordTypes.any { isVatRecordType(it) } ||
                allImpactedLegs.any { isVatAccountCode(it.leg.accountOrBinId) }
            val impactedPeriodStates = linkedSetOf(origState).apply {
                for ((bk, per) in impactedBookPeriods) {
                    add(Wr01ClosedPeriodGuard.queryPeriodState(exec, req.entityId, bk, per))
                }
            }
            val anyAffectedPeriodFiledLocked = "FILED_LOCKED" in impactedPeriodStates
            // G2-B10(a): Any non-OPEN source (book, period) — CLOSED_CORRECTION_WINDOW OR FILED_LOCKED — mandates CFO 5D + WebAuthn!
            val anyAffectedPeriodClosedOrFiled = impactedPeriodStates.any { it != "OPEN" }
            // G2-B10(b): Evaluate VAT 10th-of-next-month deadline strictly against GREATEST(clock_timestamp(), tx.effNow)!
            val authoritativeClockNow = authoritativeClockNow(exec)
            val vatDeadlineTodayKst = maxOf(authoritativeClockNow, effNow).atZone(KST).toLocalDate()
            val isPost10thOrFiledLocked = vatDeadlineTodayKst.isAfter(tenthOfNextMonth) || req.vatQuarterFiledLocked || anyAffectedPeriodFiledLocked
            val etaxBackdateBlocked = when {
                authoritativeVatBearing && anyAffectedPeriodFiledLocked -> true
                req.vatAmendmentGround != null -> req.vatAmendmentGround.isOriginalDateError && isPost10thOrFiledLocked
                else -> authoritativeVatBearing && isPost10thOrFiledLocked
            }

            val cardMode = if (preCashCrossed) "POST_CMS_RECOVERY_5D" else "STANDARD_REVERSAL"
            val requires5dCfo = (preCashCrossed && req.forcePostCmsRecoveryMode) || etaxBackdateBlocked || anyAffectedPeriodClosedOrFiled
            val targetBookPeriods = computeTargetBookPeriods(exec, req.entityId, dbBookId, dbOrigPeriod, allImpactedLegs)
            val eventsForWysiwys = if (preCashCrossed) allImpactedEvents else uncompensatedEventsLocked
            val wysiwysDoc = buildR2dUnwindWysiwysDoc(
                entityId = req.entityId,
                rootEventId = req.rootEventId,
                targetPostingPeriod = targetPeriod,
                cardMode = cardMode,
                reasonCode = req.reasonCode,
                vatAmendmentGround = req.vatAmendmentGround,
                affectedEventIds = eventsForWysiwys,
                targetBookPeriods = targetBookPeriods,
            )
            val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)

            // Verify CFO 5D authority & cryptographic WebAuthn WYSIWYS BEFORE mutating/holding proposals or outbox!
            if (requires5dCfo) {
                if (!isCfo) {
                    throw Layer0Error(
                        if (etaxBackdateBlocked && !preCashCrossed) "ERR_ETAX_BACKDATE_FORBIDDEN" else "ERR_CFO_5D_REQUIRED",
                        "Card 5U cash-recovery / closed-period / post-10th VAT unwind requires active SEAT_CFO (got '${req.actor.seatId}')",
                    )
                }
                val assertion = req.passkeyAssertion
                    ?: throw Layer0Error(
                        if (etaxBackdateBlocked && !preCashCrossed) "ERR_ETAX_BACKDATE_FORBIDDEN" else "ERR_2FA_REQUIRED",
                        "Card 5U cash-recovery, closed/filed-period, or post-10th VAT unwind requires cryptographic 5D CFO WebAuthn Passkey WYSIWYS verification (CG4-AD-B04 / G2-B10)",
                    )
                authService.verifyWebAuthnWysiwysInTx(
                    exec, req.entityId, req.actor, verifiedPrincipal, wysiwysSha, assertion,
                    req.expectedRpId, req.expectedOrigin, req.tlsVersion,
                )
            } else if (req.passkeyAssertion != null) {
                authService.verifyWebAuthnWysiwysInTx(
                    exec, req.entityId, req.actor, verifiedPrincipal, wysiwysSha, req.passkeyAssertion,
                    req.expectedRpId, req.expectedOrigin, req.tlsVersion,
                )
            }

            // Graph C State (i): Freeze open staged_proposal rows via WriteGateTx (`B-01`).
            val heldProposalIds = tx.holdOpenProposalsForUnwind(allImpactedEvents)

            // Graph C State (ii) & State (iii): Check and atomically hold outbound_dispatch_outbox via WriteGateTx (`B-01`).
            val (heldOutboxIds, allDispatchedOutboxIds) = tx.inspectAndHoldOutboxForUnwind(allImpactedEvents)
            // G2-M08(b): Restrict cash-boundary outbox check strictly to CMS/bank payout channels (exclude e-Tax / non-cash channels)!
            val dispatchedOutboxIds = if (allDispatchedOutboxIds.isEmpty()) {
                emptyList()
            } else {
                exec.queryReadOnly(
                    "SELECT outbox_id, target_channel FROM public.outbound_dispatch_outbox WHERE entity_id = ? AND outbox_id = ANY(?)",
                    binder = { ps ->
                        ps.setString(1, req.entityId.value)
                        ps.setArray(2, exec.createArrayOf("uuid", allDispatchedOutboxIds.toTypedArray()))
                    },
                ) { rs ->
                    val cashOut = mutableListOf<UUID>()
                    while (rs.next()) {
                        if (isCashPayoutOutboxChannel(rs.getString(2))) {
                            cashOut.add(rs.getObject(1) as UUID)
                        }
                    }
                    cashOut
                }
            }
            val cashCrossed = dispatchedOutboxIds.isNotEmpty() || cashSettledCount > 0 || directCashLegPresent
            if (cashCrossed && !preCashCrossed && req.forcePostCmsRecoveryMode) {
                throw Layer0Error("ERR_CFO_5D_REQUIRED", "Cash boundary state changed concurrently; retry POST_CMS_RECOVERY_5D with CFO 5D Passkey signature")
            }

            if (cashCrossed && !req.forcePostCmsRecoveryMode) {
                val holdSha = CanonicalJson.sha256Tagged(
                    CanonicalJson.serialize(
                        mapOf(
                            "root_event_id" to req.rootEventId.toString(),
                            "held_proposals" to heldProposalIds.map { it.toString() },
                            "held_outbox" to heldOutboxIds.map { it.toString() },
                            "dispatched_outbox" to dispatchedOutboxIds.map { it.toString() },
                            "direct_cash_leg_present" to directCashLegPresent,
                        ),
                    ),
                )
                tx.sealAct(
                    bundleSha256 = holdSha,
                    actKind = "SYS:R2D_CASH_BOUNDARY_HOLD",
                    outcome = "DENIED_CASH_ALREADY_DISPATCHED",
                    uiLaneLabel = "5D",
                    committedIds = listOf(req.rootEventId.toString()),
                    authorityBasis = "R2D_STATE_III_HARD_BLOCK",
                    actor = req.actor.copy(principalKeyId = verifiedPrincipal),
                    actPayloadSha256 = holdSha,
                    bumpRecordedSeq = false,
                )
                // G2-M08(a): Durably persist deduplicated STOP BANK TRANSMISSION recall alert on FIRST State (iii) hard block!
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    """
                    INSERT INTO approval_desk.r2d_bank_recall_alert
                        (alert_id, entity_id, unwind_ref, root_ref, dispatched_refs, urgency_tier, alert_status, created_at_utc)
                    VALUES (?,?,NULL,?,?,?,'PENDING_TREASURY_ACTION',?)
                    ON CONFLICT (entity_id, root_ref) DO NOTHING
                    """.trimIndent(),
                ) { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, req.entityId.value)
                    ps.setObject(3, req.rootEventId)
                    ps.setArray(4, exec.createArrayOf("uuid", dispatchedOutboxIds.toTypedArray()))
                    ps.setString(5, UrgencyTier.STATUTORY_DEADLINE.name)
                    ps.setTimestamp(6, Timestamp.from(effNow))
                }
                tx.commitEarlyAndThrow(
                    Layer0Error(
                        "ERR_UNWIND_CASH_ALREADY_DISPATCHED",
                        "State (iii) HARD_BLOCK: cash already crossed CMS/bank boundary (outbox=$dispatchedOutboxIds, settled=$cashSettledCount, directCashLeg=$directCashLegPresent); sibling holds committed; issue STOP BANK TRANSMISSION alert and stage 5D recovery card",
                    ),
                )
            }

            val nearStatutoryDeadline = req.statutoryFilingDeadlineKst != null &&
                businessDaysBetweenKst(todayKst, req.statutoryFilingDeadlineKst, req.holidaysKst) <= D4_02_STATUTORY_DEADLINE_BUSINESS_DAYS
            val urgency = when {
                cashCrossed || etaxBackdateBlocked || nearStatutoryDeadline -> UrgencyTier.STATUTORY_DEADLINE
                heldOutboxIds.isNotEmpty() || heldProposalIds.isNotEmpty() -> UrgencyTier.CASH_BLOCKING
                else -> UrgencyTier.ROUTINE
            }
            val unwindId = UUID.randomUUID()

            val reversalEventIds = mutableListOf<UUID>()
            val compensatedEventIds = mutableListOf<UUID>()
            val reversedNonCashAllocIds = mutableListOf<UUID>()
            val sourceNonCashAllocIds = mutableListOf<UUID>()
            var primaryAuthorityActId: UUID? = null
            if (!cashCrossed) {
                val eventsToReverse = uncompensatedEventsLocked
                if (eventsToReverse.isEmpty()) {
                    throw Layer0Error("ERR_ALREADY_REVERSED", "All impacted events for ${req.rootEventId} were already reversed")
                }
                compensatedEventIds.addAll(eventsToReverse)

                // CG4-AD-B12: Exclude noncash allocations already compensated in approval_desk.r2d_reversed_noncash_alloc to prevent double-negation!
                val revSettlementAllocs = mutableListOf<SettlementAllocInput>()
                exec.queryReadOnly(
                    """
                    SELECT a.alloc_id, a.settling_leg_period, a.settling_leg_id, a.settled_leg_period, a.settled_leg_id,
                           a.unit_code, a.unit_scale, a.functional_currency,
                           a.allocated_txn_amount, a.allocated_functional_amount, a.realized_fx_gain_loss_minor
                    FROM public.leg_settlement_alloc a
                    WHERE a.entity_id = ? AND a.is_cash_settlement = FALSE AND a.is_reversal = FALSE
                      AND NOT EXISTS (
                          SELECT 1 FROM approval_desk.r2d_reversed_noncash_alloc r
                          WHERE r.entity_id = a.entity_id AND r.source_alloc_key = a.alloc_id
                      )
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
                    ORDER BY a.alloc_id ASC
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, req.entityId.value)
                        ps.setArray(2, exec.createArrayOf("uuid", eventsToReverse.toTypedArray()))
                        ps.setArray(3, exec.createArrayOf("uuid", eventsToReverse.toTypedArray()))
                    },
                ) { rs ->
                    while (rs.next()) {
                        sourceNonCashAllocIds.add(rs.getObject(1) as UUID)
                        val negTxn = try { Math.negateExact(rs.getLong(9)) } catch (_: ArithmeticException) {
                            throw Layer0Error("ERR_AMOUNT_OVERFLOW", "Noncash allocation txn amount negation overflow")
                        }
                        val negFunc = try { Math.negateExact(rs.getLong(10)) } catch (_: ArithmeticException) {
                            throw Layer0Error("ERR_AMOUNT_OVERFLOW", "Noncash allocation functional amount negation overflow")
                        }
                        val negFx = try { Math.negateExact(rs.getLong(11)) } catch (_: ArithmeticException) {
                            throw Layer0Error("ERR_AMOUNT_OVERFLOW", "Noncash allocation FX gain/loss negation overflow")
                        }
                        revSettlementAllocs.add(
                            SettlementAllocInput(
                                settlingLegPeriod = rs.getString(2),
                                settlingLegId = rs.getObject(3) as UUID,
                                settledLegPeriod = rs.getString(4),
                                settledLegId = rs.getObject(5) as UUID,
                                unitCode = rs.getString(6),
                                unitScale = rs.getShort(7),
                                functionalCurrency = rs.getString(8),
                                allocatedTxnAmount = negTxn,
                                allocatedFunctionalAmount = negFunc,
                                realizedFxGainLossMinor = negFx,
                                isCashSettlement = false,
                                isReversal = true,
                            ),
                        )
                    }
                }

                // M-04: Group compensatory reversals by (book_id, origAttributedPeriod) checking period.state per group!
                val legsToReverse = loadEventLegsWithPeriod(exec, req.entityId, eventsToReverse)
                val groupedByBookPeriod = legsToReverse
                    .groupBy { it.leg.bookId to it.attributedPeriod }
                    .toSortedMap(compareBy<Pair<String, PeriodId>> { it.first }.thenBy { it.second.value })

                if (groupedByBookPeriod.isEmpty()) {
                    val revPayload = CanonicalJson.serialize(
                        mapOf(
                            "unwind_id" to unwindId.toString(),
                            "root_event_id" to req.rootEventId.toString(),
                            "reason_code" to req.reasonCode,
                            "vat_ground" to req.vatAmendmentGround?.name,
                            "tax_acct_packet" to etaxBackdateBlocked,
                            "reversal_book_id" to dbBookId,
                            "original_period" to dbOrigPeriod.value,
                            "target_posting_period" to targetPeriod.value,
                        ),
                    )
                    val receipt = tx.commitEventWithAct(
                        actKind = "SIGN:R2D_UNWIND",
                        outcome = "COMMITTED",
                        uiLaneLabel = if (requires5dCfo) "5D" else "5C",
                        signatureScope = "SINGLE_ITEM",
                        authorityBasis = "R2D_CASCADE_UNWIND",
                        signerSawText = wysiwysDoc,
                        signerSawSha256 = wysiwysSha,
                        actor = req.actor.copy(principalKeyId = verifiedPrincipal, hw2faVerified = (req.passkeyAssertion != null)),
                        occurredOn = todayKst,
                        attributedPeriod = targetPeriod,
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
                        legs = emptyList(),
                        settlementAllocs = revSettlementAllocs,
                    )
                    primaryAuthorityActId = receipt.actId
                    reversalEventIds.add(receipt.eventId)
                    reversedNonCashAllocIds.addAll(receipt.allocIds)
                    recordObjectInterventionInTx(
                        exec = exec,
                        entityId = req.entityId,
                        moduleId = rootModuleId,
                        recordType = "sys.r2d_reversal",
                        eventId = receipt.eventId,
                        attributedPeriod = targetPeriod,
                        interventionTag = "REVERSAL",
                        rationaleCode = req.reasonCode,
                        wonDeltaMinor = 0L,
                        currencyCode = "KRW",
                        verifiedAcks = emptyList(),
                        authorityActId = receipt.actId,
                        recordedAtUtc = effNow,
                    )
                } else {
                    var groupIdx = 0
                    for ((groupKey, groupOrigLegs) in groupedByBookPeriod) {
                        val (grpBookId, grpOrigPeriod) = groupKey
                        val grpState = Wr01ClosedPeriodGuard.queryPeriodState(exec, req.entityId, grpBookId, grpOrigPeriod)
                        val grpTargetPeriod = if (grpState == "OPEN") {
                            grpOrigPeriod
                        } else {
                            Wr01ClosedPeriodGuard.resolveNextOpenPeriod(exec, req.entityId, grpBookId, grpOrigPeriod)
                        }
                        tx.assertPeriodProvisioned(grpTargetPeriod)

                        val negatedGroupLegs = groupOrigLegs.map { item ->
                            val l = item.leg
                            val negTxn = try { Math.negateExact(l.amount.amountMinor) } catch (_: ArithmeticException) {
                                throw Layer0Error("ERR_AMOUNT_OVERFLOW", "Ledger leg txn amount negation overflow")
                            }
                            val negFunc = try { Math.negateExact(l.functionalAmount) } catch (_: ArithmeticException) {
                                throw Layer0Error("ERR_AMOUNT_OVERFLOW", "Ledger leg functional amount negation overflow")
                            }
                            l.copy(
                                amount = l.amount.copy(amountMinor = negTxn),
                                functionalAmount = negFunc,
                            )
                        }
                        WriteGate.assertBalancedLegs(negatedGroupLegs)

                        val groupAllocs = if (groupIdx == 0) revSettlementAllocs else emptyList()
                        val revPayload = CanonicalJson.serialize(
                            mapOf(
                                "unwind_id" to unwindId.toString(),
                                "root_event_id" to req.rootEventId.toString(),
                                "reason_code" to req.reasonCode,
                                "vat_ground" to req.vatAmendmentGround?.name,
                                "tax_acct_packet" to etaxBackdateBlocked,
                                "reversal_book_id" to grpBookId,
                                "original_period" to grpOrigPeriod.value,
                                "target_posting_period" to grpTargetPeriod.value,
                                "group_index" to groupIdx,
                            ),
                        )
                        val receipt = tx.commitEventWithAct(
                            actKind = "SIGN:R2D_UNWIND",
                            outcome = "COMMITTED",
                            uiLaneLabel = if (requires5dCfo) "5D" else "5C",
                            signatureScope = "SINGLE_ITEM",
                            authorityBasis = "R2D_CASCADE_UNWIND",
                            signerSawText = wysiwysDoc,
                            signerSawSha256 = wysiwysSha,
                            actor = req.actor.copy(principalKeyId = verifiedPrincipal, hw2faVerified = (req.passkeyAssertion != null)),
                            occurredOn = todayKst,
                            attributedPeriod = grpTargetPeriod,
                            bookId = grpBookId,
                            packId = "sys.core",
                            recordType = "sys.r2d_reversal",
                            recordId = if (groupIdx == 0) unwindId else UUID.randomUUID(),
                            versionNo = 1,
                            status = "REVERSED",
                            compartmentId = dbCompartmentId,
                            targetRef = req.rootEventId,
                            interventionTag = "REVERSAL",
                            payloadJson = revPayload,
                            legs = negatedGroupLegs,
                            settlementAllocs = groupAllocs,
                        )
                        if (primaryAuthorityActId == null) primaryAuthorityActId = receipt.actId
                        reversalEventIds.add(receipt.eventId)
                        reversedNonCashAllocIds.addAll(receipt.allocIds)

                        var reversedWon = 0L
                        for (item in groupOrigLegs) {
                            if (item.leg.functionalAmount > 0L) {
                                reversedWon = try { Math.addExact(reversedWon, item.leg.functionalAmount) } catch (_: ArithmeticException) {
                                    throw Layer0Error("ERR_AMOUNT_OVERFLOW", "Reversed KRW exposure sum overflow")
                                }
                            }
                        }
                        recordObjectInterventionInTx(
                            exec = exec,
                            entityId = req.entityId,
                            moduleId = rootModuleId,
                            recordType = "sys.r2d_reversal",
                            eventId = receipt.eventId,
                            attributedPeriod = grpTargetPeriod,
                            interventionTag = "REVERSAL",
                            rationaleCode = req.reasonCode,
                            wonDeltaMinor = reversedWon,
                            currencyCode = "KRW",
                            verifiedAcks = emptyList(),
                            authorityActId = receipt.actId,
                            recordedAtUtc = effNow,
                        )
                        groupIdx++
                    }
                }
            } else {
                val recPayload = CanonicalJson.serialize(
                    mapOf(
                        "unwind_id" to unwindId.toString(),
                        "mode" to "POST_CMS_OVERPAYMENT_RECEIVABLE",
                        "root_event_id" to req.rootEventId.toString(),
                        "dispatched_outbox_count" to dispatchedOutboxIds.size,
                        "direct_cash_leg_present" to directCashLegPresent,
                    ),
                )
                val receipt = tx.commitEventWithAct(
                    actKind = "SIGN:R2D_POST_CMS_RECOVERY",
                    outcome = "COMMITTED",
                    uiLaneLabel = "5D",
                    signatureScope = "SINGLE_ITEM",
                    authorityBasis = "R2D_POST_CMS_RECOVERY_5D",
                    signerSawText = wysiwysDoc,
                    signerSawSha256 = wysiwysSha,
                    actor = req.actor.copy(principalKeyId = verifiedPrincipal, hw2faVerified = true),
                    occurredOn = todayKst,
                    attributedPeriod = targetPeriod,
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
                )
                primaryAuthorityActId = receipt.actId
            }
            val authorityActId = primaryAuthorityActId!!

            // B-02: Quarantine tainted precedents & purge unwound brain.memory_docs strictly via MemoryDeskPort SPI.
            if (taintedCardIds.isNotEmpty()) {
                port.quarantineTaintedPrecedentsByEvents(
                    exec = exec,
                    entityId = req.entityId,
                    cardIds = taintedCardIds.toList(),
                    revokeSeq = tx.currentRecordedSeq(),
                    revokeActId = authorityActId,
                )
            }

            val hookPurged = req.memoryPurgeHook?.invoke(exec, req.entityId, allImpactedEvents, taintedCardIds.toList()) ?: 0
            val spiPurged = port.purgeUnwoundMemoryDocs(
                exec = exec,
                entityId = req.entityId,
                eventIds = allImpactedEvents,
                cardIds = taintedCardIds.toList(),
            )
            // PR30-m01: Overflow-safe purge counter summation.
            val purgedMemoryDocs = try {
                Math.addExact(hookPurged, spiPurged)
            } catch (_: ArithmeticException) {
                throw Layer0Error("ERR_AMOUNT_OVERFLOW", "Purged memory doc count overflow ($hookPurged + $spiPurged)")
            }

            exec.executeModuleOwnedWrite(
                "approval_desk",
                """
                INSERT INTO approval_desk.r2d_unwind_packet (
                    unwind_id, entity_id, root_event_id, target_posting_period,
                    affected_event_ids, second_order_event_ids, compensated_event_ids, held_proposal_ids,
                    held_outbox_ids, dispatched_outbox_ids, revoked_precedent_card_ids,
                    cash_boundary_crossed, vat_amendment_ground, requires_tax_accountant_packet,
                    urgency_tier, card_mode, reversal_event_ids, authority_act_id, created_at_utc
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ) { ps ->
                ps.setObject(1, unwindId)
                ps.setString(2, req.entityId.value)
                ps.setObject(3, req.rootEventId)
                ps.setString(4, targetPeriod.value)
                ps.setArray(5, exec.createArrayOf("uuid", affectedEvents.toTypedArray()))
                ps.setArray(6, exec.createArrayOf("uuid", secondOrderEvents.toTypedArray()))
                ps.setArray(7, exec.createArrayOf("uuid", compensatedEventIds.toTypedArray()))
                ps.setArray(8, exec.createArrayOf("uuid", heldProposalIds.toTypedArray()))
                ps.setArray(9, exec.createArrayOf("uuid", heldOutboxIds.toTypedArray()))
                ps.setArray(10, exec.createArrayOf("uuid", dispatchedOutboxIds.toTypedArray()))
                ps.setArray(11, exec.createArrayOf("text", taintedCardIds.toTypedArray()))
                ps.setBoolean(12, cashCrossed)
                ps.setString(13, req.vatAmendmentGround?.name)
                ps.setBoolean(14, etaxBackdateBlocked)
                ps.setString(15, urgency.name)
                ps.setString(16, cardMode)
                ps.setArray(17, exec.createArrayOf("uuid", reversalEventIds.toTypedArray()))
                ps.setObject(18, authorityActId)
                ps.setTimestamp(19, Timestamp.from(effNow))
            }

            // CG4-AD-B12: Persist reversed noncash allocation links so later unwinds of the second endpoint cannot double-negate.
            for (i in sourceNonCashAllocIds.indices) {
                val srcAllocId = sourceNonCashAllocIds[i]
                val compAllocId = reversedNonCashAllocIds.getOrNull(i)
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    """
                    INSERT INTO approval_desk.r2d_reversed_noncash_alloc
                        (entity_id, source_alloc_key, unwind_ref, comp_alloc_key, recorded_at_utc)
                    VALUES (?,?,?,?,?)
                    ON CONFLICT (entity_id, source_alloc_key) DO NOTHING
                    """.trimIndent(),
                ) { ps ->
                    ps.setString(1, req.entityId.value)
                    ps.setObject(2, srcAllocId)
                    ps.setObject(3, unwindId)
                    if (compAllocId != null) ps.setObject(4, compAllocId) else ps.setNull(4, java.sql.Types.OTHER)
                    ps.setTimestamp(5, Timestamp.from(effNow))
                }
            }

            // Major #6 + G2-M08(a): Durably enqueue deduplicated treasury bank recall alert whenever cash boundary was crossed.
            if (cashCrossed) {
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    """
                    INSERT INTO approval_desk.r2d_bank_recall_alert
                        (alert_id, entity_id, unwind_ref, root_ref, dispatched_refs, urgency_tier, alert_status, created_at_utc)
                    VALUES (?,?,?,?,?,?,'PENDING_TREASURY_ACTION',?)
                    ON CONFLICT (entity_id, root_ref) DO NOTHING
                    """.trimIndent(),
                ) { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, req.entityId.value)
                    ps.setObject(3, unwindId)
                    ps.setObject(4, req.rootEventId)
                    ps.setArray(5, exec.createArrayOf("uuid", dispatchedOutboxIds.toTypedArray()))
                    ps.setString(6, urgency.name)
                    ps.setTimestamp(7, Timestamp.from(effNow))
                }
            }

            R2dUnwindResult(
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
        }
    }

    // =========================================================================
    // 8. Card 5T (Informal-Promise & Truth-Conflict Capture via MemoryDeskPort SPI)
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
        currencyCode: String = "KRW",
    ): UUID {
        StaffAiAndSplittingGuard.assertNoDirectWorkspaceCommitOrSign(originSurface, "SIGN")
        SourceChannel.parseStrict(claimChannel, originTaint)
        // PR30-B07: Reject blank contractId / partyId immediately (never allow empty scope matching).
        val normContract = CanonicalJson.normalizeNfc(contractId).trim()
        val normParty = CanonicalJson.normalizeNfc(partyId).trim()
        val normCcy = CanonicalJson.normalizeNfc(currencyCode).trim().uppercase()
        if (normContract.isEmpty() || normParty.isEmpty() || normCcy.isEmpty()) {
            throw Layer0Error("ERR_5T_INVALID_SCOPE", "Card 5T requires non-blank contractId, partyId, and currencyCode")
        }
        if (originTaint == OriginTaint.EXTERNAL_UNTRUSTED && disposition == TruthConflictDisposition.HONOR_AS_SIGNED_AMENDMENT) {
            throw Layer0Error("ERR_5T_UNTRUSTED_CANNOT_HONOR_DIRECTLY", "Untrusted external claim cannot directly honor amendment without signed 5D act")
        }
        if (disposition == TruthConflictDisposition.HONOR_AS_SIGNED_AMENDMENT && signedAmendmentActId == null) {
            throw Layer0Error("ERR_5T_SIGNED_AMENDMENT_REQUIRED", "HONOR_AS_SIGNED_AMENDMENT requires signedAmendmentActId")
        }
        val wonGap = Math.subtractExact(claimedAmountMinor, signedAmountMinor)
        return writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            EntityFreezeGuard.assertNotFrozen(exec, entityId)
            val effNow = tx.effNow
            val seatInfo = tx.verifyActiveHumanSeatInfo(actor)
            val verifiedPrincipal = seatInfo.principalKeyId
            val isCfo = actor.seatId == "SEAT_CFO" ||
                seatInfo.seatCode.equals("CFO", ignoreCase = true) ||
                seatInfo.roleTags.any { it.equals("CFO", ignoreCase = true) }
            if (compartmentId != "DEFAULT" && compartmentId !in seatInfo.compartments && !isCfo) {
                throw Layer0Error(
                    "ERR_COMPARTMENT_ACCESS_DENIED",
                    "Actor seat '${actor.seatId}' lacks compartment '$compartmentId' for Card 5T disposition",
                )
            }

            // CG4-AD-B13 + PR30-B07 + G3-M08: Validate 5D human amendment act via exact structured JSON fields,
            // amendment/spot-override record type, AND currency parity!
            if (signedAmendmentActId != null) {
                val validSignAct = exec.queryReadOnly(
                    """
                    SELECT sa.entity_id, sa.act_kind, sa.outcome, sa.ui_lane_label,
                           sa.actor_ref_json->>'actor_kind' AS actor_kind,
                           sa.signer_saw_text,
                           sp.bundle_payload_json::text AS proposal_json,
                           sp.record_type AS proposal_record_type,
                           sp.currency_code AS proposal_currency_code,
                           ev.record_type AS event_record_type,
                           ev.payload_json::text AS event_payload_json
                    FROM t3.sealed_act sa
                    LEFT JOIN public.staged_proposal sp
                      ON sp.entity_id = sa.entity_id AND sp.proposal_id = sa.staged_proposal_id
                    LEFT JOIN public.event ev
                      ON ev.entity_id = sa.entity_id AND ev.authority_act_id = sa.act_id
                    WHERE sa.act_id = ?
                    LIMIT 1
                    """.trimIndent(),
                    binder = { ps -> ps.setObject(1, signedAmendmentActId) },
                ) { rs ->
                    if (!rs.next()) {
                        false
                    } else {
                        val actKind = rs.getString("act_kind")
                        val effRecType = (rs.getString("event_record_type") ?: rs.getString("proposal_record_type")).orEmpty().lowercase()
                        val propCcy = rs.getString("proposal_currency_code")?.trim()?.uppercase()
                        val isAmendmentOrOverrideType = actKind == "SIGN:SPOT_OVERRIDE" ||
                            effRecType.contains("amend") ||
                            effRecType.contains("override") ||
                            effRecType.contains("contract") ||
                            effRecType.contains("addendum") ||
                            effRecType.contains("change_order") ||
                            effRecType.contains("truth_conflict")
                        val ccyHeaderOk = propCcy == null || propCcy == normCcy
                        val headerOk = rs.getString("entity_id") == entityId.value &&
                            actKind.startsWith("SIGN:") &&
                            rs.getString("outcome") in setOf("COMMITTED", "SEALED") &&
                            rs.getString("ui_lane_label") == "5D" &&
                            rs.getString("actor_kind") == "HUMAN" &&
                            isAmendmentOrOverrideType &&
                            ccyHeaderOk
                        if (!headerOk) {
                            false
                        } else {
                            // G2-M11(a) + G3-M08: Require a SINGLE co-located JSON object containing exact (contract, party, amount)
                            // AND compatible currency_code!
                            val contractKeys = setOf("contract_id", "master_contract_id")
                            val partyKeys = setOf("party_id", "counterparty_id", "vendor_code", "buyer")
                            val amountKeys = setOf("amended_amount_minor", "claimed_amount_minor", "amount_minor")
                            fun hasColocatedMatch(node: com.fasterxml.jackson.databind.JsonNode?): Boolean {
                                if (node == null || node.isNull) return false
                                if (node.isObject) {
                                    var objContractMatch = false
                                    var objPartyMatch = false
                                    var objAmountMatch = false
                                    var objCcyMismatch = false
                                    val it = node.fields()
                                    while (it.hasNext()) {
                                        val (k, v) = it.next()
                                        if (v != null && !v.isNull && v.isTextual) {
                                            val tv = CanonicalJson.normalizeNfc(v.asText()).trim()
                                            if (k in contractKeys && tv == normContract) objContractMatch = true
                                            if (k in partyKeys && tv == normParty) objPartyMatch = true
                                            if (k == "currency_code" && !tv.equals(normCcy, ignoreCase = true)) objCcyMismatch = true
                                        } else if (v != null && v.isIntegralNumber && v.canConvertToLong() && k in amountKeys && v.longValue() == claimedAmountMinor) {
                                            objAmountMatch = true
                                        }
                                    }
                                    if (objContractMatch && objPartyMatch && objAmountMatch && !objCcyMismatch) return true
                                    val childIt = node.elements()
                                    while (childIt.hasNext()) {
                                        val ch = childIt.next()
                                        if ((ch.isObject || ch.isArray) && hasColocatedMatch(ch)) return true
                                    }
                                    return false
                                }
                                if (node.isArray) {
                                    for (elem in node) {
                                        if (hasColocatedMatch(elem)) return true
                                    }
                                }
                                return false
                            }
                            val committedPayloadDoc = rs.getString("event_payload_json")
                            val fallbackProposalDoc = if (committedPayloadDoc == null) rs.getString("proposal_json") else null
                            listOfNotNull(committedPayloadDoc, fallbackProposalDoc).any { rawDoc ->
                                runCatching { CanonicalJson.mapper.readTree(rawDoc) }.getOrNull()?.let { hasColocatedMatch(it) } == true
                            }
                        }
                    }
                }
                if (!validSignAct) {
                    throw Layer0Error(
                        "ERR_5T_SIGNED_AMENDMENT_INVALID",
                        "signedAmendmentActId '$signedAmendmentActId' is not a 5D human amendment/override SIGN act matching contract='$normContract', party='$normParty', currency='$normCcy' for entity '${entityId.value}'",
                    )
                }
            }

            val conflictId = UUID.randomUUID()
            val wysiwysDoc = CanonicalJson.serialize(
                linkedMapOf<String, Any?>(
                    "schema" to "SignerSawCanonicalDoc_V1",
                    "kind" to "CARD_5T_TRUTH_CONFLICT",
                    "conflict_id" to conflictId.toString(),
                    "contract_id" to contractId,
                    "party_id" to partyId,
                    "currency_code" to normCcy,
                    "signed_amount_minor" to signedAmountMinor,
                    "claimed_amount_minor" to claimedAmountMinor,
                    "won_gap_minor" to wonGap,
                    "disposition" to disposition.name,
                    "signed_amendment_act_id" to signedAmendmentActId?.toString(),
                ),
            )
            val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
            val actId = tx.sealAct(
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
                bumpRecordedSeq = false,
            ).actId

            // B-02: Persist Card 5T dispute strictly into canonical `core_memory.card_5t_dispute` via MemoryDeskPort SPI.
            requireMemoryPort().recordCard5tDispute(
                exec = exec,
                cmd = Card5tDisputeCommand(
                    disputeId = conflictId,
                    entityId = entityId,
                    compartmentId = compartmentId,
                    contractId = contractId,
                    partyId = partyId,
                    sourceEventId = sourceEventId,
                    claimChannel = claimChannel,
                    originTaint = originTaint,
                    signedAmountMinor = signedAmountMinor,
                    claimedAmountMinor = claimedAmountMinor,
                    functionalGapMinor = wonGap,
                    claimSummaryText = CanonicalJson.normalizeNfc(claimSummaryKo),
                    disposition = disposition.name,
                    rationaleCode = rationaleCode,
                    signedAmendmentActId = signedAmendmentActId,
                    authorityActId = actId,
                    recordedAtUtc = effNow,
                ),
            )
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
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
    ) {
        val normCp = CanonicalJson.normalizeNfc(counterpartyId).trim()
        writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            val exec = tx.moduleExecutor()
            EntityFreezeGuard.assertNotFrozen(exec, entityId)
            // PR30-M04: Require authenticated active admin/board caller and bind person/principal IDs into metaSha!
            val callerInfo = tx.verifyActiveHumanSeatInfo(caller)
            val isAuthorized = caller.seatId in ADMIN_SEAT_IDS ||
                caller.seatId == "SEAT_DIR_IND" ||
                callerInfo.seatCode.uppercase() in (ADMIN_SEAT_CODES + setOf("DIR_IND", "DIRECTOR")) ||
                callerInfo.roleTags.any { it.uppercase() in (ADMIN_SEAT_CODES + setOf("BOARD_DIRECTOR")) }
            if (!isAuthorized) {
                throw Layer0Error(
                    "ERR_COMM398_REGISTER_UNAUTHORIZED",
                    "Seat '${caller.seatId}' is not authorized to register Art. 398 related parties",
                )
            }
            val metaSha = CanonicalJson.sha256Tagged(
                CanonicalJson.serialize(
                    linkedMapOf(
                        "counterparty_id" to normCp,
                        "interested_seat_id" to interestedSeatId,
                        "interested_person_token_id" to interestedPersonTokenId,
                        "interested_principal_key_id" to interestedPrincipalKeyId,
                        "relationship_kind" to relationshipKind,
                    ),
                ),
            )
            val seq = tx.sealAct(
                bundleSha256 = metaSha,
                actKind = "SYS:REGISTER_RELATED_PARTY",
                outcome = "SEALED",
                uiLaneLabel = "5D",
                committedIds = listOf(normCp),
                authorityBasis = "COMM_ACT_398_REGISTRY",
                actor = caller.copy(principalKeyId = callerInfo.principalKeyId),
                actPayloadSha256 = metaSha,
                bumpRecordedSeq = true,
            ).recordedSeq!!
            exec.executeModuleOwnedWrite(
                "approval_desk",
                """
                INSERT INTO approval_desk.related_party_registry (
                    row_id, entity_id, counterparty_id, interested_seat_id,
                    interested_person_token_id, interested_principal_key_id,
                    relationship_kind, valid_from_seq
                ) VALUES (?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ) { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, normCp)
                ps.setString(4, interestedSeatId)
                ps.setString(5, interestedPersonTokenId)
                ps.setString(6, interestedPrincipalKeyId)
                ps.setString(7, relationshipKind)
                ps.setLong(8, seq)
            }
        }
    }

    @Deprecated("Unauthenticated registerRelatedParty is retired (PR30-M04); pass authenticated CFO/CEO/CISO/Board caller ActorRef")
    fun registerRelatedParty(
        entityId: EntityId,
        counterpartyId: String,
        interestedSeatId: String,
        interestedPersonTokenId: String,
        interestedPrincipalKeyId: String,
        relationshipKind: String,
        nowUtc: Instant = Instant.now(),
    ) {
        throw Layer0Error(
            "ERR_COMM398_CALLER_REQUIRED",
            "Unauthenticated registerRelatedParty overload is retired (PR30-M04); authenticated CFO/CEO/CISO/Board caller required for '${entityId.value}'/$counterpartyId",
        )
    }

    fun openComm398BoardResolution(
        entityId: EntityId,
        proposalId: UUID,
        counterpartyId: String,
        exposureMinor: Long,
        totalBoardDirectors: Int,
        currencyCode: String = "KRW",
    ): UUID {
        // CG4-AD-B05: Reject out-of-range board counts before Short conversion (prevents 65539.toShort() == 3 narrowing exploit).
        if (totalBoardDirectors !in 3..Short.MAX_VALUE.toInt()) {
            throw Layer0Error("ERR_COMM398_INVALID_BOARD_SIZE", "Art. 398 board size must be in 3..${Short.MAX_VALUE}, got $totalBoardDirectors")
        }
        if (exposureMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Art. 398 resolution exposureMinor must be > 0")
        }
        val normCp = CanonicalJson.normalizeNfc(counterpartyId).trim()
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                // G2-M07: Lock entity_chain_head FOR UPDATE before assertNotFrozen to serialize against concurrent freeze!
                conn.prepareStatement(
                    "SELECT 1 FROM t3.entity_chain_head WHERE entity_id = ? AND chain_id = 'default' FOR UPDATE",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().close()
                }
                EntityFreezeGuard.assertNotFrozen(conn, entityId)

                // PR30-B08: Case-insensitive active board roster check!
                val activeBoardCount = conn.prepareStatement(
                    """
                    SELECT COUNT(DISTINCT seat_id)::INTEGER
                    FROM public.t1_org_seat
                    WHERE entity_id = ? AND valid_to_seq IS NULL AND status = 'ACTIVE'
                      AND (
                          seat_id IN ('SEAT_CFO', 'SEAT_CEO', 'SEAT_DIR_IND')
                          OR UPPER(seat_code) IN ('CFO', 'CEO', 'DIR_IND', 'DIRECTOR')
                          OR EXISTS (SELECT 1 FROM unnest(role_tags) rt WHERE UPPER(rt) = 'BOARD_DIRECTOR')
                      )
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                if (activeBoardCount >= 3 && totalBoardDirectors < activeBoardCount) {
                    throw Layer0Error(
                        "ERR_COMM398_INVALID_BOARD_SIZE",
                        "Art. 398 totalBoardDirectors ($totalBoardDirectors) cannot be smaller than active board roster ($activeBoardCount)",
                    )
                }

                // Major #7 + PR30-B08: Load authoritative proposal_content_sha256, exposure_minor, currency_code, AND verify counterparty belongs to staged proposal!
                val propInfo = conn.prepareStatement(
                    """
                    SELECT proposal_content_sha256, exposure_minor, currency_code, bundle_payload_json::text
                    FROM public.staged_proposal
                    WHERE entity_id = ? AND proposal_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, proposalId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) {
                            throw Layer0Error("ERR_PROPOSAL_NOT_FOUND", "Proposal $proposalId does not belong to entity '${entityId.value}'")
                        }
                        val rootNode = CanonicalJson.mapper.readTree(rs.getString(4))
                        val legs = parseStagedLegs(rootNode.get("legs"))
                        val stagedTarget = resolveAuthoritativeCounterpartiesAndContract(
                            rootNode = rootNode,
                            legs = legs,
                            callerCounterpartyId = null,
                            callerContractId = null,
                        )
                        if (stagedTarget.counterparties.isNotEmpty() && normCp !in stagedTarget.counterparties) {
                            throw Layer0Error(
                                "ERR_COMM398_COUNTERPARTY_MISMATCH",
                                "Art. 398 counterparty '$normCp' is absent from staged proposal counterparties ${stagedTarget.counterparties}",
                            )
                        }
                        val propCcy = rs.getString(3)
                        // G3-M06 + G3-B04(c): Reject mixed-currency legs and derive native exposure in propCcy (keeping functional KRW separate)!
                        resolveProposalCurrencyScale(propCcy, legs)
                        val authExposure = if (propCcy == "KRW") {
                            maxOf(rs.getLong(2), sumPositiveCurrencyExposure(legs))
                        } else {
                            maxOf(rs.getLong(2), sumPositiveTxnCurrencyExposure(legs, propCcy))
                        }
                        Triple(rs.getString(1), authExposure, propCcy)
                    }
                }
                val (proposalSha, authExposure, authCcy) = propInfo
                if (exposureMinor != authExposure || currencyCode != authCcy) {
                    throw Layer0Error(
                        "ERR_COMM398_EXPOSURE_MISMATCH",
                        "Art. 398 resolution ($exposureMinor $currencyCode) mismatches staged proposal ($authExposure $authCcy)",
                    )
                }
                val interest = CommercialAct398Guard.lookupRelatedPartyInterest(conn, entityId, normCp)
                if (!interest.isRelatedParty) {
                    throw Layer0Error("ERR_COMM398_NOT_RELATED_PARTY", "Counterparty '$normCp' is not registered as related party")
                }
                val resId = UUID.randomUUID()
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.board_398_resolution (
                        resolution_id, entity_id, proposal_id, proposal_content_sha256,
                        counterparty_id, exposure_minor, currency_code, total_board_directors,
                        recused_person_tokens, recused_principal_keys, status
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,'PENDING_BOARD_QUORUM')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, resId)
                    ps.setString(2, entityId.value)
                    ps.setObject(3, proposalId)
                    ps.setString(4, proposalSha)
                    ps.setString(5, normCp)
                    ps.setLong(6, authExposure)
                    ps.setString(7, authCcy)
                    ps.setShort(8, totalBoardDirectors.toShort())
                    ps.setArray(9, conn.createArrayOf("text", interest.interestedPersonTokens.toTypedArray()))
                    ps.setArray(10, conn.createArrayOf("text", interest.interestedPrincipalKeys.toTypedArray()))
                    ps.executeUpdate()
                }
                conn.commit()
                return resId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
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
    ): Comm398VoteResult = writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
        val exec = tx.moduleExecutor()
        EntityFreezeGuard.assertNotFrozen(exec, entityId)
        val effNow = tx.effNow
        val seatInfo = tx.verifyActiveHumanSeatInfo(director)
        val verifiedPrincipal = seatInfo.principalKeyId

        val isBoardDirector = director.seatId in setOf("SEAT_CFO", "SEAT_CEO", "SEAT_DIR_IND") ||
            seatInfo.seatCode.uppercase() in setOf("CFO", "CEO", "DIR_IND", "DIRECTOR") ||
            seatInfo.roleTags.any { it.equals("BOARD_DIRECTOR", ignoreCase = true) }
        if (!isBoardDirector) {
            throw Layer0Error(
                "ERR_COMM398_NOT_BOARD_DIRECTOR",
                "Seat '${director.seatId}' is not a board director eligible to vote under Commercial Act Art. 398",
            )
        }

        val row = exec.queryModuleOwnedForUpdate(
            "approval_desk",
            "SELECT * FROM approval_desk.board_398_resolution WHERE entity_id = ? AND resolution_id = ? FOR UPDATE",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, resolutionId)
            },
        ) { rs ->
            if (!rs.next()) throw Layer0Error("ERR_COMM398_NOT_FOUND", "Unknown Art. 398 resolution $resolutionId")
            if (rs.getString("status") != "PENDING_BOARD_QUORUM") {
                throw Layer0Error("ERR_COMM398_ALREADY_DECIDED", "Resolution already ${rs.getString("status")}")
            }
            @Suppress("UNCHECKED_CAST")
            val recPersons = (rs.getArray("recused_person_tokens").array as Array<String>).toSet()
            @Suppress("UNCHECKED_CAST")
            val recPrincipals = (rs.getArray("recused_principal_keys").array as Array<String>).toSet()
            mapOf(
                "proposal_id" to (rs.getObject("proposal_id") as UUID),
                "proposal_sha" to rs.getString("proposal_content_sha256"),
                "exposure_minor" to rs.getLong("exposure_minor"),
                "currency_code" to rs.getString("currency_code"),
                "total" to rs.getInt("total_board_directors"),
                "cp" to rs.getString("counterparty_id"),
                "rec_persons" to recPersons,
                "rec_principals" to recPrincipals,
            )
        }

        val proposalId = row["proposal_id"] as UUID
        val proposalSha = row["proposal_sha"] as String
        val exposureMinor = row["exposure_minor"] as Long
        val currencyCode = row["currency_code"] as String
        val total = row["total"] as Int
        val cp = row["cp"] as String

        val liveInterest = CommercialAct398Guard.lookupRelatedPartyInterest(exec, entityId, cp)
        @Suppress("UNCHECKED_CAST")
        val combinedInterest = CommercialAct398Guard.RelatedPartyInterest(
            interestedSeatIds = liveInterest.interestedSeatIds,
            interestedPersonTokens = (row["rec_persons"] as Set<String>) + liveInterest.interestedPersonTokens,
            interestedPrincipalKeys = (row["rec_principals"] as Set<String>) + liveInterest.interestedPrincipalKeys,
        )
        CommercialAct398Guard.assertNotRecused(combinedInterest, director, verifiedPrincipal)

        // CG4-AD-B05: Load ALL immutable board_398_vote rows and revalidate every prior vote against live recusal sets!
        val priorVotes = exec.queryReadOnly(
            """
            SELECT voter_seat_id, voter_person_token_id, voter_principal_key_id
            FROM approval_desk.board_398_vote
            WHERE entity_id = ? AND resolution_id = ?
            ORDER BY voted_at_utc ASC
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, resolutionId)
            },
        ) { rs ->
            val out = mutableListOf<Triple<String, String, String>>()
            while (rs.next()) {
                out.add(Triple(rs.getString(1), rs.getString(2), rs.getString(3)))
            }
            out
        }
        if (priorVotes.any { it.first == director.seatId || it.second == director.personTokenId || it.third == verifiedPrincipal }) {
            throw Layer0Error("ERR_COMM398_DUPLICATE_VOTE", "Director already voted on Art. 398 resolution")
        }

        // PR30-B08 + G3-M09: Compute live active board director count BEFORE WYSIWYS signing so director binds the real live denominator!
        val liveBoardCount = exec.queryReadOnly(
            """
            SELECT COUNT(DISTINCT seat_id)::INTEGER
            FROM public.t1_org_seat
            WHERE entity_id = ? AND valid_to_seq IS NULL AND status = 'ACTIVE'
              AND (
                  seat_id IN ('SEAT_CFO', 'SEAT_CEO', 'SEAT_DIR_IND')
                  OR UPPER(seat_code) IN ('CFO', 'CEO', 'DIR_IND', 'DIRECTOR')
                  OR EXISTS (SELECT 1 FROM unnest(role_tags) rt WHERE UPPER(rt) = 'BOARD_DIRECTOR')
              )
            """.trimIndent(),
            binder = { ps -> ps.setString(1, entityId.value) },
        ) { rs -> rs.next(); rs.getInt(1) }
        val effectiveBoardDenominator = maxOf(total, liveBoardCount)

        // Major #7 + G3-M09: Bind proposal_id, proposal_content_sha256, exposure_minor, currency_code, AND live effectiveBoardDenominator into signed WYSIWYS!
        val wysiwysDoc = buildComm398VoteWysiwysDoc(
            entityId = entityId,
            resolutionId = resolutionId,
            proposalId = proposalId,
            proposalContentSha256 = proposalSha,
            counterpartyId = cp,
            exposureMinor = exposureMinor,
            currencyCode = currencyCode,
            totalBoardDirectors = effectiveBoardDenominator,
        )
        val wysiwysSha = CanonicalJson.sha256Tagged(wysiwysDoc)
        // CG4-AD-B04: Require cryptographic WebAuthn Passkey WYSIWYS assertion on Art. 398 board votes (boolean bypass removed).
        val assertion = passkeyAssertion
            ?: throw Layer0Error("ERR_2FA_REQUIRED", "Art. 398 board vote requires cryptographic Lane 5D WebAuthn Passkey WYSIWYS verification (CG4-AD-B04)")
        authService.verifyWebAuthnWysiwysInTx(
            exec, entityId, director, verifiedPrincipal, wysiwysSha, assertion,
            expectedRpId, expectedOrigin, tlsVersion,
        )

        val voteActId = tx.sealAct(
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
            bumpRecordedSeq = false,
        ).actId

        // Insert immutable board_398_vote row FIRST so DB trigger trg_board398_guard verifies every approver has a backed vote row!
        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            INSERT INTO approval_desk.board_398_vote (
                vote_id, entity_id, resolution_id, voter_seat_id, voter_person_token_id,
                voter_principal_key_id, credential_id, wysiwys_sha256, sealed_vote_ref, voted_at_utc
            ) VALUES (?,?,?,?,?,?,?,?,?,?)
            """.trimIndent(),
        ) { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId.value)
            ps.setObject(3, resolutionId)
            ps.setString(4, director.seatId!!)
            ps.setString(5, director.personTokenId!!)
            ps.setString(6, verifiedPrincipal)
            ps.setString(7, assertion.credentialId)
            ps.setString(8, wysiwysSha)
            ps.setObject(9, voteActId)
            ps.setTimestamp(10, Timestamp.from(effNow))
        }

        // G2-M07: Re-evaluate ALL votes (prior + current) filtering out BOTH recused directors AND departed/inactive directors!
        val boardCheckNow = authoritativeClockNow(exec)
        val survivingVotes = (priorVotes + Triple(director.seatId!!, director.personTokenId!!, verifiedPrincipal))
            .filter { (vSeat, vPerson, vPrincipal) ->
                vSeat !in combinedInterest.interestedSeatIds &&
                    vPerson !in combinedInterest.interestedPersonTokens &&
                    vPrincipal !in combinedInterest.interestedPrincipalKeys &&
                    isLiveActiveBoardDirectorVote(exec, entityId, vSeat, vPerson, vPrincipal, boardCheckNow)
            }
        val appPersons = survivingVotes.map { it.second }.distinct()
        val appPrincipals = survivingVotes.map { it.third }.distinct()
        val quorumMet = CommercialAct398Guard.isTwoThirdsQuorumMet(minOf(appPersons.size, appPrincipals.size), effectiveBoardDenominator)
        val newStatus = if (quorumMet) "APPROVED_QUORUM_MET" else "PENDING_BOARD_QUORUM"

        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            UPDATE approval_desk.board_398_resolution
            SET recused_person_tokens = ?, recused_principal_keys = ?,
                approving_person_tokens = ?, approving_principal_keys = ?,
                status = ?, final_act_id = ?, updated_at_utc = ?
            WHERE entity_id = ? AND resolution_id = ?
            """.trimIndent(),
        ) { ps ->
            ps.setArray(1, exec.createArrayOf("text", combinedInterest.interestedPersonTokens.toTypedArray()))
            ps.setArray(2, exec.createArrayOf("text", combinedInterest.interestedPrincipalKeys.toTypedArray()))
            ps.setArray(3, exec.createArrayOf("text", appPersons.toTypedArray()))
            ps.setArray(4, exec.createArrayOf("text", appPrincipals.toTypedArray()))
            ps.setString(5, newStatus)
            if (quorumMet) ps.setObject(6, voteActId) else ps.setNull(6, java.sql.Types.OTHER)
            ps.setTimestamp(7, Timestamp.from(effNow))
            ps.setString(8, entityId.value)
            ps.setObject(9, resolutionId)
        }
        Comm398VoteResult(
            resolutionId = resolutionId,
            validDisinterestedApprovals = minOf(appPersons.size, appPrincipals.size),
            totalBoardDirectors = effectiveBoardDenominator,
            quorumMet = quorumMet,
            status = newStatus,
            voteActId = voteActId,
        )
    }

    // =========================================================================
    // 10. C2 09:00 / 15:00 KST Digest Batcher & P0/P1/P2 Isolation
    // =========================================================================

    fun buildKstDigestBatch(
        entityId: EntityId,
        seatId: String,
        caller: ActorRef,
        nowUtc: Instant = Instant.now(),
        unverifiedCandidateIds: List<UUID> = emptyList(),
        featureFlags: Map<String, Boolean> = emptyMap(),
    ): DigestBatchPlan {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                // CG4-AD-B13 + G2-m05: Authenticate caller strictly against authoritative clock_timestamp() & trusted scheduler boundary.
                val dbNow = authoritativeClockNow(conn)
                when (caller.actorKind) {
                    ActorKind.SYSTEM_SCHEDULER -> {
                        val validScheduler = (caller.actorId.startsWith("system:") || caller.actorId.startsWith("scheduler:")) &&
                            caller.seatId == null && caller.personTokenId == null && caller.agentId == null
                        if (!validScheduler) {
                            throw Layer0Error(
                                "ERR_DIGEST_UNAUTHORIZED",
                                "Malformed SYSTEM_SCHEDULER caller '${caller.actorId}' rejected on KST digest boundary (G2-m05)",
                            )
                        }
                    }
                    ActorKind.HUMAN -> {
                        val callerInfo = WriteGate.verifyActiveHumanSeatInfo(conn, entityId, caller, dbNow)
                        val isSelfSeat = caller.seatId == seatId
                        val isAdmin = caller.seatId in ADMIN_SEAT_IDS ||
                            callerInfo.seatCode.uppercase() in ADMIN_SEAT_CODES ||
                            callerInfo.roleTags.any { it.uppercase() in ADMIN_SEAT_CODES }
                        if (!isSelfSeat && !isAdmin) {
                            throw Layer0Error(
                                "ERR_DIGEST_UNAUTHORIZED",
                                "Caller seat '${caller.seatId}' is not authorized to build KST digest for seat '$seatId'",
                            )
                        }
                    }
                    else -> throw Layer0Error(
                        "ERR_DIGEST_UNAUTHORIZED",
                        "Actor kind '${caller.actorKind}' is not authorized to build KST digest batches",
                    )
                }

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

                // CG4-AD-B13 + G2-M09: Require urgency_tier='ROUTINE' AND STAGED_UNVERIFIED provenance on every unverifiedCandidateId!
                val validatedUnverified = if (unverifiedCandidateIds.isEmpty()) {
                    emptyList()
                } else {
                    val distinctIds = unverifiedCandidateIds.distinct()
                    val existingValid = hashSetOf<UUID>()
                    conn.prepareStatement(
                        """
                        SELECT proposal_id
                        FROM public.staged_proposal
                        WHERE entity_id = ?
                          AND status = 'PENDING_APPROVAL'
                          AND urgency_tier = 'ROUTINE'
                          AND proposal_id = ANY(?)
                          AND COALESCE(bundle_payload_json->>'compartment_id', 'DEFAULT') = ANY(?)
                          AND (
                              COALESCE(taint_envelope_json->>'verified', 'true') = 'false'
                              OR EXISTS (
                                  SELECT 1
                                  FROM jsonb_array_elements_text(COALESCE(taint_envelope_json->'fence_tags', '[]'::jsonb)) AS ft
                                  WHERE ft IN ('STAGED_UNVERIFIED', 'OCR_STAGED_UNVERIFIED')
                              )
                              OR bundle_payload_json->'payload'->>'lifecycle_state' = 'STAGED_UNVERIFIED'
                          )
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, entityId.value)
                        ps.setArray(2, conn.createArrayOf("uuid", distinctIds.toTypedArray()))
                        ps.setArray(3, conn.createArrayOf("text", seatCompartments.toTypedArray()))
                        ps.executeQuery().use { rs ->
                            while (rs.next()) existingValid.add(rs.getObject(1) as UUID)
                        }
                    }
                    val invalidIds = distinctIds.filter { it !in existingValid }
                    if (invalidIds.isNotEmpty()) {
                        throw Layer0Error(
                            "ERR_DIGEST_CANDIDATE_UNAUTHORIZED",
                            "Unverified digest candidate IDs must be pending ROUTINE STAGED_UNVERIFIED proposals in seat's compartments for '${entityId.value}': $invalidIds",
                        )
                    }
                    distinctIds
                }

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

                val nowKst = ZonedDateTime.ofInstant(nowUtc, KST)
                val nextHour = digestHours.firstOrNull {
                    it > nowKst.hour || (it == nowKst.hour && nowKst.minute == 0 && nowKst.second == 0 && nowKst.nano == 0)
                }
                val slotDate = if (nextHour != null) nowKst.toLocalDate() else nowKst.toLocalDate().plusDays(1)
                val slotHour = nextHour ?: digestHours.first()
                val slotLabel = String.format("%s %02d:00 KST", slotDate, slotHour)

                val allUnverifiedOrdered = LinkedHashSet<UUID>(validatedUnverified)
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
                           taint_envelope_json::text,
                           bundle_payload_json->'payload'->>'lifecycle_state' AS lifecycle_state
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
                            // G2-M09: P0 STATUTORY_DEADLINE & P1 CASH_BLOCKING are ALWAYS routed immediately (never suppressed by unverified cap)!
                            when (tier) {
                                UrgencyTier.STATUTORY_DEADLINE -> p0.add(pid)
                                UrgencyTier.CASH_BLOCKING -> p1.add(pid)
                                UrgencyTier.ROUTINE -> {
                                    val taint = parseTaintEnvelope(rs.getString("taint_envelope_json"))
                                    val lifecycleState = rs.getString("lifecycle_state")
                                    // G3-M10: Auto-classify pending ROUTINE STAGED_UNVERIFIED proposals directly from persisted
                                    // taint_envelope_json/lifecycle_state and enforce the C2 maxUnverified=3 cap even when unverifiedCandidateIds is empty!
                                    val isStagedUnverified = !taint.verified ||
                                        taint.fenceTags.any { it == "STAGED_UNVERIFIED" || it == "OCR_STAGED_UNVERIFIED" } ||
                                        lifecycleState == "STAGED_UNVERIFIED"
                                    if (pid in allUnverifiedOrdered || isStagedUnverified) {
                                        allUnverifiedOrdered.add(pid)
                                        continue
                                    }
                                    @Suppress("UNCHECKED_CAST")
                                    val vFlags = (rs.getArray("violation_flags").array as Array<String>)
                                    @Suppress("UNCHECKED_CAST")
                                    val acks = (rs.getArray("required_high_risk_acks").array as Array<String>)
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
                                        UntaintedPayload.isEligibleForLane5A(taint)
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

                val allUnverifiedList = allUnverifiedOrdered.toList()
                val includedUnverified = allUnverifiedList.take(maxUnverified)
                val deferredUnverified = (allUnverifiedList.size - includedUnverified.size).coerceAtLeast(0)
                conn.commit()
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
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }
    }

    fun recordIgnoredCardsAggregate(
        entityId: EntityId,
        dateKst: LocalDate,
        moduleId: String,
        urgencyTier: UrgencyTier,
        cardType: CardPattern,
        ignoredCount: Int,
        caller: ActorRef,
        dedupKey: String,
        createdCount: Int = ignoredCount,
        nowUtc: Instant = Instant.now(),
    ): Boolean {
        if (ignoredCount < 0 || createdCount < 0) {
            throw Layer0Error("ERR_INVALID_IGNORED_COUNT", "ignoredCount and createdCount must be >= 0")
        }
        val normDedup = CanonicalJson.normalizeNfc(dedupKey).trim()
        if (normDedup.isEmpty() || normDedup.length > 200) {
            throw Layer0Error("ERR_IGNORED_DEDUP_KEY_REQUIRED", "Non-blank dedupKey (<= 200 chars) required for idempotent ignored-card aggregation")
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entityId)
                // G2-M07: Lock entity_chain_head FOR UPDATE before assertNotFrozen to serialize against concurrent freeze!
                conn.prepareStatement(
                    "SELECT 1 FROM t3.entity_chain_head WHERE entity_id = ? AND chain_id = 'default' FOR UPDATE",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().close()
                }
                EntityFreezeGuard.assertNotFrozen(conn, entityId)
                // CG4-AD-B13 + G2-m05: Require trusted SYSTEM_SCHEDULER or active human CFO/CEO/CISO admin at clock_timestamp().
                val dbNow = authoritativeClockNow(conn)
                when (caller.actorKind) {
                    ActorKind.SYSTEM_SCHEDULER -> {
                        val validScheduler = (caller.actorId.startsWith("system:") || caller.actorId.startsWith("scheduler:")) &&
                            caller.seatId == null && caller.personTokenId == null && caller.agentId == null
                        if (!validScheduler) {
                            throw Layer0Error(
                                "ERR_IGNORED_CARDS_UNAUTHORIZED",
                                "Malformed SYSTEM_SCHEDULER caller '${caller.actorId}' rejected on ignored-cards aggregate boundary (G2-m05)",
                            )
                        }
                    }
                    ActorKind.HUMAN -> {
                        val callerInfo = WriteGate.verifyActiveHumanSeatInfo(conn, entityId, caller, dbNow)
                        val isAdmin = caller.seatId in ADMIN_SEAT_IDS ||
                            callerInfo.seatCode.uppercase() in ADMIN_SEAT_CODES ||
                            callerInfo.roleTags.any { it.uppercase() in ADMIN_SEAT_CODES }
                        if (!isAdmin) {
                            throw Layer0Error(
                                "ERR_IGNORED_CARDS_UNAUTHORIZED",
                                "Only SYSTEM_SCHEDULER or active CFO/CEO/CISO admin may record aggregate ignored cards",
                            )
                        }
                    }
                    else -> throw Layer0Error(
                        "ERR_IGNORED_CARDS_UNAUTHORIZED",
                        "Actor kind '${caller.actorKind}' cannot record aggregate ignored cards",
                    )
                }
                val inserted = conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.ignored_card_dedup_key
                        (entity_id, dedup_key, date_kst, module_id, urgency_tier, card_type, ignored_delta, created_delta, recorded_at_utc)
                    VALUES (?,?,?,?,?,?,?,?,?)
                    ON CONFLICT (entity_id, dedup_key) DO NOTHING
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, normDedup)
                    ps.setObject(3, dateKst)
                    ps.setString(4, moduleId)
                    ps.setString(5, urgencyTier.name)
                    ps.setString(6, cardType.sanitizerType)
                    ps.setInt(7, ignoredCount)
                    ps.setInt(8, createdCount)
                    ps.setTimestamp(9, Timestamp.from(dbNow))
                    ps.executeUpdate()
                }
                if (inserted == 1) {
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
                } else {
                    // G2-m03 + G3-m04: Reject dedupKey reuse with conflicting dimensions, ignored_delta, OR created_delta!
                    conn.prepareStatement(
                        """
                        SELECT date_kst, module_id, urgency_tier, card_type, ignored_delta, created_delta
                        FROM approval_desk.ignored_card_dedup_key
                        WHERE entity_id = ? AND dedup_key = ?
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, normDedup)
                        ps.executeQuery().use { rs ->
                            if (!rs.next() ||
                                rs.getObject("date_kst", LocalDate::class.java) != dateKst ||
                                rs.getString("module_id") != moduleId ||
                                rs.getString("urgency_tier") != urgencyTier.name ||
                                rs.getString("card_type") != cardType.sanitizerType ||
                                rs.getInt("ignored_delta") != ignoredCount ||
                                rs.getInt("created_delta") != createdCount
                            ) {
                                throw Layer0Error(
                                    "ERR_IGNORED_DEDUP_CONFLICT",
                                    "dedupKey '$normDedup' was previously recorded with different dimensions, ignoredCount, or createdCount (G3-m04)",
                                )
                            }
                        }
                    }
                }
                conn.commit()
                return inserted == 1
            } catch (e: Throwable) {
                runCatching { conn.rollback() }.onFailure { e.addSuppressed(it) }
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

    private fun loadEntityShadowPolicy(conn: Connection, entityId: EntityId): EntityShadowPolicy =
        conn.prepareStatement(
            """
            SELECT shadow_year_5a_simulate, bt03_diff_review_enabled, application_frozen, freeze_reason_code,
                   disabled_branches, coa_pack_id, freeze_generation
            FROM approval_desk.entity_shadow_policy
            WHERE entity_id = ?
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    EntityShadowPolicy(
                        entityId = entityId.value,
                        shadowYear5aSimulate = true,
                        bt03DiffReviewEnabled = true,
                        applicationFrozen = false,
                        freezeReasonCode = null,
                        disabledBranches = Bt05DisabledBranchGuard.DEFAULT_DISABLED_BRANCHES,
                        coaPackId = null,
                        freezeGeneration = 0L,
                    )
                } else {
                    @Suppress("UNCHECKED_CAST")
                    val disabled = ((rs.getArray("disabled_branches")?.array as? Array<String>)?.toSet()
                        ?: Bt05DisabledBranchGuard.DEFAULT_DISABLED_BRANCHES) + Bt05DisabledBranchGuard.DEFAULT_DISABLED_BRANCHES
                    EntityShadowPolicy(
                        entityId = entityId.value,
                        shadowYear5aSimulate = rs.getBoolean("shadow_year_5a_simulate"),
                        bt03DiffReviewEnabled = rs.getBoolean("bt03_diff_review_enabled"),
                        applicationFrozen = rs.getBoolean("application_frozen"),
                        freezeReasonCode = rs.getString("freeze_reason_code"),
                        disabledBranches = disabled,
                        coaPackId = rs.getString("coa_pack_id"),
                        freezeGeneration = rs.getLong("freeze_generation"),
                    )
                }
            }
        }

    private fun loadEntityShadowPolicy(exec: ModuleTxExecutor, entityId: EntityId): EntityShadowPolicy =
        exec.queryReadOnly(
            """
            SELECT shadow_year_5a_simulate, bt03_diff_review_enabled, application_frozen, freeze_reason_code,
                   disabled_branches, coa_pack_id, freeze_generation
            FROM approval_desk.entity_shadow_policy
            WHERE entity_id = ?
            """.trimIndent(),
            binder = { ps -> ps.setString(1, entityId.value) },
        ) { rs ->
            if (!rs.next()) {
                EntityShadowPolicy(
                    entityId = entityId.value,
                    shadowYear5aSimulate = true,
                    bt03DiffReviewEnabled = true,
                    applicationFrozen = false,
                    freezeReasonCode = null,
                    disabledBranches = Bt05DisabledBranchGuard.DEFAULT_DISABLED_BRANCHES,
                    coaPackId = null,
                    freezeGeneration = 0L,
                )
            } else {
                @Suppress("UNCHECKED_CAST")
                val disabled = ((rs.getArray("disabled_branches")?.array as? Array<String>)?.toSet()
                    ?: Bt05DisabledBranchGuard.DEFAULT_DISABLED_BRANCHES) + Bt05DisabledBranchGuard.DEFAULT_DISABLED_BRANCHES
                EntityShadowPolicy(
                    entityId = entityId.value,
                    shadowYear5aSimulate = rs.getBoolean("shadow_year_5a_simulate"),
                    bt03DiffReviewEnabled = rs.getBoolean("bt03_diff_review_enabled"),
                    applicationFrozen = rs.getBoolean("application_frozen"),
                    freezeReasonCode = rs.getString("freeze_reason_code"),
                    disabledBranches = disabled,
                    coaPackId = rs.getString("coa_pack_id"),
                    freezeGeneration = rs.getLong("freeze_generation"),
                )
            }
        }

    private fun recordLane5aSimulationInTx(
        conn: Connection,
        entityId: EntityId,
        moduleId: String,
        recordType: String,
        counterpartyId: String?,
        amountMinor: Long,
        currencyCode: String,
        matchedMandateId: String?,
        taintOrigin: String,
        wouldCommit5a: Boolean,
        reasonCode: String,
        simulatedAtUtc: Instant,
    ): UUID {
        val simId = UUID.randomUUID()
        conn.prepareStatement(
            """
            INSERT INTO approval_desk.lane_5a_simulation_log (
                sim_id, entity_id, module_id, record_type, counterparty_id,
                amount_minor, currency_code, matched_mandate_id, taint_origin,
                would_commit_5a, reason_code, simulated_at_utc
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, simId)
            ps.setString(2, entityId.value)
            ps.setString(3, moduleId)
            ps.setString(4, recordType)
            ps.setString(5, counterpartyId)
            ps.setLong(6, amountMinor)
            ps.setString(7, currencyCode)
            ps.setString(8, matchedMandateId)
            ps.setString(9, taintOrigin)
            ps.setBoolean(10, wouldCommit5a)
            ps.setString(11, reasonCode)
            ps.setTimestamp(12, Timestamp.from(simulatedAtUtc))
            ps.executeUpdate()
        }
        return simId
    }

    private fun recordLane5aSimulationInTx(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        moduleId: String,
        recordType: String,
        counterpartyId: String?,
        amountMinor: Long,
        currencyCode: String,
        matchedMandateId: String?,
        taintOrigin: String,
        wouldCommit5a: Boolean,
        reasonCode: String,
        simulatedAtUtc: Instant,
    ): UUID {
        val simId = UUID.randomUUID()
        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            INSERT INTO approval_desk.lane_5a_simulation_log (
                sim_id, entity_id, module_id, record_type, counterparty_id,
                amount_minor, currency_code, matched_mandate_id, taint_origin,
                would_commit_5a, reason_code, simulated_at_utc
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            """.trimIndent(),
        ) { ps ->
            ps.setObject(1, simId)
            ps.setString(2, entityId.value)
            ps.setString(3, moduleId)
            ps.setString(4, recordType)
            ps.setString(5, counterpartyId)
            ps.setLong(6, amountMinor)
            ps.setString(7, currencyCode)
            ps.setString(8, matchedMandateId)
            ps.setString(9, taintOrigin)
            ps.setBoolean(10, wouldCommit5a)
            ps.setString(11, reasonCode)
            ps.setTimestamp(12, Timestamp.from(simulatedAtUtc))
        }
        return simId
    }

    private fun multiplyCap30dSafe(cap24h: Long): Long =
        if (cap24h > Long.MAX_VALUE / 30L) Long.MAX_VALUE else cap24h * 30L

    private data class ResolvedSplittingTarget(
        val counterparties: Set<String>,
        val contractId: String?,
    )

    private data class ResolvedSplittingCapRule(
        val contractScope: String,
        val rolling24hCapMinor: Long,
        val rolling30dCapMinor: Long,
    )

    private fun tightenCapRule(
        contractScope: String,
        db24h: Long,
        db30d: Long,
        req24hCap: Long?,
        req30dCap: Long?,
    ): ResolvedSplittingCapRule = ResolvedSplittingCapRule(
        contractScope = contractScope,
        rolling24hCapMinor = if (req24hCap != null) minOf(req24hCap, db24h) else db24h,
        rolling30dCapMinor = if (req30dCap != null) minOf(req30dCap, db30d) else db30d,
    )

    private fun resolveMandatorySplittingPolicies(
        conn: Connection,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String?,
        req24hCap: Long?,
        req30dCap: Long?,
        packId: String,
        recordType: String,
        currencyCode: String,
        actor: ActorRef,
    ): List<ResolvedSplittingCapRule> {
        val normCp = CanonicalJson.normalizeNfc(counterpartyId).trim()
        val normContract = CanonicalJson.normalizeNfc(contractId.orEmpty()).trim().ifEmpty { StaffAiAndSplittingGuard.NO_CONTRACT_BUCKET }
        var exactCap: Pair<Long, Long>? = null
        var cpAnyCap: Pair<Long, Long>? = null
        var entityAnyCap: Pair<Long, Long>? = null
        conn.prepareStatement(
            """
            SELECT counterparty_id, contract_id, rolling_24h_cap_minor, rolling_30d_cap_minor
            FROM approval_desk.entity_splitting_cap_policy
            WHERE entity_id = ?
              AND (
                  (counterparty_id = ? AND contract_id = ?)
                  OR (counterparty_id = ? AND contract_id = '__ANY__')
                  OR (counterparty_id = '__ANY__' AND contract_id = '__ANY__')
              )
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, normCp)
            ps.setString(3, normContract)
            ps.setString(4, normCp)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val rowCp = rs.getString(1)
                    val rowCtr = rs.getString(2)
                    val pair = rs.getLong(3) to rs.getLong(4)
                    when {
                        rowCp == normCp && rowCtr == normContract && normContract != WILDCARD_POLICY_KEY -> exactCap = pair
                        rowCp == normCp && rowCtr == WILDCARD_POLICY_KEY -> cpAnyCap = pair
                        rowCp == WILDCARD_POLICY_KEY && rowCtr == WILDCARD_POLICY_KEY -> entityAnyCap = pair
                    }
                }
            }
        }
        val rules = mutableListOf<ResolvedSplittingCapRule>()
        if (exactCap != null) {
            rules.add(tightenCapRule(normContract, exactCap!!.first, exactCap!!.second, req24hCap, req30dCap))
        }
        val wildcardCap = cpAnyCap ?: entityAnyCap ?: run {
            val resolvedSeatId = when (actor.actorKind) {
                ActorKind.HUMAN -> actor.seatId
                ActorKind.AGENT -> actor.agentId?.let { aid ->
                    conn.prepareStatement(
                        "SELECT sponsor_seat_id FROM public.t1_agent_identity WHERE entity_id = ? AND agent_id = ? AND valid_to_seq IS NULL ORDER BY valid_from_seq DESC LIMIT 1",
                    ).use { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, aid)
                        ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else null }
                    }
                }
                else -> null
            }
            // G2-M02: Fallback authority-matrix cap MUST be KRW-denominated (never compare native USD cap against KRW spend)!
            val matrix24h = if (resolvedSeatId != null) {
                conn.prepareStatement(
                    """
                    SELECT max_24h_amount_minor
                    FROM public.b3a_authority_matrix
                    WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ?
                      AND currency_code = 'KRW' AND minor_unit_scale = 0 AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, resolvedSeatId)
                    ps.setString(3, packId)
                    ps.setString(4, recordType)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getLong(1) else null }
                } ?: conn.prepareStatement(
                    """
                    SELECT MAX(max_24h_amount_minor)
                    FROM public.b3a_authority_matrix
                    WHERE entity_id = ? AND seat_id = ? AND currency_code = 'KRW' AND minor_unit_scale = 0 AND valid_to_seq IS NULL
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, resolvedSeatId)
                    ps.executeQuery().use { rs ->
                        if (rs.next()) {
                            val v = rs.getLong(1)
                            if (rs.wasNull() || v <= 0L) null else v
                        } else {
                            null
                        }
                    }
                }
            } else {
                null
            }
            if (matrix24h == null) {
                throw Layer0Error(
                    "ERR_SPLITTING_CAP_POLICY_MISSING",
                    "No splitting cap policy or authority matrix 24h cap configured for entity '${entityId.value}' / counterparty '$normCp'",
                )
            }
            matrix24h to multiplyCap30dSafe(matrix24h)
        }
        rules.add(tightenCapRule(WILDCARD_POLICY_KEY, wildcardCap.first, wildcardCap.second, req24hCap, req30dCap))
        return rules
    }

    private fun resolveMandatorySplittingPolicies(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        counterpartyId: String,
        contractId: String?,
        req24hCap: Long?,
        req30dCap: Long?,
        packId: String,
        recordType: String,
        currencyCode: String,
        actor: ActorRef,
    ): List<ResolvedSplittingCapRule> {
        val normCp = CanonicalJson.normalizeNfc(counterpartyId).trim()
        val normContract = CanonicalJson.normalizeNfc(contractId.orEmpty()).trim().ifEmpty { StaffAiAndSplittingGuard.NO_CONTRACT_BUCKET }
        var exactCap: Pair<Long, Long>? = null
        var cpAnyCap: Pair<Long, Long>? = null
        var entityAnyCap: Pair<Long, Long>? = null
        exec.queryReadOnly(
            """
            SELECT counterparty_id, contract_id, rolling_24h_cap_minor, rolling_30d_cap_minor
            FROM approval_desk.entity_splitting_cap_policy
            WHERE entity_id = ?
              AND (
                  (counterparty_id = ? AND contract_id = ?)
                  OR (counterparty_id = ? AND contract_id = '__ANY__')
                  OR (counterparty_id = '__ANY__' AND contract_id = '__ANY__')
              )
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, normCp)
                ps.setString(3, normContract)
                ps.setString(4, normCp)
            },
        ) { rs ->
            while (rs.next()) {
                val rowCp = rs.getString(1)
                val rowCtr = rs.getString(2)
                val pair = rs.getLong(3) to rs.getLong(4)
                when {
                    rowCp == normCp && rowCtr == normContract && normContract != WILDCARD_POLICY_KEY -> exactCap = pair
                    rowCp == normCp && rowCtr == WILDCARD_POLICY_KEY -> cpAnyCap = pair
                    rowCp == WILDCARD_POLICY_KEY && rowCtr == WILDCARD_POLICY_KEY -> entityAnyCap = pair
                }
            }
        }
        val rules = mutableListOf<ResolvedSplittingCapRule>()
        if (exactCap != null) {
            rules.add(tightenCapRule(normContract, exactCap!!.first, exactCap!!.second, req24hCap, req30dCap))
        }
        val wildcardCap = cpAnyCap ?: entityAnyCap ?: run {
            val resolvedSeatId = when (actor.actorKind) {
                ActorKind.HUMAN -> actor.seatId
                ActorKind.AGENT -> actor.agentId?.let { aid ->
                    exec.queryReadOnly(
                        "SELECT sponsor_seat_id FROM public.t1_agent_identity WHERE entity_id = ? AND agent_id = ? AND valid_to_seq IS NULL ORDER BY valid_from_seq DESC LIMIT 1",
                        binder = { ps ->
                            ps.setString(1, entityId.value)
                            ps.setString(2, aid)
                        },
                    ) { rs -> if (rs.next()) rs.getString(1) else null }
                }
                else -> null
            }
            // G2-M02: Fallback authority-matrix cap MUST be KRW-denominated (never compare native USD cap against KRW spend)!
            val matrix24h = if (resolvedSeatId != null) {
                exec.queryReadOnly(
                    """
                    SELECT max_24h_amount_minor
                    FROM public.b3a_authority_matrix
                    WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ?
                      AND currency_code = 'KRW' AND minor_unit_scale = 0 AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, resolvedSeatId)
                        ps.setString(3, packId)
                        ps.setString(4, recordType)
                    },
                ) { rs -> if (rs.next()) rs.getLong(1) else null } ?: exec.queryReadOnly(
                    """
                    SELECT MAX(max_24h_amount_minor)
                    FROM public.b3a_authority_matrix
                    WHERE entity_id = ? AND seat_id = ? AND currency_code = 'KRW' AND minor_unit_scale = 0 AND valid_to_seq IS NULL
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, resolvedSeatId)
                    },
                ) { rs ->
                    if (rs.next()) {
                        val v = rs.getLong(1)
                        if (rs.wasNull() || v <= 0L) null else v
                    } else {
                        null
                    }
                }
            } else {
                null
            }
            if (matrix24h == null) {
                throw Layer0Error(
                    "ERR_SPLITTING_CAP_POLICY_MISSING",
                    "No splitting cap policy or authority matrix 24h cap configured for entity '${entityId.value}' / counterparty '$normCp'",
                )
            }
            matrix24h to multiplyCap30dSafe(matrix24h)
        }
        rules.add(tightenCapRule(WILDCARD_POLICY_KEY, wildcardCap.first, wildcardCap.second, req24hCap, req30dCap))
        return rules
    }

    private fun isActorOrSponsorSeatActive(
        conn: Connection,
        entityId: EntityId,
        actor: ActorRef,
        asOfUtc: Instant = authoritativeClockNow(conn),
    ): Boolean {
        val targetSeat = when (actor.actorKind) {
            ActorKind.HUMAN -> {
                val sid = actor.seatId ?: return false
                val ptok = actor.personTokenId ?: return false
                return runCatching { WriteGate.verifyActiveHumanSeat(conn, entityId, actor, asOfUtc) }.isSuccess &&
                    conn.prepareStatement(
                        """
                        SELECT 1 FROM public.t1_seat_holding h
                        JOIN public.t1_person_credential c
                          ON c.entity_id = h.entity_id AND c.person_token_id = h.person_token_id
                         AND c.principal_key_id = h.principal_key_id AND c.valid_to_seq IS NULL AND c.status = 'ACTIVE'
                        WHERE h.entity_id = ? AND h.seat_id = ? AND h.person_token_id = ? AND h.valid_to_seq IS NULL
                          AND h.effective_from_utc <= ? AND (h.valid_to_utc IS NULL OR h.valid_to_utc > ?)
                        LIMIT 1
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, sid)
                        ps.setString(3, ptok)
                        ps.setTimestamp(4, Timestamp.from(asOfUtc))
                        ps.setTimestamp(5, Timestamp.from(asOfUtc))
                        ps.executeQuery().use { rs -> rs.next() }
                    }
            }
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
            """
            SELECT 1
            FROM public.t1_org_seat s
            JOIN public.t1_seat_holding h
              ON h.entity_id = s.entity_id AND h.seat_id = s.seat_id
             AND h.valid_to_seq IS NULL
             AND h.effective_from_utc <= ?
             AND (h.valid_to_utc IS NULL OR h.valid_to_utc > ?)
            JOIN public.t1_person_credential c
              ON c.entity_id = h.entity_id AND c.person_token_id = h.person_token_id
             AND c.principal_key_id = h.principal_key_id AND c.valid_to_seq IS NULL AND c.status = 'ACTIVE'
            WHERE s.entity_id = ? AND s.seat_id = ? AND s.valid_to_seq IS NULL AND s.status = 'ACTIVE'
            LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setTimestamp(1, Timestamp.from(asOfUtc))
            ps.setTimestamp(2, Timestamp.from(asOfUtc))
            ps.setString(3, entityId.value)
            ps.setString(4, targetSeat)
            ps.executeQuery().use { rs -> rs.next() }
        }
    }

    private fun isActorOrSponsorSeatActive(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        actor: ActorRef,
        asOfUtc: Instant = exec.effNow,
    ): Boolean {
        val targetSeat = when (actor.actorKind) {
            ActorKind.HUMAN -> {
                val sid = actor.seatId ?: return false
                val ptok = actor.personTokenId ?: return false
                val pkey = actor.principalKeyId?.trim()?.takeIf { it.isNotEmpty() }
                return exec.queryReadOnly(
                    """
                    SELECT 1
                    FROM public.t1_org_seat s
                    JOIN public.t1_seat_holding h
                      ON h.entity_id = s.entity_id AND h.seat_id = s.seat_id
                     AND h.person_token_id = ?
                     AND (?::TEXT IS NULL OR h.principal_key_id = ?)
                     AND h.valid_to_seq IS NULL
                     AND h.effective_from_utc <= ?
                     AND (h.valid_to_utc IS NULL OR h.valid_to_utc > ?)
                    JOIN public.t1_person_credential c
                      ON c.entity_id = h.entity_id AND c.person_token_id = h.person_token_id
                     AND c.principal_key_id = h.principal_key_id AND c.valid_to_seq IS NULL AND c.status = 'ACTIVE'
                    WHERE s.entity_id = ? AND s.seat_id = ? AND s.valid_to_seq IS NULL AND s.status = 'ACTIVE'
                    LIMIT 1
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, ptok)
                        if (pkey != null) {
                            ps.setString(2, pkey)
                            ps.setString(3, pkey)
                        } else {
                            ps.setNull(2, java.sql.Types.VARCHAR)
                            ps.setNull(3, java.sql.Types.VARCHAR)
                        }
                        ps.setTimestamp(4, Timestamp.from(asOfUtc))
                        ps.setTimestamp(5, Timestamp.from(asOfUtc))
                        ps.setString(6, entityId.value)
                        ps.setString(7, sid)
                    },
                ) { rs -> rs.next() }
            }
            ActorKind.AGENT -> {
                val aid = actor.agentId ?: return false
                val agentRow = exec.queryReadOnly(
                    "SELECT status, sponsor_seat_id FROM public.t1_agent_identity WHERE entity_id = ? AND agent_id = ? AND valid_to_seq IS NULL ORDER BY valid_from_seq DESC LIMIT 1",
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, aid)
                    },
                ) { rs -> if (rs.next()) rs.getString(1) to rs.getString(2) else null } ?: return false
                if (agentRow.first != "ACTIVE") return false
                agentRow.second
            }
            else -> return true
        }
        return exec.queryReadOnly(
            """
            SELECT 1
            FROM public.t1_org_seat s
            JOIN public.t1_seat_holding h
              ON h.entity_id = s.entity_id AND h.seat_id = s.seat_id
             AND h.valid_to_seq IS NULL
             AND h.effective_from_utc <= ?
             AND (h.valid_to_utc IS NULL OR h.valid_to_utc > ?)
            JOIN public.t1_person_credential c
              ON c.entity_id = h.entity_id AND c.person_token_id = h.person_token_id
             AND c.principal_key_id = h.principal_key_id AND c.valid_to_seq IS NULL AND c.status = 'ACTIVE'
            WHERE s.entity_id = ? AND s.seat_id = ? AND s.valid_to_seq IS NULL AND s.status = 'ACTIVE'
            LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setTimestamp(1, Timestamp.from(asOfUtc))
                ps.setTimestamp(2, Timestamp.from(asOfUtc))
                ps.setString(3, entityId.value)
                ps.setString(4, targetSeat)
            },
        ) { rs -> rs.next() }
    }

    private data class RouterEntRow(
        val activationState: String,
        val evalPassed: Boolean,
        val evalRung: String,
        val autonomyPolicyClass: String,
        val graduatedActionSpecs: Set<String>,
        val graduationEvidenceJson: String?,
        val ownerSeatId: String,
    )

    private fun loadEntitlementForRouter(conn: Connection, entityId: EntityId, moduleId: String): RouterEntRow? =
        conn.prepareStatement(
            """
            SELECT activation_state, eval_passed, eval_rung, autonomy_policy_class,
                   graduated_action_specs, graduation_evidence_json::text, owner_seat_id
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
                    graduationEvidenceJson = rs.getString("graduation_evidence_json"),
                    ownerSeatId = rs.getString("owner_seat_id"),
                )
            }
        }

    private fun loadEntitlementForRouter(exec: ModuleTxExecutor, entityId: EntityId, moduleId: String): RouterEntRow? =
        exec.queryReadOnly(
            """
            SELECT activation_state, eval_passed, eval_rung, autonomy_policy_class,
                   graduated_action_specs, graduation_evidence_json::text, owner_seat_id
            FROM public.entitlement_module
            WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, moduleId)
            },
        ) { rs ->
            if (!rs.next()) {
                null
            } else {
                @Suppress("UNCHECKED_CAST")
                val grads = (rs.getArray("graduated_action_specs").array as Array<String>).toSet()
                RouterEntRow(
                    activationState = rs.getString("activation_state"),
                    evalPassed = rs.getBoolean("eval_passed"),
                    evalRung = rs.getString("eval_rung"),
                    autonomyPolicyClass = rs.getString("autonomy_policy_class"),
                    graduatedActionSpecs = grads,
                    graduationEvidenceJson = rs.getString("graduation_evidence_json"),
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

    private fun isLane5bUnlockedC4(exec: ModuleTxExecutor, entityId: EntityId, moduleId: String): Boolean =
        exec.queryReadOnly(
            """
            SELECT rollout_week, exact_undo_replay_passed, cfo_unlock_act_id, lane_5b_enabled
            FROM approval_desk.lane_5b_rollout_gate
            WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, moduleId)
            },
        ) { rs ->
            if (!rs.next()) {
                false
            } else {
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
        expiryNow: Instant,
        windowNow: Instant = expiryNow,
        unitScale: Short? = null,
    ): Boolean {
        val policy = conn.prepareStatement(
            """
            SELECT window_kind, limit_minor, valid_to_utc, unit_scale
            FROM public.quota_policy
            WHERE entity_id = ? AND counter_namespace = ? AND scope_key = ?
              AND unit_code = ? AND (?::SMALLINT IS NULL OR unit_scale = ?) AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, namespace)
            ps.setString(3, scopeKey)
            ps.setString(4, unitCode)
            if (unitScale != null) {
                ps.setShort(5, unitScale)
                ps.setShort(6, unitScale)
            } else {
                ps.setNull(5, java.sql.Types.SMALLINT)
                ps.setNull(6, java.sql.Types.SMALLINT)
            }
            ps.executeQuery().use { rs ->
                if (!rs.next()) return namespace != "LANE_5B_VELOCITY"
                listOf(
                    rs.getString("window_kind"),
                    rs.getLong("limit_minor"),
                    rs.getTimestamp("valid_to_utc")?.toInstant(),
                    rs.getShort("unit_scale"),
                )
            }
        }
        val windowKind = policy[0] as String
        val limitMinor = policy[1] as Long
        val validToUtc = policy[2] as Instant?
        val policyScale = policy[3] as Short
        if (unitScale != null && policyScale != unitScale) return false
        if (validToUtc != null && expiryNow.isAfter(validToUtc)) return false
        val maxRecordedAt = conn.prepareStatement(
            """
            SELECT MAX(recorded_at)
            FROM public.quota_ledger_entry
            WHERE entity_id = ? AND counter_namespace = ? AND scope_key = ?
              AND unit_code = ? AND unit_scale = ? AND entry_kind = 'CONSUME'
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, namespace)
            ps.setString(3, scopeKey)
            ps.setString(4, unitCode)
            ps.setShort(5, policyScale)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
        }
        val effWindowNow = if (maxRecordedAt != null && maxRecordedAt.isAfter(windowNow)) maxRecordedAt else windowNow
        val windowStart = computeWindowStartUtc(windowKind, effWindowNow)
        val consumed = conn.prepareStatement(
            """
            SELECT COALESCE(SUM(delta_minor), 0)
            FROM public.quota_ledger_entry
            WHERE entity_id = ? AND counter_namespace = ? AND scope_key = ?
              AND unit_code = ? AND unit_scale = ? AND entry_kind = 'CONSUME'
              AND recorded_at >= ? AND recorded_at <= ?
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, namespace)
            ps.setString(3, scopeKey)
            ps.setString(4, unitCode)
            ps.setShort(5, policyScale)
            ps.setTimestamp(6, Timestamp.from(windowStart))
            ps.setTimestamp(7, Timestamp.from(effWindowNow))
            ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
        }
        return try {
            Math.addExact(consumed, amountMinor) <= limitMinor
        } catch (_: ArithmeticException) {
            false
        }
    }

    private fun isWithinQuotaPolicy(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        namespace: String,
        scopeKey: String,
        unitCode: String,
        amountMinor: Long,
        expiryNow: Instant,
        windowNow: Instant = expiryNow,
        unitScale: Short? = null,
    ): Boolean {
        val policy = exec.queryReadOnly(
            """
            SELECT window_kind, limit_minor, valid_to_utc, unit_scale
            FROM public.quota_policy
            WHERE entity_id = ? AND counter_namespace = ? AND scope_key = ?
              AND unit_code = ? AND (?::SMALLINT IS NULL OR unit_scale = ?) AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, namespace)
                ps.setString(3, scopeKey)
                ps.setString(4, unitCode)
                if (unitScale != null) {
                    ps.setShort(5, unitScale)
                    ps.setShort(6, unitScale)
                } else {
                    ps.setNull(5, java.sql.Types.SMALLINT)
                    ps.setNull(6, java.sql.Types.SMALLINT)
                }
            },
        ) { rs ->
            if (!rs.next()) {
                null
            } else {
                listOf(
                    rs.getString("window_kind"),
                    rs.getLong("limit_minor"),
                    rs.getTimestamp("valid_to_utc")?.toInstant(),
                    rs.getShort("unit_scale"),
                )
            }
        } ?: return (namespace != "LANE_5B_VELOCITY")
        val windowKind = policy[0] as String
        val limitMinor = policy[1] as Long
        val validToUtc = policy[2] as Instant?
        val policyScale = policy[3] as Short
        if (unitScale != null && policyScale != unitScale) return false
        if (validToUtc != null && expiryNow.isAfter(validToUtc)) return false
        val maxRecordedAt = exec.queryReadOnly(
            """
            SELECT MAX(recorded_at)
            FROM public.quota_ledger_entry
            WHERE entity_id = ? AND counter_namespace = ? AND scope_key = ?
              AND unit_code = ? AND unit_scale = ? AND entry_kind = 'CONSUME'
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, namespace)
                ps.setString(3, scopeKey)
                ps.setString(4, unitCode)
                ps.setShort(5, policyScale)
            },
        ) { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
        val effWindowNow = if (maxRecordedAt != null && maxRecordedAt.isAfter(windowNow)) maxRecordedAt else windowNow
        val windowStart = computeWindowStartUtc(windowKind, effWindowNow)
        val consumed = exec.queryReadOnly(
            """
            SELECT COALESCE(SUM(delta_minor), 0)
            FROM public.quota_ledger_entry
            WHERE entity_id = ? AND counter_namespace = ? AND scope_key = ?
              AND unit_code = ? AND unit_scale = ? AND entry_kind = 'CONSUME'
              AND recorded_at >= ? AND recorded_at <= ?
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, namespace)
                ps.setString(3, scopeKey)
                ps.setString(4, unitCode)
                ps.setShort(5, policyScale)
                ps.setTimestamp(6, Timestamp.from(windowStart))
                ps.setTimestamp(7, Timestamp.from(effWindowNow))
            },
        ) { rs -> rs.next(); rs.getLong(1) }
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
        unitScale: Short,
        expiryNow: Instant,
        windowNow: Instant = expiryNow,
        requiredMandateId: String? = null,
        requiredMandateValidFromSeq: Long? = null,
    ): String? {
        if (counterpartyId.isNullOrBlank()) return null
        val candidates = mutableListOf<Map<String, Any?>>()
        conn.prepareStatement(
            """
            SELECT mandate_id, valid_from_seq, approved_party_ids, approved_item_ids, per_tx_cap_minor,
                   rolling_cap_minor, window_kind, valid_to_utc
            FROM public.b3a_blanket_mandate
            WHERE entity_id = ? AND pack_id = ? AND module_id = ? AND record_type = ?
              AND cash_direction = ? AND currency_code = ? AND minor_unit_scale = ? AND valid_to_seq IS NULL
              AND (?::TEXT IS NULL OR mandate_id = ?)
              AND (?::BIGINT IS NULL OR valid_from_seq = ?)
            ORDER BY valid_from_seq DESC
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, packId)
            ps.setString(3, moduleId)
            ps.setString(4, recordType)
            ps.setString(5, cashDirection)
            ps.setString(6, currencyCode)
            ps.setShort(7, unitScale)
            if (requiredMandateId != null) {
                ps.setString(8, requiredMandateId)
                ps.setString(9, requiredMandateId)
            } else {
                ps.setNull(8, java.sql.Types.VARCHAR)
                ps.setNull(9, java.sql.Types.VARCHAR)
            }
            if (requiredMandateValidFromSeq != null) {
                ps.setLong(10, requiredMandateValidFromSeq)
                ps.setLong(11, requiredMandateValidFromSeq)
            } else {
                ps.setNull(10, java.sql.Types.BIGINT)
                ps.setNull(11, java.sql.Types.BIGINT)
            }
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
                            "valid_from_seq" to rs.getLong("valid_from_seq"),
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
            if (validTo != null && expiryNow.isAfter(validTo)) continue
            val perTxCap = cand["per_tx_cap_minor"] as Long
            if (amountMinor > perTxCap) continue
            @Suppress("UNCHECKED_CAST")
            val parties = cand["parties"] as Set<String>
            if (counterpartyId !in parties) continue
            @Suppress("UNCHECKED_CAST")
            val allowedItems = cand["allowed_items"] as? Set<String>
            if (allowedItems != null) {
                if (allowedItems.isEmpty() || itemId == null || itemId !in allowedItems) continue
            }
            val mandateId = cand["mandate_id"] as String
            val rollingCap = cand["rolling_cap_minor"] as Long
            // Major #7: Separate KRW vs non-KRW rolling checks — never mix KRW splitting_spend_ledger with non-KRW mandates,
            // and strictly filter quota_ledger_entry by unit_code = currencyCode AND unit_scale = unitScale!
            val maxSpendTs = if (currencyCode == "KRW") {
                conn.prepareStatement(
                    """
                    SELECT MAX(recorded_at_utc)
                    FROM approval_desk.splitting_spend_ledger
                    WHERE entity_id = ? AND record_type = ? AND counterparty_id = ANY(?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, recordType)
                    ps.setArray(3, conn.createArrayOf("text", parties.toTypedArray()))
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
                }
            } else {
                null
            }
            val maxQuotaTs = conn.prepareStatement(
                """
                SELECT MAX(recorded_at)
                FROM public.quota_ledger_entry
                WHERE entity_id = ? AND counter_namespace = 'BLANKET_MANDATE' AND scope_key = ?
                  AND unit_code = ? AND unit_scale = ? AND entry_kind = 'CONSUME'
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, mandateId)
                ps.setString(3, currencyCode)
                ps.setShort(4, unitScale)
                ps.executeQuery().use { rs -> if (rs.next()) rs.getTimestamp(1)?.toInstant() else null }
            }
            var effWindowNow = windowNow
            if (maxSpendTs != null && maxSpendTs.isAfter(effWindowNow)) effWindowNow = maxSpendTs
            if (maxQuotaTs != null && maxQuotaTs.isAfter(effWindowNow)) effWindowNow = maxQuotaTs
            val windowStart = computeWindowStartUtc(cand["window_kind"] as String, effWindowNow)
            val ledgerSpend = if (currencyCode == "KRW") {
                conn.prepareStatement(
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
                    ps.setTimestamp(5, Timestamp.from(effWindowNow))
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
            } else {
                0L
            }
            val quotaSpend = conn.prepareStatement(
                """
                SELECT COALESCE(SUM(delta_minor), 0)
                FROM public.quota_ledger_entry
                WHERE entity_id = ? AND counter_namespace = 'BLANKET_MANDATE' AND scope_key = ?
                  AND unit_code = ? AND unit_scale = ? AND entry_kind = 'CONSUME' AND recorded_at >= ? AND recorded_at <= ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, mandateId)
                ps.setString(3, currencyCode)
                ps.setShort(4, unitScale)
                ps.setTimestamp(5, Timestamp.from(windowStart))
                ps.setTimestamp(6, Timestamp.from(effWindowNow))
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            val priorRolling = maxOf(ledgerSpend, quotaSpend)
            val projected = try {
                Math.addExact(priorRolling, amountMinor)
            } catch (_: ArithmeticException) {
                continue
            }
            if (projected > rollingCap) continue
            if (!isWithinQuotaPolicy(conn, entityId, "BLANKET_MANDATE", mandateId, currencyCode, amountMinor, expiryNow, effWindowNow, unitScale = unitScale)) continue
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

    private fun assertCrutchGraduatedMandateBinding(
        moduleId: String?,
        ent: RouterEntRow?,
        parentMandateId: String,
        parentValidFromSeq: Long,
        steps: List<PlanAllowedStep>,
    ) {
        if (ent == null || ent.autonomyPolicyClass != "OUTCOME_GATED_CRUTCH") return
        for (st in steps) {
            val binding = A04AutonomyEngine.parseGraduatedMandateBinding(ent.graduationEvidenceJson, st.recordType)
            if (binding == null ||
                binding.mandateId != parentMandateId ||
                binding.mandateValidFromSeq != parentValidFromSeq ||
                binding.packId != st.packId
            ) {
                throw Layer0Error(
                    "ERR_A04_GRADUATION_BAR_UNMET",
                    "Crutch module '$moduleId' TIER_A_MANDATE_CHILD step (${st.packId}/${st.recordType}) is not bound to graduated parent mandate ($parentMandateId@$parentValidFromSeq; graduated=$binding)",
                )
            }
        }
    }

    private fun verifyParentMandateContainment(
        conn: Connection,
        entityId: EntityId,
        parentMandateId: String,
        aggregateCapMinor: Long,
        currencyCode: String,
        minorUnitScale: Short,
        planValidToUtc: Instant,
        allowedSteps: List<PlanAllowedStep>,
        nowUtc: Instant,
    ): Long {
        val parent = conn.prepareStatement(
            """
            SELECT valid_from_seq, pack_id, record_type, currency_code, minor_unit_scale, per_tx_cap_minor, rolling_cap_minor,
                   approved_party_ids, approved_item_ids, valid_to_utc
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
                @Suppress("UNCHECKED_CAST")
                val items = rs.getArray("approved_item_ids")?.let { (it.array as Array<String>).toSet() }
                mapOf(
                    "valid_from_seq" to rs.getLong("valid_from_seq"),
                    "pack_id" to rs.getString("pack_id"),
                    "record_type" to rs.getString("record_type"),
                    "currency_code" to rs.getString("currency_code"),
                    "minor_unit_scale" to rs.getShort("minor_unit_scale"),
                    "per_tx_cap_minor" to rs.getLong("per_tx_cap_minor"),
                    "rolling_cap_minor" to rs.getLong("rolling_cap_minor"),
                    "parties" to parties,
                    "items" to items,
                    "valid_to_utc" to rs.getTimestamp("valid_to_utc")?.toInstant(),
                )
            }
        }
        val activeSiblingSum = conn.prepareStatement(
            "SELECT COALESCE(SUM(aggregate_cap_minor), 0) FROM approval_desk.execution_plan WHERE entity_id = ? AND parent_mandate_id = ? AND status = 'ACTIVE_COMMITTED'",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, parentMandateId)
            ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
        }
        assertParentMandateContainmentBounds(
            parent, activeSiblingSum, parentMandateId, aggregateCapMinor, currencyCode, minorUnitScale, planValidToUtc, allowedSteps, nowUtc,
        )
        return parent["valid_from_seq"] as Long
    }

    private fun verifyParentMandateContainment(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        parentMandateId: String,
        aggregateCapMinor: Long,
        currencyCode: String,
        minorUnitScale: Short,
        planValidToUtc: Instant,
        allowedSteps: List<PlanAllowedStep>,
        nowUtc: Instant,
    ): Long {
        val parent = exec.queryReadOnly(
            """
            SELECT valid_from_seq, pack_id, record_type, currency_code, minor_unit_scale, per_tx_cap_minor, rolling_cap_minor,
                   approved_party_ids, approved_item_ids, valid_to_utc
            FROM public.b3a_blanket_mandate
            WHERE entity_id = ? AND mandate_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, parentMandateId)
            },
        ) { rs ->
            if (!rs.next()) {
                throw Layer0Error("ERR_PLAN_5A_REQUIRES_5D_MANDATE", "Active parent mandate '$parentMandateId' not found")
            }
            @Suppress("UNCHECKED_CAST")
            val parties = (rs.getArray("approved_party_ids").array as Array<String>).toSet()
            @Suppress("UNCHECKED_CAST")
            val items = rs.getArray("approved_item_ids")?.let { (it.array as Array<String>).toSet() }
            mapOf(
                "valid_from_seq" to rs.getLong("valid_from_seq"),
                "pack_id" to rs.getString("pack_id"),
                "record_type" to rs.getString("record_type"),
                "currency_code" to rs.getString("currency_code"),
                "minor_unit_scale" to rs.getShort("minor_unit_scale"),
                "per_tx_cap_minor" to rs.getLong("per_tx_cap_minor"),
                "rolling_cap_minor" to rs.getLong("rolling_cap_minor"),
                "parties" to parties,
                "items" to items,
                "valid_to_utc" to rs.getTimestamp("valid_to_utc")?.toInstant(),
            )
        }
        val activeSiblingSum = exec.queryReadOnly(
            "SELECT COALESCE(SUM(aggregate_cap_minor), 0) FROM approval_desk.execution_plan WHERE entity_id = ? AND parent_mandate_id = ? AND status = 'ACTIVE_COMMITTED'",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, parentMandateId)
            },
        ) { rs -> rs.next(); rs.getLong(1) }
        assertParentMandateContainmentBounds(
            parent, activeSiblingSum, parentMandateId, aggregateCapMinor, currencyCode, minorUnitScale, planValidToUtc, allowedSteps, nowUtc,
        )
        return parent["valid_from_seq"] as Long
    }

    private fun assertParentMandateContainmentBounds(
        parent: Map<String, Any?>,
        activeSiblingSum: Long,
        parentMandateId: String,
        aggregateCapMinor: Long,
        currencyCode: String,
        minorUnitScale: Short,
        planValidToUtc: Instant,
        allowedSteps: List<PlanAllowedStep>,
        nowUtc: Instant,
    ) {
        val parentPackId = parent["pack_id"] as String
        val parentRecordType = parent["record_type"] as String
        val parentCcy = parent["currency_code"] as String
        val parentScale = parent["minor_unit_scale"] as Short
        val parentPerTx = parent["per_tx_cap_minor"] as Long
        val parentRolling = parent["rolling_cap_minor"] as Long
        @Suppress("UNCHECKED_CAST")
        val parentParties = parent["parties"] as Set<String>
        @Suppress("UNCHECKED_CAST")
        val parentItems = parent["items"] as? Set<String>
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
        if (currencyCode != parentCcy || minorUnitScale != parentScale) {
            throw Layer0Error(
                "ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
                "Child plan currency/scale ($currencyCode/scale=$minorUnitScale) mismatches parent mandate ($parentCcy/scale=$parentScale) (G3-B05)",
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
            // Major #7 + PR30-B09: Enforce parent mandate approved_item_ids containment on child execution plans!
            // NULL approved_item_ids = unrestricted; non-null EMPTY ARRAY[]::TEXT[] = deny-all (fail closed!).
            if (parentItems != null) {
                if (parentItems.isEmpty() || step.allowedItemIds.isEmpty() || !parentItems.containsAll(step.allowedItemIds)) {
                    throw Layer0Error(
                        "ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
                        "Plan items ${step.allowedItemIds} not subset of parent approved_item_ids $parentItems",
                    )
                }
            }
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

    private fun loadProposalForUpdate(exec: ModuleTxExecutor, entityId: EntityId, proposalId: UUID): LockedProposal =
        exec.queryReadOnly(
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
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, proposalId)
            },
        ) { rs ->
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

    private fun assertPlanChild5cStageCommittedInTx(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        proposalId: UUID,
        bundleRootNode: com.fasterxml.jackson.databind.JsonNode,
    ) {
        val marker = bundleRootNode.get("payload")?.get("plan_child_stage_5c")
        val isPlanChild5c = marker != null && (
            (marker.isBoolean && marker.booleanValue()) ||
                (marker.isTextual && marker.asText().equals("true", ignoreCase = true))
            )
        if (!isPlanChild5c) return
        val stageCommitted = exec.queryReadOnly(
            """
            SELECT 1
            FROM t3.sealed_act sa
            WHERE sa.entity_id = ?
              AND sa.act_kind = 'STAGE:PLAN_CHILD_5C'
              AND sa.outcome = 'COMMITTED'
              AND sa.staged_proposal_id = ?
            LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, proposalId)
            },
        ) { rs -> rs.next() }
        if (!stageCommitted) {
            throw Layer0Error(
                "ERR_PLAN_CHILD_STAGE_NOT_COMMITTED",
                "Plan child 5C staged proposal $proposalId cannot be signed or rejected before STAGE:PLAN_CHILD_5C commits",
            )
        }
    }

    private fun verifyEntitlementAndAuthorityMatrixInTx(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        moduleId: String?,
        packId: String,
        recordType: String,
        currencyCode: String,
        minorUnitScale: Short,
        exposureMinor: Long,
        actor: ActorRef,
        seatInfo: VerifiedSeatInfo,
        effNow: Instant,
    ) {
        if (!moduleId.isNullOrBlank()) {
            val ent = loadEntitlementForRouter(exec, entityId, moduleId)
            if (ent == null || ent.activationState != "LIVE" || !ent.evalPassed) {
                throw Layer0Error(
                    "ERR_MODULE_NOT_LIVE",
                    "Module '$moduleId' is not LIVE with eval_passed=true (state=${ent?.activationState}, evalPassed=${ent?.evalPassed})",
                )
            }
            if (ent.evalRung == "RUNG_1_READ") {
                throw Layer0Error(
                    "ERR_RUNG1_READ_ONLY_FORBIDDEN",
                    "Module '$moduleId' is locked at RUNG_1_READ and cannot commit writes",
                )
            }
        }
        // CG4-AD-B07 + G3-B07: Restrict sys.core CFO authority-matrix exemption strictly to Card-1-signable allowlist (sys.c4_lane5b_unlock).
        if (packId == "sys.core" && recordType in ALLOWED_CFO_SYSTEM_RECORD_TYPES) {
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
        // G3-B04(d): Enforce exact (currency_code, minor_unit_scale) parity when matching b3a_authority_matrix!
        val caps = exec.queryReadOnly(
            """
            SELECT max_amount_minor, max_24h_amount_minor
            FROM public.b3a_authority_matrix
            WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ?
              AND currency_code = ? AND minor_unit_scale = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, seatId)
                ps.setString(3, packId)
                ps.setString(4, recordType)
                ps.setString(5, currencyCode)
                ps.setShort(6, minorUnitScale)
            },
        ) { rs ->
            if (!rs.next()) null else rs.getLong("max_amount_minor") to rs.getLong("max_24h_amount_minor")
        } ?: throw Layer0Error(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            "Seat '$seatId' has no active b3a_authority_matrix entry for ($packId, $recordType, $currencyCode, scale=$minorUnitScale)",
        )
        val (maxSingle, max24h) = caps
        if (exposureMinor > maxSingle) {
            throw Layer0Error(
                "ERR_EXCEEDS_AUTHORITY_CAP",
                "Exposure $exposureMinor exceeds single-tx authority cap $maxSingle for seat '$seatId'",
            )
        }
        val since24h = effNow.minus(Duration.ofHours(24))
        // G3-B04(b): Compute rolling 24h prior usage from committed leg-derived exposure (never understated sp.exposure_minor alone)!
        val prior24hBig = queryPrior24hCommittedExposureBig(
            exec = exec,
            entityId = entityId,
            seatId = seatId,
            packId = packId,
            recordType = recordType,
            currencyCode = currencyCode,
            minorUnitScale = minorUnitScale,
            since24h = since24h,
            effNow = effNow,
        )
        val total24hBig = prior24hBig.add(BigInteger.valueOf(exposureMinor))
        if (total24hBig > BigInteger.valueOf(max24h)) {
            throw Layer0Error(
                "ERR_EXCEEDS_AUTHORITY_CAP",
                "24h cumulative exposure $total24hBig exceeds max_24h_amount_minor $max24h for seat '$seatId'",
            )
        }
    }

    private fun queryPrior24hCommittedExposureBig(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        seatId: String,
        packId: String,
        recordType: String,
        currencyCode: String,
        minorUnitScale: Short,
        since24h: Instant,
        effNow: Instant,
    ): BigInteger {
        val raw = exec.queryReadOnly(
            """
            SELECT COALESCE(SUM(
                GREATEST(
                    sp.exposure_minor::NUMERIC,
                    COALESCE((
                        SELECT SUM(
                            CASE
                                WHEN ll.unit_code = sp.currency_code AND ll.unit_scale = ? AND ll.txn_amount > 0 THEN ll.txn_amount::NUMERIC
                                WHEN sp.currency_code = 'KRW' AND ? = 0 AND ll.functional_currency = 'KRW' AND ll.functional_amount > 0 THEN ll.functional_amount::NUMERIC
                                ELSE 0
                            END
                        )
                        FROM public.event ev
                        JOIN public.ledger_leg ll
                          ON ll.entity_id = ev.entity_id
                         AND ll.attributed_period = ev.attributed_period
                         AND ll.event_id = ev.event_id
                        WHERE ev.entity_id = sa.entity_id
                          AND ev.authority_act_id = sa.act_id
                          AND ll.resource_class = 'CURRENCY'
                    ), 0),
                    COALESCE((
                        SELECT SUM(
                            CASE
                                WHEN (ev.payload_json->>'won_impact_minor') ~ '^-?[0-9]+$'
                                     AND (
                                         (sp.currency_code = 'KRW' AND ? = 0)
                                         OR NOT EXISTS (
                                             SELECT 1
                                             FROM public.ledger_leg ll2
                                             WHERE ll2.entity_id = ev.entity_id
                                               AND ll2.attributed_period = ev.attributed_period
                                               AND ll2.event_id = ev.event_id
                                               AND ll2.resource_class = 'CURRENCY'
                                         )
                                     )
                                THEN ABS((ev.payload_json->>'won_impact_minor')::NUMERIC)
                                ELSE 0
                            END
                        )
                        FROM public.event ev
                        WHERE ev.entity_id = sa.entity_id
                          AND ev.authority_act_id = sa.act_id
                          AND sa.act_kind = 'SIGN:OPTIONS_FIRST'
                    ), 0)
                )
            ), 0)::TEXT
            FROM t3.sealed_act sa
            JOIN public.staged_proposal sp
              ON sp.entity_id = sa.entity_id AND sp.proposal_id = sa.staged_proposal_id
            LEFT JOIN approval_desk.execution_plan ep
              ON ep.entity_id = sp.entity_id AND ep.staged_proposal_id = sp.proposal_id
            WHERE sa.entity_id = ?
              AND sa.outcome = 'COMMITTED'
              AND sa.act_kind <> 'STAGE:PLAN_CHILD_5C'
              AND sa.actor_ref_json->>'seat_id' = ?
              AND sp.primary_pack_id = ?
              AND sp.record_type = ?
              AND sp.currency_code = ?
              AND COALESCE(
                  (
                      SELECT ll.unit_scale
                      FROM public.event ev
                      JOIN public.ledger_leg ll
                        ON ll.entity_id = ev.entity_id
                       AND ll.attributed_period = ev.attributed_period
                       AND ll.event_id = ev.event_id
                      WHERE ev.entity_id = sa.entity_id
                        AND ev.authority_act_id = sa.act_id
                        AND ll.resource_class = 'CURRENCY'
                        AND ll.unit_code = sp.currency_code
                      LIMIT 1
                  ),
                  ep.minor_unit_scale,
                  (
                      SELECT (lg->>'unit_scale')::SMALLINT
                      FROM jsonb_array_elements(COALESCE(sp.bundle_payload_json->'legs', '[]'::jsonb)) lg
                      WHERE lg->>'resource_class' = 'CURRENCY'
                        AND lg->>'unit_code' = sp.currency_code
                        AND lg->>'unit_scale' ~ '^[0-9]+$'
                      LIMIT 1
                  ),
                  CASE WHEN UPPER(sp.currency_code) IN ('KRW', 'JPY', 'VND') THEN 0::SMALLINT ELSE 2::SMALLINT END
              ) = ?
              AND sa.recorded_at_utc >= ?
              AND sa.recorded_at_utc <= ?
            """.trimIndent(),
            binder = { ps ->
                ps.setShort(1, minorUnitScale)
                ps.setShort(2, minorUnitScale)
                ps.setShort(3, minorUnitScale)
                ps.setString(4, entityId.value)
                ps.setString(5, seatId)
                ps.setString(6, packId)
                ps.setString(7, recordType)
                ps.setString(8, currencyCode)
                ps.setShort(9, minorUnitScale)
                ps.setTimestamp(10, Timestamp.from(since24h))
                ps.setTimestamp(11, Timestamp.from(effNow))
            },
        ) { rs -> if (rs.next()) rs.getString(1) else "0" }
        return BigInteger(raw.substringBefore('.'))
    }

    private fun resolveProposalCurrencyScale(currencyCode: String, legs: List<LedgerLegInput>): Short {
        val normCcy = currencyCode.trim().uppercase()
        val currencyLegs = legs.filter { it.resourceClass == "CURRENCY" }
        if (currencyLegs.isNotEmpty()) {
            val foreignLeg = currencyLegs.firstOrNull { !it.amount.unitCode.trim().equals(normCcy, ignoreCase = true) }
            if (foreignLeg != null) {
                throw Layer0Error(
                    "ERR_MIXED_CURRENCY_LEGS_FORBIDDEN",
                    "Monetary leg currency '${foreignLeg.amount.unitCode}' mismatches proposal currency '$normCcy' (G3-B04)",
                )
            }
            val scales = currencyLegs.map { it.amount.unitScale }.distinct()
            if (scales.size > 1) {
                throw Layer0Error(
                    "ERR_MIXED_CURRENCY_SCALE_FORBIDDEN",
                    "Mixed currency minor_unit_scale values $scales on '$normCcy' legs are forbidden (G3-B04)",
                )
            }
            return scales.first()
        }
        return when (normCcy) {
            "KRW", "JPY", "VND" -> 0.toShort()
            else -> 2.toShort()
        }
    }

    private fun isCoaCashAccount(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        coaPackId: String?,
        accountCode: String,
    ): Boolean {
        val normAcc = CanonicalJson.normalizeNfc(accountCode).trim()
        if (normAcc.isEmpty()) return false
        val effPack = coaPackId?.trim()?.takeIf { it.isNotEmpty() } ?: "kr_kgaap_default"
        val entityClass = exec.queryReadOnly(
            """
            SELECT account_class
            FROM approval_desk.entity_coa_classification
            WHERE entity_id = ?
              AND account_code = ?
            LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, normAcc)
            },
        ) { rs -> if (rs.next()) rs.getString(1) else null }
        if (entityClass != null) return entityClass == "CASH"
        val packClass = exec.queryReadOnly(
            """
            SELECT account_class
            FROM approval_desk.pack_coa_classification
            WHERE pack_id = ?
              AND ((match_mode = 'EXACT' AND ? = account_pattern)
                   OR (match_mode = 'PREFIX' AND left(?, char_length(account_pattern)) = account_pattern))
            ORDER BY CASE match_mode WHEN 'EXACT' THEN 0 ELSE 1 END ASC, char_length(account_pattern) DESC
            LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, effPack)
                ps.setString(2, normAcc)
                ps.setString(3, normAcc)
            },
        ) { rs -> if (rs.next()) rs.getString(1) else null }
        return packClass == "CASH"
    }

    private fun loadPriorCompensatedEventIds(exec: ModuleTxExecutor, entityId: EntityId): Set<UUID> {
        val prior = hashSetOf<UUID>()
        exec.queryReadOnly(
            """
            SELECT DISTINCT u.eid
            FROM approval_desk.r2d_unwind_packet p,
                 LATERAL unnest(p.compensated_event_ids) AS u(eid)
            WHERE p.entity_id = ?
            """.trimIndent(),
            binder = { ps -> ps.setString(1, entityId.value) },
        ) { rs ->
            while (rs.next()) prior.add(rs.getObject(1) as UUID)
        }
        return prior
    }

    private fun filterCashPayoutOutboxIds(exec: ModuleTxExecutor, entityId: EntityId, outboxIds: List<UUID>): List<UUID> {
        if (outboxIds.isEmpty()) return emptyList()
        return exec.queryReadOnly(
            "SELECT outbox_id, target_channel FROM public.outbound_dispatch_outbox WHERE entity_id = ? AND outbox_id = ANY(?)",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, exec.createArrayOf("uuid", outboxIds.toTypedArray()))
            },
        ) { rs ->
            val cashOut = mutableListOf<UUID>()
            while (rs.next()) {
                if (isCashPayoutOutboxChannel(rs.getString(2))) {
                    cashOut.add(rs.getObject(1) as UUID)
                }
            }
            cashOut
        }
    }

    private fun checkCasDriftAndInvalidateInTx(
        tx: WriteGate.WriteGateTx,
        entityId: EntityId,
        sp: LockedProposal,
        actor: ActorRef,
    ): Boolean {
        val recId = sp.recordId ?: return false
        if (sp.expectedVersion == null && sp.expectedHeadEventId == null) return false

        val headState = tx.queryReadOnly(
            """
            SELECT version_no, head_event_id
            FROM public.record_head
            WHERE entity_id = ? AND record_type = ? AND record_id = ?
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, sp.recordType)
                ps.setObject(3, recId)
            },
        ) { rs ->
            if (rs.next()) rs.getInt("version_no") to (rs.getObject("head_event_id") as? UUID) else 0 to null
        }
        val (curVersion, curHeadEventId) = headState

        val drifted = (sp.expectedVersion != null && curVersion != sp.expectedVersion) ||
            (sp.expectedHeadEventId != null && curHeadEventId != sp.expectedHeadEventId)
        if (!drifted) return false

        val casPayloadJson = CanonicalJson.serialize(
            mapOf(
                "proposal_id" to sp.proposalId.toString(),
                "record_type" to sp.recordType,
                "record_id" to recId.toString(),
                "expected_version" to sp.expectedVersion,
                "actual_version" to curVersion,
                "expected_head_event_id" to sp.expectedHeadEventId?.toString(),
                "actual_head_event_id" to curHeadEventId?.toString(),
            ),
        )
        val casPayloadSha = CanonicalJson.sha256Tagged(casPayloadJson)
        tx.sealAct(
            bundleSha256 = sp.proposalContentSha256,
            actKind = "SIGN:CAS_INVALIDATED",
            outcome = "DENIED_CAS_RECORD_HEAD_MUTATED",
            uiLaneLabel = sp.uiLaneLabel,
            committedIds = emptyList(),
            stagedProposalId = sp.proposalId,
            signatureScope = "SINGLE_ITEM",
            authorityBasis = "CAS_GUARD",
            signerSawText = casPayloadJson,
            signerSawSha256 = casPayloadSha,
            actor = actor,
            actPayloadSha256 = casPayloadSha,
            bumpRecordedSeq = false,
        )
        tx.invalidateProposalCas(sp.proposalId)
        return true
    }

    private fun sumPositiveCurrencyExposure(legs: List<LedgerLegInput>): Long {
        var sum = 0L
        for (leg in legs) {
            if (leg.resourceClass == "CURRENCY") {
                val legExposure = if (leg.amount.unitCode == leg.functionalCurrency && leg.amount.unitScale == 0.toShort()) {
                    maxOf(leg.functionalAmount, leg.amount.amountMinor)
                } else {
                    leg.functionalAmount
                }
                if (legExposure > 0L) {
                    sum = try {
                        Math.addExact(sum, legExposure)
                    } catch (_: ArithmeticException) {
                        throw Layer0Error("ERR_EXCEEDS_AUTHORITY_CAP", "Ledger leg exposure sum overflow")
                    }
                }
            }
        }
        return sum
    }

    private fun sumPositiveFunctionalKrwExposure(legs: List<LedgerLegInput>): Long {
        var sum = 0L
        for (leg in legs) {
            if (leg.resourceClass == "CURRENCY" && leg.functionalCurrency == "KRW" && leg.functionalAmount > 0L) {
                sum = try {
                    Math.addExact(sum, leg.functionalAmount)
                } catch (_: ArithmeticException) {
                    throw Layer0Error("ERR_EXCEEDS_AUTHORITY_CAP", "Ledger leg functional KRW sum overflow")
                }
            }
        }
        return sum
    }

    private fun sumPositiveTxnCurrencyExposure(legs: List<LedgerLegInput>, unitCode: String): Long {
        var sum = 0L
        for (leg in legs) {
            if (leg.resourceClass == "CURRENCY") {
                // G3-B04(c): Reject foreign-currency legs outside expected unitCode (never silently ignore EUR legs on a USD proposal!).
                if (!leg.amount.unitCode.trim().equals(unitCode.trim(), ignoreCase = true)) {
                    throw Layer0Error(
                        "ERR_MIXED_CURRENCY_LEGS_FORBIDDEN",
                        "Monetary leg currency '${leg.amount.unitCode}' mismatches expected currency '$unitCode' (G3-B04)",
                    )
                }
                if (leg.amount.amountMinor > 0L) {
                    sum = try {
                        Math.addExact(sum, leg.amount.amountMinor)
                    } catch (_: ArithmeticException) {
                        throw Layer0Error("ERR_EXCEEDS_AUTHORITY_CAP", "Ledger leg txn currency sum overflow")
                    }
                }
            }
        }
        return sum
    }

    /**
     * G3-M05: Validates functional KRW conversion integrity on currency legs so callers cannot spoof
     * non-KRW `functionalAmount` (e.g., claiming $50,000 USD == ₩1 KRW) to defeat KRW splitting caps!
     */
    private fun assertSaneFunctionalKrwConversion(legs: List<LedgerLegInput>) {
        val krwBandsPerMajorUnit: Map<String, Pair<Long, Long>> = mapOf(
            "USD" to (500L to 5_000L),
            "EUR" to (500L to 5_000L),
            "GBP" to (600L to 6_000L),
            "CHF" to (500L to 5_000L),
            "CAD" to (400L to 4_000L),
            "AUD" to (400L to 4_000L),
            "SGD" to (400L to 4_000L),
            "JPY" to (3L to 50L),
            "CNY" to (50L to 1_000L),
            "HKD" to (50L to 1_000L),
            "TWD" to (10L to 500L),
        )
        for (leg in legs) {
            if (leg.resourceClass != "CURRENCY") continue
            if (leg.amount.unitScale < 0 || leg.amount.unitScale > 8) {
                throw Layer0Error("ERR_INVALID_FX_CONVERSION", "Unsupported currency unitScale=${leg.amount.unitScale}")
            }
            val uCode = leg.amount.unitCode.trim().uppercase()
            val fCcy = leg.functionalCurrency.trim().uppercase()
            val txnAmt = leg.amount.amountMinor
            val funcAmt = leg.functionalAmount
            if (uCode == fCcy && leg.amount.unitScale == 0.toShort() && txnAmt != funcAmt) {
                throw Layer0Error(
                    "ERR_INVALID_FX_CONVERSION",
                    "Same-currency leg ($uCode/scale=0) has mismatched txnAmount=$txnAmt vs functionalAmount=$funcAmt",
                )
            }
            if (uCode != fCcy && fCcy == "KRW" && txnAmt != 0L) {
                if (funcAmt == 0L || (txnAmt > 0L) != (funcAmt > 0L)) {
                    throw Layer0Error(
                        "ERR_INVALID_FX_CONVERSION",
                        "Non-KRW leg ($uCode=$txnAmt) must have non-zero same-sign functionalAmount in KRW (got $funcAmt)",
                    )
                }
                val band = krwBandsPerMajorUnit[uCode]
                    ?: throw Layer0Error(
                        "ERR_INVALID_FX_CONVERSION",
                        "Unsupported non-KRW currency '$uCode' lacks verified KRW FX sanity band (txn=$txnAmt scale=${leg.amount.unitScale}, functionalKrw=$funcAmt)",
                    )
                val absTxn = BigInteger.valueOf(txnAmt).abs()
                val absFunc = BigInteger.valueOf(funcAmt).abs()
                val scalePow = BigInteger.TEN.pow(leg.amount.unitScale.toInt())
                val scaledFunc = absFunc.multiply(scalePow)
                val minExpected = absTxn.multiply(BigInteger.valueOf(band.first))
                val maxExpected = absTxn.multiply(BigInteger.valueOf(band.second))
                if (scaledFunc < minExpected || scaledFunc > maxExpected) {
                    throw Layer0Error(
                        "ERR_INVALID_FX_CONVERSION",
                        "Spoofed/out-of-band FX conversion on $uCode leg (txn=$txnAmt scale=${leg.amount.unitScale}, functionalKrw=$funcAmt; expected KRW/unit in ${band.first}..${band.second}) (G3-M05)",
                    )
                }
            }
        }
    }

    private fun resolveAuthoritativeFunctionalKrwExposure(
        currencyCode: String,
        nativeExposureMinor: Long,
        legs: List<LedgerLegInput>,
        explicitFunctionalKrw: Long? = null,
        requireWhenCounterpartiesPresent: Boolean = true,
    ): Long {
        if (explicitFunctionalKrw != null && explicitFunctionalKrw <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "explicitFunctionalKrw must be > 0 when provided")
        }
        assertSaneFunctionalKrwConversion(legs)
        val legFunctionalKrw = sumPositiveFunctionalKrwExposure(legs)
        return if (currencyCode == "KRW") {
            maxOf(nativeExposureMinor, legFunctionalKrw, explicitFunctionalKrw ?: 0L)
        } else {
            // G2-M02: Do NOT accept unvalidated caller explicitFunctionalKrw when KRW functional ledger legs are absent!
            if (requireWhenCounterpartiesPresent && legFunctionalKrw <= 0L) {
                throw Layer0Error(
                    "ERR_FUNCTIONAL_KRW_REQUIRED",
                    "Non-KRW $currencyCode operation requires authoritative KRW functional ledger legs (unvalidated caller functionalKrwAmount cannot substitute; G2-M02)",
                )
            }
            if (legFunctionalKrw <= 0L) 0L else maxOf(legFunctionalKrw, explicitFunctionalKrw ?: 0L)
        }
    }

    private fun resolveAuthoritativeCounterpartiesAndContract(
        rootNode: com.fasterxml.jackson.databind.JsonNode?,
        legs: List<LedgerLegInput>,
        callerCounterpartyId: String?,
        callerContractId: String?,
        extraPayload: Map<String, Any?>? = null,
    ): ResolvedSplittingTarget {
        fun cleanOrNull(raw: String?): String? =
            raw?.let { java.text.Normalizer.normalize(it, java.text.Normalizer.Form.NFC) }
                ?.trim()
                ?.takeIf { it.isNotEmpty() }

        // PR30-B09: Strictly ignore JSON null/non-textual nodes so {"contract_id": null} NEVER turns into literal "null"!
        fun textOrNull(node: com.fasterxml.jackson.databind.JsonNode?): String? =
            if (node != null && !node.isNull && node.isTextual) cleanOrNull(node.asText()) else null

        val stagedCounterparties = LinkedHashSet<String>()
        val cpKeys = listOf("counterparty_id", "vendor_code", "cp", "party_id", "buyer", "related_party_id")
        val cpListKeys = listOf("counterparty_ids", "party_ids", "related_party_ids", "vendor_codes")
        fun collectJsonArrayCps(node: com.fasterxml.jackson.databind.JsonNode?) {
            if (node != null && node.isArray) {
                for (el in node) {
                    textOrNull(el)?.let { stagedCounterparties.add(it) }
                }
            }
        }
        if (rootNode != null && rootNode.isObject) {
            val payloadNode = rootNode.get("payload")
            for (k in cpKeys) {
                if (payloadNode != null && payloadNode.isObject) {
                    textOrNull(payloadNode.get(k))?.let { stagedCounterparties.add(it) }
                }
                textOrNull(rootNode.get(k))?.let { stagedCounterparties.add(it) }
            }
            for (lk in cpListKeys) {
                if (payloadNode != null && payloadNode.isObject) {
                    collectJsonArrayCps(payloadNode.get(lk))
                }
                collectJsonArrayCps(rootNode.get(lk))
            }
        }
        if (extraPayload != null) {
            for (k in cpKeys) {
                val v = extraPayload[k]
                if (v is String) cleanOrNull(v)?.let { stagedCounterparties.add(it) }
            }
            for (lk in cpListKeys) {
                when (val v = extraPayload[lk]) {
                    is Collection<*> -> for (el in v) {
                        if (el is String) cleanOrNull(el)?.let { stagedCounterparties.add(it) }
                    }
                    is Array<*> -> for (el in v) {
                        if (el is String) cleanOrNull(el)?.let { stagedCounterparties.add(it) }
                    }
                }
            }
        }
        for (leg in legs) {
            cleanOrNull(leg.partyId)?.let { stagedCounterparties.add(it) }
        }

        val normCallerCp = cleanOrNull(callerCounterpartyId)
        if (normCallerCp != null && stagedCounterparties.isNotEmpty() && normCallerCp !in stagedCounterparties) {
            throw Layer0Error(
                "ERR_COUNTERPARTY_MISMATCH",
                "Caller counterpartyId '$normCallerCp' contradicts staged counterparties $stagedCounterparties",
            )
        }
        val authoritativeCounterparties = if (stagedCounterparties.isNotEmpty()) {
            stagedCounterparties
        } else if (normCallerCp != null) {
            linkedSetOf(normCallerCp)
        } else {
            emptySet()
        }
        val reservedSentinels = setOf(WILDCARD_POLICY_KEY, StaffAiAndSplittingGuard.NO_CONTRACT_BUCKET)
        for (cp in authoritativeCounterparties) {
            if (cp in reservedSentinels) {
                throw Layer0Error(
                    "ERR_RESERVED_POLICY_SENTINEL_FORBIDDEN",
                    "Reserved policy sentinel '$cp' is forbidden as a concrete counterparty or ledger leg partyId",
                )
            }
        }
        if (normCallerCp != null && normCallerCp in reservedSentinels) {
            throw Layer0Error(
                "ERR_RESERVED_POLICY_SENTINEL_FORBIDDEN",
                "Reserved policy sentinel '$normCallerCp' is forbidden as a concrete counterparty",
            )
        }

        val rootPayloadContract = textOrNull(rootNode?.get("payload")?.get("contract_id"))
            ?: textOrNull(rootNode?.get("contract_id"))
        val extraPayloadContract = (extraPayload?.get("contract_id") as? String)?.let { cleanOrNull(it) }
        if (rootPayloadContract != null && extraPayloadContract != null && rootPayloadContract != extraPayloadContract) {
            throw Layer0Error(
                "ERR_CONTRACT_ID_MISMATCH",
                "Edited contract_id '$extraPayloadContract' contradicts staged contract_id '$rootPayloadContract'",
            )
        }
        val stagedContract = rootPayloadContract ?: extraPayloadContract
        val normCallerContract = cleanOrNull(callerContractId)
        if (normCallerContract != null && stagedContract != null && normCallerContract != stagedContract) {
            throw Layer0Error(
                "ERR_CONTRACT_ID_MISMATCH",
                "Caller contractId '$normCallerContract' contradicts staged contract_id '$stagedContract'",
            )
        }
        val resolvedContract = stagedContract ?: normCallerContract
        if (resolvedContract != null && resolvedContract in reservedSentinels) {
            throw Layer0Error(
                "ERR_RESERVED_POLICY_SENTINEL_FORBIDDEN",
                "Reserved policy sentinel '$resolvedContract' is forbidden as a concrete contractId",
            )
        }
        return ResolvedSplittingTarget(
            counterparties = authoritativeCounterparties,
            contractId = resolvedContract,
        )
    }

    private fun assertComm398QuorumApprovedInTx(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        proposalId: UUID,
        counterpartyId: String,
        expectedProposalContentSha256: String,
        expectedExposureMinor: Long,
        expectedCurrencyCode: String,
    ) {
        val normCp = CanonicalJson.normalizeNfc(counterpartyId).trim()
        val liveInterest = CommercialAct398Guard.lookupRelatedPartyInterest(exec, entityId, normCp)
        val resRows = exec.queryReadOnly(
            """
            SELECT resolution_id, proposal_content_sha256, exposure_minor, currency_code, total_board_directors,
                   recused_person_tokens, recused_principal_keys
            FROM approval_desk.board_398_resolution
            WHERE entity_id = ? AND proposal_id = ? AND counterparty_id = ?
              AND status = 'APPROVED_QUORUM_MET'
            ORDER BY created_at_utc DESC
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, proposalId)
                ps.setString(3, normCp)
            },
        ) { rs ->
            val out = mutableListOf<Map<String, Any?>>()
            while (rs.next()) {
                @Suppress("UNCHECKED_CAST")
                val recP = (rs.getArray("recused_person_tokens").array as Array<String>).toSet()
                @Suppress("UNCHECKED_CAST")
                val recK = (rs.getArray("recused_principal_keys").array as Array<String>).toSet()
                out.add(
                    mapOf(
                        "resolution_id" to (rs.getObject("resolution_id") as UUID),
                        "proposal_sha" to rs.getString("proposal_content_sha256"),
                        "exposure_minor" to rs.getLong("exposure_minor"),
                        "currency_code" to rs.getString("currency_code"),
                        "total" to rs.getInt("total_board_directors"),
                        "rec_persons" to recP,
                        "rec_principals" to recK,
                    ),
                )
            }
            out
        }
        var validFound = false
        for (res in resRows) {
            // Major #7: Verify board resolution binds exact staged proposal hash, exposure, and currency!
            val resSha = res["proposal_sha"] as String
            val resExp = res["exposure_minor"] as Long
            val resCcy = res["currency_code"] as String
            if (resSha != expectedProposalContentSha256 || resExp != expectedExposureMinor || resCcy != expectedCurrencyCode) {
                continue
            }
            val resId = res["resolution_id"] as UUID
            val total = res["total"] as Int
            @Suppress("UNCHECKED_CAST")
            val combinedRecPersons = (res["rec_persons"] as Set<String>) + liveInterest.interestedPersonTokens
            @Suppress("UNCHECKED_CAST")
            val combinedRecPrincipals = (res["rec_principals"] as Set<String>) + liveInterest.interestedPrincipalKeys
            // CG4-AD-B05 + G2-M07: Revalidate ALL immutable board_398_vote rows against BOTH live recusal sets AND live active director holdings!
            val signBoardCheckNow = authoritativeClockNow(exec)
            val rawVotes = exec.queryReadOnly(
                """
                SELECT voter_seat_id, voter_person_token_id, voter_principal_key_id
                FROM approval_desk.board_398_vote
                WHERE entity_id = ? AND resolution_id = ?
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, entityId.value)
                    ps.setObject(2, resId)
                },
            ) { rs ->
                val out = mutableListOf<Triple<String, String, String>>()
                while (rs.next()) {
                    out.add(Triple(rs.getString(1), rs.getString(2), rs.getString(3)))
                }
                out
            }
            val persons = linkedSetOf<String>()
            val principals = linkedSetOf<String>()
            for ((vSeat, vPerson, vPrincipal) in rawVotes) {
                if (vSeat !in liveInterest.interestedSeatIds &&
                    vPerson !in combinedRecPersons &&
                    vPrincipal !in combinedRecPrincipals &&
                    isLiveActiveBoardDirectorVote(exec, entityId, vSeat, vPerson, vPrincipal, signBoardCheckNow)
                ) {
                    persons.add(vPerson)
                    principals.add(vPrincipal)
                }
            }
            val validDistinctVotes = minOf(persons.size, principals.size)
            val liveBoardCountAtSign = exec.queryReadOnly(
                """
                SELECT COUNT(DISTINCT seat_id)::INTEGER
                FROM public.t1_org_seat
                WHERE entity_id = ? AND valid_to_seq IS NULL AND status = 'ACTIVE'
                  AND (
                      seat_id IN ('SEAT_CFO', 'SEAT_CEO', 'SEAT_DIR_IND')
                      OR UPPER(seat_code) IN ('CFO', 'CEO', 'DIR_IND', 'DIRECTOR')
                      OR EXISTS (SELECT 1 FROM unnest(role_tags) rt WHERE UPPER(rt) = 'BOARD_DIRECTOR')
                  )
                """.trimIndent(),
                binder = { ps -> ps.setString(1, entityId.value) },
            ) { rs -> rs.next(); rs.getInt(1) }
            if (CommercialAct398Guard.isTwoThirdsQuorumMet(validDistinctVotes, maxOf(total, liveBoardCountAtSign))) {
                validFound = true
                break
            }
        }
        if (!validFound) {
            throw Layer0Error(
                "ERR_COMM398_QUORUM_UNMET",
                "Commercial Act Art. 398 requires APPROVED_QUORUM_MET board resolution bound to proposal=$proposalId (sha=$expectedProposalContentSha256, exposure=$expectedExposureMinor $expectedCurrencyCode) with >=2/3 live disinterested votes for counterparty=$normCp",
            )
        }
    }

    private fun isParentSeatInOrgGraph(
        exec: ModuleTxExecutor,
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
            val edgesJson = exec.queryReadOnly(
                """
                SELECT parent_edges_json::text
                FROM public.t1_org_seat
                WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, curSeat)
                },
            ) { rs -> if (rs.next()) rs.getString(1) else null } ?: continue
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
            val accountOrBin = l.get("account_or_bin_id")?.takeIf { it.isTextual }?.asText()
                ?: throw Layer0Error("ERR_MALFORMED_STAGED_LEG", "Staged ledger leg missing textual account_or_bin_id")
            val txnAmtNode = l.get("txn_amount")?.takeIf { it.isIntegralNumber }
                ?: throw Layer0Error("ERR_MALFORMED_STAGED_LEG", "Staged ledger leg missing integral txn_amount")
            val funcAmtNode = l.get("functional_amount")?.takeIf { it.isIntegralNumber }
                ?: throw Layer0Error("ERR_MALFORMED_STAGED_LEG", "Staged ledger leg missing integral functional_amount")
            LedgerLegInput(
                bookId = l.get("book_id")?.asText() ?: "STATUTORY",
                compartmentId = l.get("compartment_id")?.asText() ?: "DEFAULT",
                resourceClass = l.get("resource_class")?.asText() ?: "CURRENCY",
                itemId = l.get("item_id")?.asText() ?: "",
                lotId = l.get("lot_id")?.asText() ?: "",
                accountOrBinId = accountOrBin,
                stockStatus = l.get("stock_status")?.asText() ?: "N_A",
                amount = MinorAmount(
                    amountMinor = txnAmtNode.asLong(),
                    unitCode = l.get("unit_code")?.asText() ?: "KRW",
                    unitScale = (l.get("unit_scale")?.asInt() ?: 0).toShort(),
                ),
                functionalCurrency = l.get("functional_currency")?.asText() ?: "KRW",
                functionalAmount = funcAmtNode.asLong(),
                partyId = l.get("party_id")?.takeIf { !it.isNull }?.asText(),
                orderOrProjectId = l.get("order_or_project_id")?.takeIf { !it.isNull }?.asText(),
                orgUnitId = l.get("org_unit_id")?.takeIf { !it.isNull }?.asText(),
                costCenterId = l.get("cost_center_id")?.takeIf { !it.isNull }?.asText(),
                allowNegativeBin = l.get("allow_negative_bin")?.asBoolean() ?: false,
                isExternalCustody = l.get("is_external_custody")?.asBoolean() ?: false,
                isCashLeg = l.get("is_cash_leg")?.asBoolean() ?: false,
                anchorRefIdx = l.get("anchor_ref_idx")?.takeIf { !it.isNull && it.isIntegralNumber }?.asInt()?.toShort(),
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
                allowedItemIds = s.get("allowed_item_ids")?.takeIf { it.isArray }?.map { it.asText() } ?: emptyList(),
                actionSpec = s.get("action_spec")?.takeIf { !it.isNull && it.isTextual }?.asText(),
            )
        }
    }

    private fun computeTargetBookPeriods(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        rootBookId: String,
        rootOrigPeriod: PeriodId,
        impactedLegs: List<LegWithPeriod>,
    ): List<Map<String, String>> {
        val pairs = impactedLegs.map { it.leg.bookId to it.attributedPeriod }
            .ifEmpty { listOf(rootBookId to rootOrigPeriod) }
            .distinct()
            .sortedWith(compareBy<Pair<String, PeriodId>> { it.first }.thenBy { it.second.value })
        return pairs.map { (bk, origPer) ->
            val st = Wr01ClosedPeriodGuard.queryPeriodState(exec, entityId, bk, origPer)
            val tgt = if (st == "OPEN") origPer else Wr01ClosedPeriodGuard.resolveNextOpenPeriod(exec, entityId, bk, origPer)
            linkedMapOf(
                "book_id" to bk,
                "original_period" to origPer.value,
                "target_posting_period" to tgt.value,
            )
        }
    }

    private fun isLiveActiveBoardDirectorVote(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        seatId: String,
        personTokenId: String,
        principalKeyId: String,
        asOfUtc: Instant,
    ): Boolean = exec.queryReadOnly(
        """
        SELECT 1
        FROM public.t1_org_seat s
        JOIN public.t1_seat_holding h
          ON h.entity_id = s.entity_id
         AND h.seat_id = s.seat_id
         AND h.valid_to_seq IS NULL
         AND h.person_token_id = ?
         AND h.principal_key_id = ?
         AND h.effective_from_utc <= ?
         AND (h.valid_to_utc IS NULL OR h.valid_to_utc > ?)
        JOIN public.t1_person_credential c
          ON c.entity_id = s.entity_id
         AND c.person_token_id = h.person_token_id
         AND c.principal_key_id = h.principal_key_id
         AND c.status = 'ACTIVE'
         AND c.valid_to_seq IS NULL
        WHERE s.entity_id = ? AND s.seat_id = ?
          AND s.valid_to_seq IS NULL AND s.status = 'ACTIVE'
          AND (
              s.seat_id IN ('SEAT_CFO', 'SEAT_CEO', 'SEAT_DIR_IND')
              OR UPPER(s.seat_code) IN ('CFO', 'CEO', 'DIR_IND', 'DIRECTOR')
              OR EXISTS (SELECT 1 FROM unnest(s.role_tags) rt WHERE UPPER(rt) = 'BOARD_DIRECTOR')
          )
        LIMIT 1
        """.trimIndent(),
        binder = { ps ->
            ps.setString(1, personTokenId)
            ps.setString(2, principalKeyId)
            ps.setTimestamp(3, Timestamp.from(asOfUtc))
            ps.setTimestamp(4, Timestamp.from(asOfUtc))
            ps.setString(5, entityId.value)
            ps.setString(6, seatId)
        },
    ) { rs -> rs.next() }

    private data class LegWithPeriod(
        val attributedPeriod: PeriodId,
        val leg: LedgerLegInput,
    )

    private fun loadEventLegsWithPeriod(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        eventIds: List<UUID>,
    ): List<LegWithPeriod> {
        if (eventIds.isEmpty()) return emptyList()
        val out = mutableListOf<LegWithPeriod>()
        exec.queryReadOnly(
            """
            SELECT attributed_period, book_id, compartment_id, resource_class, item_id, lot_id, account_or_bin_id,
                   stock_status, unit_code, unit_scale, functional_currency, txn_amount,
                   functional_amount, party_id, order_or_project_id, org_unit_id, cost_center_id,
                   allow_negative_bin, is_external_custody, is_cash_leg, anchor_ref_idx
            FROM public.ledger_leg
            WHERE entity_id = ? AND event_id = ANY(?)
            ORDER BY leg_id ASC
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, exec.createArrayOf("uuid", eventIds.toTypedArray()))
            },
        ) { rs ->
            while (rs.next()) {
                out.add(
                    LegWithPeriod(
                        attributedPeriod = PeriodId(rs.getString("attributed_period")),
                        leg = LedgerLegInput(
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
                            orderOrProjectId = rs.getString("order_or_project_id"),
                            orgUnitId = rs.getString("org_unit_id"),
                            costCenterId = rs.getString("cost_center_id"),
                            allowNegativeBin = rs.getBoolean("allow_negative_bin"),
                            isExternalCustody = rs.getBoolean("is_external_custody"),
                            isCashLeg = rs.getBoolean("is_cash_leg"),
                            anchorRefIdx = (rs.getObject("anchor_ref_idx") as? Number)?.toShort(),
                        ),
                    ),
                )
            }
        }
        return out
    }

    private fun recordObjectInterventionInTx(
        exec: ModuleTxExecutor,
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
        exec.executeModuleOwnedWrite(
            "approval_desk",
            """
            INSERT INTO approval_desk.object_intervention_log (
                log_id, entity_id, module_id, record_type, event_id, attributed_period,
                intervention_tag, rationale_code, won_delta_minor, currency_code,
                high_risk_acks_verified, authority_act_id, recorded_at_utc
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT (entity_id, event_id, intervention_tag, authority_act_id) DO NOTHING
            """.trimIndent(),
        ) { ps ->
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
            ps.setArray(11, exec.createArrayOf("text", verifiedAcks.toTypedArray()))
            ps.setObject(12, authorityActId)
            ps.setTimestamp(13, Timestamp.from(recordedAtUtc))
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

    private fun incrementAggregateCardLoadInTx(
        exec: ModuleTxExecutor,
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
        exec.executeModuleOwnedWrite(
            "approval_desk",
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
        ) { ps ->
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
        }
    }
}
