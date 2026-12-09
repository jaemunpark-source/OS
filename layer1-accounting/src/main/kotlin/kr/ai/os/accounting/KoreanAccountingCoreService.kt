package kr.ai.os.accounting

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.ModuleTxExecutor
import kr.ai.os.core.PeriodId
import kr.ai.os.core.SettlementAllocInput
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.sql.Connection
import java.time.Instant
import java.time.LocalDate
import java.time.YearMonth
import java.util.UUID
import kotlin.math.abs

/**
 * Exact 9 statutory grounds under VAT Enforcement Decree Art. 70(1) (`부가가치세법 시행령 §70(1)`)
 * mapped deterministically onto the 6 NTS/ASP `modifyCode` values (`01`..`06`).
 */
enum class VatAmendmentGround(
    val ntsModifyCode: String,
    val requiredInvoiceCount: Int,
    val usesOriginalDateCliff: Boolean,
    val isPostLocalLc25DayWindow: Boolean = false,
) {
    ART70_1_GOODS_RETURN("03", 1, false),
    ART70_2_CONTRACT_RESCISSION("04", 1, false),
    ART70_3_SUPPLY_PRICE_CHANGE("02", 1, false),
    ART70_4_POST_LOCAL_LC("05", 2, false, isPostLocalLc25DayWindow = true),
    ART70_5_MATERIAL_ERROR("01", 2, true),
    ART70_6_NON_ERROR_CORRECTION("01", 2, true),
    ART70_7_DUPLICATE_ISSUANCE("06", 1, true),
    ART70_8_NON_TAXABLE_ISSUED("06", 1, true),
    ART70_9_TAX_RATE_ERROR("01", 2, true),
}

data class VatAmendmentRequest(
    val ground: VatAmendmentGround,
    val originalSupplyDate: LocalDate,
    val amendmentOccurredOn: LocalDate,
    val evaluationDate: LocalDate,
    val originalSupplyKrw: Long,
    val originalVatKrw: Long,
    val correctedSupplyKrw: Long,
    val correctedVatKrw: Long,
    val orgNtsConfirmNum: String,
    val originalPeriodState: String = "OPEN",
    val isCashSalesIncentive: Boolean = false,
)

data class VatAmendmentLinePreview(
    val writeDate: LocalDate,
    val supplyAmountKrw: Long,
    val vatAmountKrw: Long,
    val zeroRated: Boolean = false,
)

data class TaxAccountantReviewPacket(
    val filingKind: String,
    val originalSupplyDate: LocalDate,
    val vatBaseDeltaKrw: Long,
    val vatTaxDeltaKrw: Long,
    val requiresCfo5d2fa: Boolean,
    val statuteRef: String,
)

data class VatAmendmentEvaluation(
    val ground: VatAmendmentGround,
    val ntsModifyCode: String,
    val stagedLines: List<VatAmendmentLinePreview>,
    val orgNtsConfirmNum: String,
)

/**
 * Pure TX-02 VAT Amendment Engine (`부가가치세법 시행령 §70(1)` 9 grounds -> 6 NTS codes).
 */
object VatAmendmentEngine {
    fun evaluate(req: VatAmendmentRequest): VatAmendmentEvaluation {
        if (req.isCashSalesIncentive) {
            throw Layer0Error(
                "ERR_SALES_INCENTIVE_CREDIT_NOTE_FORBIDDEN",
                "Cash sales incentives (판매장려금, VAT Act Art. 29(6)) cannot issue 수정세금계산서 credit notes",
            )
        }
        if (req.orgNtsConfirmNum.isBlank()) {
            throw Layer0Error("ERR_MISSING_ORG_NTS_CONFIRM_NUM", "Amendment requires orgNTSConfirmNum")
        }

        if (req.ground.usesOriginalDateCliff) {
            val cliff = KoreanHolidayCalendar.etaxDeadlineForSupplyDate(req.originalSupplyDate)
            if (req.originalPeriodState == "FILED_LOCKED" || req.evaluationDate.isAfter(cliff)) {
                throw Layer0Error(
                    "ERR_ETAX_BACKDATE_FORBIDDEN",
                    "Ground ${req.ground.name} (NTS ${req.ground.ntsModifyCode}) past 10th cliff ($cliff) or FILED_LOCKED; route to 5D CFO + 세무사 수정신고/경정청구",
                )
            }
        }

        // 부가가치세법 §5(1) & 시행령 §70(1) 제4호: 25 days after semi-annual 과세기간 end (Jun 30 / Dec 31), holiday-adjusted.
        if (req.ground.isPostLocalLc25DayWindow) {
            val deadline25d = KoreanHolidayCalendar.postLocalLcDeadlineForSupplyDate(req.originalSupplyDate)
            if (req.amendmentOccurredOn.isAfter(deadline25d)) {
                throw Layer0Error(
                    "ERR_ETAX_POST_LC_WINDOW_EXPIRED",
                    "Art. 70(1)4 post-L/C issue date ${req.amendmentOccurredOn} exceeds 25-day semi-annual statutory deadline $deadline25d (TAX_NTBA_5)",
                )
            }
        }

        val lines = when (req.ground) {
            VatAmendmentGround.ART70_1_GOODS_RETURN -> {
                if (req.correctedSupplyKrw < 0L || req.correctedSupplyKrw >= req.originalSupplyKrw ||
                    req.correctedVatKrw < 0L || req.correctedVatKrw > req.originalVatKrw
                ) {
                    throw Layer0Error(
                        "ERR_INVALID_RETURN_AMOUNT",
                        "Goods return (Art. 70(1)1) requires 0 <= correctedSupply (${req.correctedSupplyKrw}) < originalSupply (${req.originalSupplyKrw})",
                    )
                }
                listOf(
                    VatAmendmentLinePreview(
                        writeDate = req.amendmentOccurredOn,
                        supplyAmountKrw = -(req.originalSupplyKrw - req.correctedSupplyKrw),
                        vatAmountKrw = -(req.originalVatKrw - req.correctedVatKrw),
                    ),
                )
            }
            VatAmendmentGround.ART70_2_CONTRACT_RESCISSION -> listOf(
                VatAmendmentLinePreview(
                    writeDate = req.amendmentOccurredOn,
                    supplyAmountKrw = -req.originalSupplyKrw,
                    vatAmountKrw = -req.originalVatKrw,
                ),
            )
            VatAmendmentGround.ART70_3_SUPPLY_PRICE_CHANGE -> listOf(
                VatAmendmentLinePreview(
                    writeDate = req.amendmentOccurredOn,
                    supplyAmountKrw = req.correctedSupplyKrw - req.originalSupplyKrw,
                    vatAmountKrw = req.correctedVatKrw - req.originalVatKrw,
                ),
            )
            VatAmendmentGround.ART70_4_POST_LOCAL_LC -> listOf(
                VatAmendmentLinePreview(
                    writeDate = req.originalSupplyDate,
                    supplyAmountKrw = -req.originalSupplyKrw,
                    vatAmountKrw = -req.originalVatKrw,
                    zeroRated = false,
                ),
                VatAmendmentLinePreview(
                    writeDate = req.originalSupplyDate,
                    supplyAmountKrw = req.originalSupplyKrw,
                    vatAmountKrw = 0L,
                    zeroRated = true,
                ),
            )
            VatAmendmentGround.ART70_5_MATERIAL_ERROR,
            VatAmendmentGround.ART70_6_NON_ERROR_CORRECTION,
            VatAmendmentGround.ART70_9_TAX_RATE_ERROR,
            -> listOf(
                VatAmendmentLinePreview(
                    writeDate = req.originalSupplyDate,
                    supplyAmountKrw = -req.originalSupplyKrw,
                    vatAmountKrw = -req.originalVatKrw,
                ),
                VatAmendmentLinePreview(
                    writeDate = req.originalSupplyDate,
                    supplyAmountKrw = req.correctedSupplyKrw,
                    vatAmountKrw = req.correctedVatKrw,
                ),
            )
            VatAmendmentGround.ART70_7_DUPLICATE_ISSUANCE,
            VatAmendmentGround.ART70_8_NON_TAXABLE_ISSUED,
            -> listOf(
                VatAmendmentLinePreview(
                    writeDate = req.originalSupplyDate,
                    supplyAmountKrw = -req.originalSupplyKrw,
                    vatAmountKrw = -req.originalVatKrw,
                ),
            )
        }

        require(lines.size == req.ground.requiredInvoiceCount)
        return VatAmendmentEvaluation(
            ground = req.ground,
            ntsModifyCode = req.ground.ntsModifyCode,
            stagedLines = lines,
            orgNtsConfirmNum = req.orgNtsConfirmNum,
        )
    }

    /** Generates a licensed tax accountant (`세무사`) review packet when backdated amendment is blocked. */
    fun buildTaxAccountantReviewPacket(req: VatAmendmentRequest): TaxAccountantReviewPacket {
        val baseDelta = req.correctedSupplyKrw - req.originalSupplyKrw
        val vatDelta = req.correctedVatKrw - req.originalVatKrw
        val filingKind = if (vatDelta >= 0L) "수정신고" else "경정청구"
        return TaxAccountantReviewPacket(
            filingKind = filingKind,
            originalSupplyDate = req.originalSupplyDate,
            vatBaseDeltaKrw = baseDelta,
            vatTaxDeltaKrw = vatDelta,
            requiresCfo5d2fa = true,
            statuteRef = "국세기본법 제45조·제45조의2 / 부가가치세법 시행령 제70조제1항",
        )
    }
}

data class BoardApprovalS398(
    val totalDirectors: Int,
    val approvingDirectorIds: Set<String>,
    val interestedDirectorIds: Set<String>,
    val resolutionEventId: UUID,
)

data class JournalEntryRequest(
    val bundleId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val actor: ActorRef,
    val occurredOn: LocalDate,
    val attributedPeriod: PeriodId,
    val bookId: String = "STATUTORY",
    val recordType: String = "gl.journal_entry",
    val compartmentId: String = "FINANCE",
    val legs: List<LedgerLegInput>,
    val payload: Map<String, Any?> = emptyMap(),
    val isRelatedPartySelfDealing: Boolean = false,
    val boardApprovalS398: BoardApprovalS398? = null,
    val reversesClosedPeriod: PeriodId? = null,
    val reversesClosedEventId: UUID? = null,
    val memo: String? = null,
    val nowUtc: Instant = Instant.now(),
)

data class ThreeWayMatchInput(
    val poUnitPriceKrw: Long,
    val poQty: Long,
    val receiptQty: Long,
    val invoiceUnitPriceKrw: Long,
    val invoiceQty: Long,
)

data class ThreeWayMatchResult(
    val matched: Boolean,
    val priceVarianceBps: Long,
    val qtyVarianceBps: Long,
    val allowedPriceToleranceBps: Long,
    val allowedQtyToleranceBps: Long,
)

data class ApVoucherRequest(
    val bundleId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val actor: ActorRef,
    val occurredOn: LocalDate,
    val attributedPeriod: PeriodId,
    val counterpartyId: String,
    val contractId: String,
    val supplyAmountKrw: Long,
    val taxKind: String = "TAXABLE_10", // TAXABLE_10 | EXEMPT | ZERO_RATED_EXPORT
    val zeroRateDocRef: String? = null,
    val expenseAccountId: String = KoreanAccounts.INVENTORY,
    val threeWayMatch: ThreeWayMatchInput,
    val subcontract: SubcontractComplianceInput = SubcontractComplianceInput(isSubcontract = false),
    val makerPersonTokenId: String? = null,
    val makerPrincipalKeyId: String? = null,
    val compartmentId: String = "FINANCE",
    val rollingWindowDays: Int = 30,
    val nowUtc: Instant = Instant.now(),
)

data class ApVoucherResult(
    val eventId: UUID,
    val t3ActId: UUID,
    val invoiceId: UUID,
    val apLegId: UUID,
    val supplyAmountKrw: Long,
    val vatAmountKrw: Long,
    val totalPayableKrw: Long,
    val violationFlags: List<String>,
)

data class ArSalesInvoiceRequest(
    val bundleId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val actor: ActorRef,
    val occurredOn: LocalDate,
    val attributedPeriod: PeriodId,
    val counterpartyId: String,
    val supplyAmountKrw: Long,
    val estimatedCostKrw: Long? = null,
    val taxKind: String = "TAXABLE_10",
    val zeroRateDocRef: String? = null,
    val issueDate: LocalDate = occurredOn,
    val compartmentId: String = "FINANCE",
    val phase1DraftOnlyTaxInvoice: Boolean = true,
    val requestLivePopbillIssuance: Boolean = false,
    val nowUtc: Instant = Instant.now(),
)

data class TaxInvoiceDraftArtifact(
    val format: String = "TAX_INVOICE_DRAFT_XML",
    val portalStagingChannel: String = "TAX_INVOICE_DRAFT_XML",
    val xmlContent: String,
    val sha256: String,
    val portalStagingBatchKey: String,
)

data class ArSalesInvoiceResult(
    val eventId: UUID,
    val t3ActId: UUID,
    val invoiceId: UUID,
    val arLegId: UUID,
    val outboxId: UUID,
    val supplyAmountKrw: Long,
    val vatAmountKrw: Long,
    val totalReceivableKrw: Long,
    val ntsHandoffMode: String,
    val outboxChannel: String,
    val draftArtifact: TaxInvoiceDraftArtifact?,
)

data class SettlementAllocationTarget(
    val settledLegPeriod: PeriodId,
    val settledLegId: UUID,
    val allocateTxnAmount: Long,
    val allocateFunctionalAmount: Long,
    val realizedFxGainLossMinor: Long = 0L,
)

data class CashApplicationResult(
    val eventId: UUID,
    val t3ActId: UUID,
    val cashLegId: UUID,
    val allocationIds: List<UUID>,
)

data class QuarterlyVatReturnPack(
    val entityId: String,
    val vatQuarter: String,
    val filingDueDate: LocalDate,
    val salesTaxableSupplyKrw: Long,
    val salesTaxableVatKrw: Long,
    val salesZeroRatedSupplyKrw: Long,
    val purchaseInputSupplyKrw: Long,
    val purchaseInputVatKrw: Long,
    val netVatPayableKrw: Long,
    val ledgerOutputVatKrw: Long,
    val ledgerInputVatKrw: Long,
    val ledgerTieOutDriftKrw: Long,
    val unsignedReturnJson: String,
    val unsignedReturnSha256: String,
)

/**
 * BT-05 / ACC-003 Runtime Off-Switch Guard (`DISABLED_VERIFIED`) for fixed-asset (`20xx`) and
 * depreciation (`8180`) postings in Layer 1. Fails closed with `ERR_DISABLED_VERIFIED_BRANCH`
 * whenever `FA-01` is not actively entitled (`LIVE`, `eval_passed = TRUE`, writable `eval_rung`).
 */
object Layer1FixedAssetOffSwitchGuard {
    const val BRANCH_FIXED_ASSETS: String = "fixed_assets_ledger_and_depreciation_20xx_8180"

    private val WRITABLE_EVAL_RUNGS: Set<String> = setOf("RUNG_2_DRAFT", "RUNG_3_AUTO_STATUTORY")

    fun isFixedAssetOrDepreciationAccount(accountOrBinId: String): Boolean {
        val acct = CanonicalJson.normalizeNfc(accountOrBinId).trim().uppercase()
        return acct.startsWith("20") || acct.startsWith("8180")
    }

    fun touchesFixedAssetBranch(
        recordType: String,
        legs: List<LedgerLegInput> = emptyList(),
        payload: Map<String, Any?> = emptyMap(),
    ): Boolean {
        val rtLow = CanonicalJson.normalizeNfc(recordType).trim().lowercase()
        val explicitBranch = payload["disabled_verified_branch"]?.toString()
            ?.let { CanonicalJson.normalizeNfc(it).trim() }
        val payloadModule = payload["module_id"]?.toString()
            ?.let { CanonicalJson.normalizeNfc(it).trim().uppercase() }

        if (explicitBranch == BRANCH_FIXED_ASSETS ||
            payloadModule == Layer1AccountingModule.MOD_FA01_FIXED_ASSETS ||
            rtLow == BRANCH_FIXED_ASSETS ||
            rtLow.contains("fixed_asset") ||
            rtLow.contains("depreciation")
        ) {
            return true
        }
        if (legs.any { isFixedAssetOrDepreciationAccount(it.accountOrBinId) }) {
            return true
        }
        val singlePayloadAcct = payload["account_or_bin_id"]?.toString()
        if (singlePayloadAcct != null && isFixedAssetOrDepreciationAccount(singlePayloadAcct)) {
            return true
        }
        return when (val codes = payload["account_codes"]) {
            is Collection<*> -> codes.any { it?.toString()?.let(::isFixedAssetOrDepreciationAccount) == true }
            is Array<*> -> codes.any { it?.toString()?.let(::isFixedAssetOrDepreciationAccount) == true }
            is String -> isFixedAssetOrDepreciationAccount(codes)
            else -> false
        }
    }

    /**
     * Verifies `FA-01` is actively entitled (`LIVE`, `eval_passed = TRUE`, writable `eval_rung`).
     * When `lockRowInTx = true` (required inside `WriteGate.submit` pre-commit hooks), acquires a
     * PostgreSQL `FOR SHARE` row lock on the active `FA-01` row through commit, blocking both
     * authorized `WriteGate.withEntityChainTx` revocations and any out-of-band `UPDATE` until commit.
     */
    fun assertFixedAssetsEntitledLive(
        conn: Connection,
        entityId: EntityId,
        lockRowInTx: Boolean = false,
    ) {
        if (lockRowInTx && conn.autoCommit) {
            throw Layer0Error(
                "ERR_DISABLED_VERIFIED_BRANCH",
                "In-transaction fixed-asset entitlement lock requires an active transaction (autoCommit=false)",
            )
        }
        val lockClause = if (lockRowInTx) " FOR SHARE" else ""
        val sql = """
            SELECT activation_state, eval_passed, eval_rung
            FROM public.entitlement_module
            WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1$lockClause
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, Layer1AccountingModule.MOD_FA01_FIXED_ASSETS)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throwDisabledRefusal(entityId, "not provisioned")
                }
                verifyEntitlementValues(
                    entityId = entityId,
                    activationState = rs.getString("activation_state"),
                    evalPassed = rs.getBoolean("eval_passed"),
                    evalRung = rs.getString("eval_rung"),
                )
            }
        }
    }

    /**
     * In-transaction `FA-01` verification for `WriteGate.submitWithTx` pre-commit hooks.
     * Serializes with `WriteGate.withEntityChainTx` (`appendEntitlementModuleVersion`) via the
     * shared `t3.entity_chain_head FOR UPDATE` lock held across the entire commit transaction.
     */
    fun assertFixedAssetsEntitledLive(exec: ModuleTxExecutor, entityId: EntityId) {
        val row = exec.queryReadOnly(
            sql = """
                SELECT activation_state, eval_passed, eval_rung
                FROM public.entitlement_module
                WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, Layer1AccountingModule.MOD_FA01_FIXED_ASSETS)
            },
            mapper = { rs ->
                if (!rs.next()) {
                    null
                } else {
                    Triple(
                        rs.getString("activation_state"),
                        rs.getBoolean("eval_passed"),
                        rs.getString("eval_rung"),
                    )
                }
            },
        ) ?: throwDisabledRefusal(entityId, "not provisioned")

        verifyEntitlementValues(entityId, row.first, row.second, row.third)
    }

    private fun verifyEntitlementValues(
        entityId: EntityId,
        activationState: String?,
        evalPassed: Boolean,
        evalRung: String?,
    ) {
        if (activationState != "LIVE" || !evalPassed || evalRung !in WRITABLE_EVAL_RUNGS) {
            throwDisabledRefusal(
                entityId,
                "state=$activationState eval_passed=$evalPassed eval_rung=$evalRung",
            )
        }
    }

    private fun throwDisabledRefusal(entityId: EntityId, detail: String): Nothing {
        throw Layer0Error(
            "ERR_DISABLED_VERIFIED_BRANCH",
            "Feature/branch '$BRANCH_FIXED_ASSETS' is visibly switched off (DISABLED_VERIFIED) for entity '${entityId.value}' (${Layer1AccountingModule.MOD_FA01_FIXED_ASSETS} $detail); 0 DB writes and 0 model calls permitted",
        )
    }
}

class KoreanAccountingCoreService(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate,
    private val phase1DraftOnlyTaxInvoice: Boolean = true,
) {
    init {
        if (!phase1DraftOnlyTaxInvoice) {
            throw Layer0Error(
                "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
                "WR-01 Phase 1 locks KoreanAccountingCoreService to draft-only tax invoices in Room 1",
            )
        }
    }
    /**
     * TX-01 Period state transitions (`OPEN -> CLOSING -> CLOSED_CORRECTION_WINDOW -> FILED_LOCKED`).
     * Enforces strictly forward monotonic transitions, CFO 5D 2FA, exact ₩0 TB conservation, and
     * zero uncleared provisional inventory clearing bin atomically inside `WriteGate.submit`.
     */
    fun transitionPeriodState(
        entityId: EntityId,
        bookId: String,
        period: PeriodId,
        targetState: String,
        actor: ActorRef,
        nowUtc: Instant = Instant.now(),
    ): UUID {
        val validStates = setOf("OPEN", "CLOSING", "CLOSED_CORRECTION_WINDOW", "FILED_LOCKED")
        if (targetState !in validStates) {
            throw Layer0Error("ERR_INVALID_PERIOD_STATE", "Unknown period state '$targetState'")
        }
        val ym = YearMonth.parse(period.value.take(7))
        val startOn = ym.atDay(1)
        val endOn = ym.atEndOfMonth()

        return writeGate.withEntityChainTx(entityId, requestedNowUtc = nowUtc) { tx ->
            tx.verifyActiveActor(actor)
            tx.assertPeriodProvisioned(period)

            val stateOrder = mapOf(
                "OPEN" to 0,
                "CLOSING" to 1,
                "CLOSED" to 2,
                "CLOSED_CORRECTION_WINDOW" to 2,
                "FILED_LOCKED" to 3,
            )
            val targetOrder = stateOrder[targetState]
                ?: throw Layer0Error("ERR_INVALID_PERIOD_STATE", "Unknown period state '$targetState'")
            if (actor.actorKind != ActorKind.HUMAN) {
                throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "Agents cannot transition accounting period states")
            }
            if (targetState in setOf("CLOSED", "CLOSED_CORRECTION_WINDOW", "FILED_LOCKED") && !actor.hw2faVerified) {
                throw Layer0Error("ERR_HW_2FA_REQUIRED", "Transitioning period '${period.value}' to $targetState requires CFO 5D hw2fa")
            }

            val currentState = tx.queryReadOnly(
                sql = """
                    SELECT state FROM public.period
                    WHERE entity_id = ? AND book_id = ? AND period_id = ? AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                """.trimIndent(),
                binder = { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, bookId)
                    ps.setString(3, period.value)
                },
                mapper = { rs -> if (rs.next()) rs.getString(1) else "OPEN" },
            )
            if (currentState == "FILED_LOCKED") {
                throw Layer0Error("ERR_PERIOD_FILED_LOCKED", "Period '${period.value}' ($bookId) is permanently FILED_LOCKED")
            }
            if (Layer1PeriodLockGuard.isClosedState(currentState) && targetState in setOf("OPEN", "CLOSING")) {
                throw Layer0Error(
                    "ERR_INVALID_PERIOD_TRANSITION",
                    "WR-01 zero-exception closed-month lock forbids reopening closed period '${period.value}' ($bookId, state=$currentState) to '$targetState'",
                )
            }
            val currentOrder = stateOrder[currentState] ?: 0
            if (targetOrder <= currentOrder) {
                throw Layer0Error(
                    "ERR_INVALID_PERIOD_TRANSITION",
                    "Period '${period.value}' ($bookId) cannot transition backward/no-op from $currentState to $targetState",
                )
            }

            if (bookId == "STATUTORY" && targetState in setOf("CLOSING", "CLOSED_CORRECTION_WINDOW", "FILED_LOCKED")) {
                val tbDrift = tx.queryReadOnly(
                    sql = """
                        SELECT COALESCE(SUM(functional_amount), 0)
                        FROM public.ledger_leg
                        WHERE entity_id = ? AND book_id = ? AND attributed_period = ? AND resource_class = 'CURRENCY'
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setString(2, bookId)
                        ps.setString(3, period.value)
                    },
                    mapper = { rs -> rs.next(); rs.getLong(1) },
                )
                if (tbDrift != 0L) {
                    throw Layer0Error("ERR_NON_ZERO_SUM_UNIT_LEGS", "Cannot close period '${period.value}' with TB drift $tbDrift")
                }
                if (targetState in setOf("CLOSED_CORRECTION_WINDOW", "FILED_LOCKED")) {
                    val clearingNet = tx.queryReadOnly(
                        sql = """
                            SELECT COALESCE(SUM(txn_balance), 0)
                            FROM public.balance_current
                            WHERE entity_id = ? AND book_id = 'PHYSICAL' AND resource_class = 'INVENTORY_LOT'
                              AND account_or_bin_id = ?
                        """.trimIndent(),
                        binder = { ps ->
                            ps.setString(1, entityId.value)
                            ps.setString(2, KoreanAccounts.PHYSICAL_VIRTUAL_CLEARING_BIN)
                        },
                        mapper = { rs -> rs.next(); rs.getLong(1) },
                    )
                    if (clearingNet != 0L) {
                        throw Layer0Error(
                            "ERR_UNRESOLVED_NEGATIVE_STOCK_BEFORE_CLOSE",
                            "Cannot lock period '${period.value}' while provisional clearing bin '${KoreanAccounts.PHYSICAL_VIRTUAL_CLEARING_BIN}' has unresolved balance $clearingNet",
                        )
                    }
                }
            }

            tx.transitionPeriodRow(
                bookId = bookId,
                period = period,
                startOn = startOn,
                endOn = endOn,
                targetState = targetState,
                actor = actor,
                packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                compartmentId = "FINANCE",
            )
        }
    }

    /**
     * TX-01 General Journal Posting enforcing zero-exception closed-month locks (WR-01),
     * next-open-period reversing/adjusting entries (`역분개`) referencing closed entries,
     * `상법 §398` related-party `>=2/3` board quorum + recusal, and exact `₩0` double-entry conservation.
     */
    fun postJournalEntry(req: JournalEntryRequest): Pair<UUID, UUID> {
        val rtLow = req.recordType.trim().lowercase()
        val explicitDisabledBranch = req.payload["disabled_verified_branch"]?.toString()?.trim()
        val consolidationEntities = (req.payload["consolidation_entity_ids"] as? Collection<*>)
            ?.mapNotNull { it?.toString()?.trim()?.takeIf { s -> s.isNotEmpty() } }
            ?.distinct()
            ?: emptyList()
        if (rtLow.contains("consolidation") ||
            rtLow.contains("multi_entity_rollup") ||
            explicitDisabledBranch == "multi_entity_rollup_consolidation" ||
            consolidationEntities.size > 1
        ) {
            throw Layer0Error(
                "ERR_DISABLED_VERIFIED_BRANCH",
                "Feature/branch 'multi_entity_rollup_consolidation' is visibly switched off (DISABLED_VERIFIED); 0 DB writes permitted",
            )
        }
        val touchesFixedAssets = Layer1FixedAssetOffSwitchGuard.touchesFixedAssetBranch(
            recordType = req.recordType,
            legs = req.legs,
            payload = req.payload,
        )
        if (touchesFixedAssets) {
            writerPool.connection.use { conn ->
                conn.autoCommit = true
                Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(conn, req.entityId)
            }
        }
        if (req.actor.actorKind == ActorKind.AGENT) {
            throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "Agents cannot directly commit GL journal entries")
        }
        if ((req.reversesClosedPeriod == null) != (req.reversesClosedEventId == null)) {
            throw Layer0Error(
                "ERR_INVALID_ADJUSTMENT_REF",
                "reversesClosedPeriod and reversesClosedEventId must either both be set or both be null",
            )
        }
        if (req.isRelatedPartySelfDealing) {
            verifyCommAct398Quorum(req.boardApprovalS398)
        }

        val hintState = writerPool.connection.use { conn ->
            conn.autoCommit = true
            Layer1PeriodLockGuard.lookupPeriodState(conn, req.entityId, req.bookId, req.attributedPeriod)
        }
        val effectivePayload = req.payload.toMutableMap().apply {
            put("period_state_hint", hintState)
            if (req.isRelatedPartySelfDealing) {
                put("comm_act_398_resolution_id", req.boardApprovalS398!!.resolutionEventId.toString())
            }
            if (req.reversesClosedPeriod != null && req.reversesClosedEventId != null) {
                put("reverses_closed_period", req.reversesClosedPeriod.value)
                put("reverses_closed_event_id", req.reversesClosedEventId.toString())
                put("adjustment_mode", "NEXT_OPEN_PERIOD_REVERSAL_OR_ADJUSTMENT")
            }
        }
        val uiLane = if (req.isRelatedPartySelfDealing || req.actor.hw2faVerified || req.reversesClosedEventId != null) "5D" else "5C"
        val res = writeGate.submit(
            SubmitBundle(
                bundleId = req.bundleId,
                entityId = req.entityId,
                actor = req.actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = req.recordType,
                recordId = req.bundleId,
                occurredOn = req.occurredOn,
                attributedPeriod = req.attributedPeriod,
                bookId = req.bookId,
                compartmentId = req.compartmentId,
                status = if (req.reversesClosedEventId != null && req.payload["is_reversal"] == true) "REVERSED" else "COMMITTED",
                targetRef = req.reversesClosedEventId,
                uiLaneLabel = uiLane,
                payload = effectivePayload,
                freeTextSlots = req.memo?.let { mapOf("memo" to it) } ?: emptyMap(),
                legs = req.legs,
                nowUtc = req.nowUtc,
            ),
        ) { conn, _ ->
            if (touchesFixedAssets) {
                Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(conn, req.entityId, lockRowInTx = true)
            }
            Layer1PeriodLockGuard.assertPeriodWritableInTx(
                conn = conn,
                entityId = req.entityId,
                bookId = req.bookId,
                period = req.attributedPeriod,
                actor = req.actor,
                allowClosing = (req.reversesClosedPeriod == null),
            )
            if (req.reversesClosedPeriod != null && req.reversesClosedEventId != null) {
                Layer1PeriodLockGuard.assertClosedPeriodReferenceInTx(
                    conn = conn,
                    entityId = req.entityId,
                    bookId = req.bookId,
                    openPeriod = req.attributedPeriod,
                    closedPeriod = req.reversesClosedPeriod,
                    referencedEventId = req.reversesClosedEventId,
                )
            }
        }
        return res.eventId!! to res.t3ActId
    }

    /**
     * 상법 §398: self-dealing / related-party transactions require >= 2/3 of total directors (`재적이사 3분의 2 이상`)
     * AND interested directors MUST be recused (`ERR_RECUSAL_REQUIRED`).
     */
    fun verifyCommAct398Quorum(approval: BoardApprovalS398?) {
        if (approval == null) {
            throw Layer0Error(
                "ERR_COMM_ACT_398_BOARD_APPROVAL_REQUIRED",
                "Commercial Act Art. 398 requires prior board resolution (>= 2/3 of total directors)",
            )
        }
        if (approval.totalDirectors <= 0) {
            throw Layer0Error("ERR_COMM_ACT_398_BOARD_APPROVAL_REQUIRED", "Total director count must be > 0")
        }
        val cleanApproving = approval.approvingDirectorIds.map { it.trim() }.toSet()
        val cleanInterested = approval.interestedDirectorIds.map { it.trim() }.toSet()
        if (cleanApproving.any { it.isEmpty() } || cleanInterested.any { it.isEmpty() } ||
            cleanApproving.size != approval.approvingDirectorIds.size ||
            cleanInterested.size != approval.interestedDirectorIds.size
        ) {
            throw Layer0Error("ERR_COMM_ACT_398_BOARD_APPROVAL_REQUIRED", "Director IDs must be non-blank and unique")
        }
        val conflict = cleanApproving.intersect(cleanInterested)
        if (conflict.isNotEmpty()) {
            throw Layer0Error(
                "ERR_RECUSAL_REQUIRED",
                "Commercial Act Art. 398 forbids interested directors from voting: $conflict",
            )
        }
        if (cleanApproving.size + cleanInterested.size > approval.totalDirectors) {
            throw Layer0Error(
                "ERR_COMM_ACT_398_BOARD_APPROVAL_REQUIRED",
                "Director vote count (${cleanApproving.size} + ${cleanInterested.size}) exceeds totalDirectors (${approval.totalDirectors})",
            )
        }
        val lhs = cleanApproving.size.toLong() * KoreanStatutoryConstants.COMM_ACT_398_QUORUM_DENOMINATOR
        val rhs = approval.totalDirectors.toLong() * KoreanStatutoryConstants.COMM_ACT_398_QUORUM_NUMERATOR
        if (lhs < rhs) {
            throw Layer0Error(
                "ERR_COMM_ACT_398_BOARD_APPROVAL_REQUIRED",
                "Commercial Act Art. 398 quorum unmet: ${cleanApproving.size}/${approval.totalDirectors} < 2/3",
            )
        }
    }

    /**
     * FN-01 3-Way Match (PO vs. Goods Receipt vs. Tax Invoice) strictly using entity-configured D3 tolerances
     * with exact BigInteger cross-multiplication (zero truncation bypass at 0 bps tolerance).
     */
    fun verifyThreeWayMatch(conn: Connection, entityId: EntityId, input: ThreeWayMatchInput): ThreeWayMatchResult {
        if (input.poUnitPriceKrw <= 0L || input.poQty <= 0L ||
            input.invoiceUnitPriceKrw <= 0L || input.invoiceQty <= 0L || input.receiptQty <= 0L
        ) {
            throw Layer0Error(
                "ERR_INVALID_THREE_WAY_INPUT",
                "PO/receipt/invoice unit price and quantities must all be > 0",
            )
        }
        val priceTolBps = Layer1PolicyStore.requireLongParam(
            conn, entityId, CommercialParamKey.AP_PRICE_VARIANCE_TOLERANCE_BPS, "bps",
        )
        val qtyTolBps = Layer1PolicyStore.requireLongParam(
            conn, entityId, CommercialParamKey.AP_QTY_VARIANCE_TOLERANCE_BPS, "bps",
        )

        val priceDiff = abs(input.invoiceUnitPriceKrw - input.poUnitPriceKrw)
        val qtyInvVsRecDiff = abs(input.invoiceQty - input.receiptQty)
        val qtyRecVsPoDiff = abs(input.receiptQty - input.poQty)

        val tenK = BigInteger.valueOf(10_000L)
        val priceWithinTol = BigInteger.valueOf(priceDiff).multiply(tenK) <=
            BigInteger.valueOf(input.poUnitPriceKrw).multiply(BigInteger.valueOf(priceTolBps))
        val invRecWithinTol = BigInteger.valueOf(qtyInvVsRecDiff).multiply(tenK) <=
            BigInteger.valueOf(input.receiptQty).multiply(BigInteger.valueOf(qtyTolBps))
        val recPoWithinTol = BigInteger.valueOf(qtyRecVsPoDiff).multiply(tenK) <=
            BigInteger.valueOf(input.poQty).multiply(BigInteger.valueOf(qtyTolBps))

        val priceVarBps = ExactMath.divCeilPositive(BigInteger.valueOf(priceDiff).multiply(tenK), BigInteger.valueOf(input.poUnitPriceKrw))
        val qtyInvRecBps = ExactMath.divCeilPositive(BigInteger.valueOf(qtyInvVsRecDiff).multiply(tenK), BigInteger.valueOf(input.receiptQty))
        val qtyRecPoBps = ExactMath.divCeilPositive(BigInteger.valueOf(qtyRecVsPoDiff).multiply(tenK), BigInteger.valueOf(input.poQty))

        val matched = priceWithinTol && invRecWithinTol && recPoWithinTol
        return ThreeWayMatchResult(
            matched = matched,
            priceVarianceBps = priceVarBps,
            qtyVarianceBps = maxOf(qtyInvRecBps, qtyRecPoBps),
            allowedPriceToleranceBps = priceTolBps,
            allowedQtyToleranceBps = qtyTolBps,
        )
    }

    /**
     * FN-01 AP Voucher posting: enforces atomic period lock, D3 3-way match tolerances + supply line check,
     * Subcontracting Act & Act No. 21340, FB-1.3 deterministic `전결` & rolling 24h-30d splitting guard, and ₩0 conservation.
     */
    fun postApVoucher(req: ApVoucherRequest): ApVoucherResult {
        val touchesFixedAssets = Layer1FixedAssetOffSwitchGuard.isFixedAssetOrDepreciationAccount(req.expenseAccountId)
        if (touchesFixedAssets) {
            writerPool.connection.use { conn ->
                conn.autoCommit = true
                Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(conn, req.entityId)
            }
        }
        if (req.supplyAmountKrw <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "AP supply amount must be > 0 KRW")
        }
        val expectedSupply = BigInteger.valueOf(req.threeWayMatch.invoiceUnitPriceKrw)
            .multiply(BigInteger.valueOf(req.threeWayMatch.invoiceQty))
        if (expectedSupply != BigInteger.valueOf(req.supplyAmountKrw)) {
            throw Layer0Error(
                "ERR_THREE_WAY_MATCH_VARIANCE_EXCEEDED",
                "Invoice unitPrice * qty ($expectedSupply) != supplyAmountKrw (${req.supplyAmountKrw})",
            )
        }

        val subResult = SubcontractAct21340Guard.evaluate(req.subcontract)
        val vatKrw = when (req.taxKind) {
            "TAXABLE_10" -> ExactMath.applyBpsTruncWon(req.supplyAmountKrw, KoreanStatutoryConstants.VAT_STANDARD_RATE_BPS)
            "EXEMPT" -> 0L
            "ZERO_RATED_EXPORT" -> {
                if (req.zeroRateDocRef.isNullOrBlank()) {
                    throw Layer0Error("ERR_ZERO_RATE_DOC_REQUIRED", "Zero-rated AP requires supporting zero_rate_doc_ref")
                }
                0L
            }
            else -> throw Layer0Error("ERR_INVALID_TAX_KIND", "Unknown tax_kind '${req.taxKind}'")
        }
        val totalPayable = req.supplyAmountKrw + vatKrw

        val legs = buildList {
            add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = req.expenseAccountId,
                    amount = MinorAmount(req.supplyAmountKrw, "KRW", 0),
                    partyId = req.counterpartyId,
                    orderOrProjectId = req.contractId,
                ),
            )
            if (vatKrw > 0L) {
                add(
                    LedgerLegInput(
                        compartmentId = req.compartmentId,
                        accountOrBinId = KoreanAccounts.VAT_INPUT,
                        amount = MinorAmount(vatKrw, "KRW", 0),
                        partyId = req.counterpartyId,
                        orderOrProjectId = req.contractId,
                    ),
                )
            }
            add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.AP_TRADE,
                    amount = MinorAmount(-totalPayable, "KRW", 0),
                    partyId = req.counterpartyId,
                    orderOrProjectId = req.contractId,
                ),
            )
        }

        val generatedInvoiceId = UUID.randomUUID()
        var apLegId: UUID? = null
        var persistedInvoiceId: UUID? = null
        val res = writeGate.submit(
            SubmitBundle(
                bundleId = req.bundleId,
                entityId = req.entityId,
                actor = req.actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_FN01_AP,
                recordType = "fin.ap_voucher",
                recordId = req.bundleId,
                occurredOn = req.occurredOn,
                attributedPeriod = req.attributedPeriod,
                compartmentId = req.compartmentId,
                uiLaneLabel = "5C",
                status = if (subResult.violationFlags.isNotEmpty()) "COMMIT_WITH_VIOLATION" else "POSTED",
                violationFlags = subResult.violationFlags,
                payload = mapOf(
                    "counterparty_id" to req.counterpartyId,
                    "contract_id" to req.contractId,
                    "tax_kind" to req.taxKind,
                    "supply_krw" to req.supplyAmountKrw,
                    "vat_krw" to vatKrw,
                    "total_payable_krw" to totalPayable,
                ),
                legs = legs,
                nowUtc = req.nowUtc,
            ),
        ) { conn, eventId ->
            if (touchesFixedAssets) {
                Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(conn, req.entityId, lockRowInTx = true)
            }
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, req.entityId, "STATUTORY", req.attributedPeriod, req.actor)
            val match = verifyThreeWayMatch(conn, req.entityId, req.threeWayMatch)
            if (!match.matched) {
                throw Layer0Error(
                    "ERR_THREE_WAY_MATCH_VARIANCE_EXCEEDED",
                    "3-way variance exceeded tolerance (price=${match.priceVarianceBps}/${match.allowedPriceToleranceBps}bps, qty=${match.qtyVarianceBps}/${match.allowedQtyToleranceBps}bps)",
                )
            }
            val recordedAtUtc = Layer1PeriodLockGuard.lookupEventRecordedAt(conn, req.entityId, req.attributedPeriod, eventId)
            JeongyeolAndSplittingGuard.assertAuthorityAndNoSplitting(
                conn = conn,
                req = JeongyeolCheckRequest(
                    entityId = req.entityId,
                    actor = req.actor,
                    packId = Layer1AccountingModule.PACK_ID_FINANCE,
                    recordType = "fin.ap_voucher",
                    amount = MinorAmount(totalPayable, "KRW", 0),
                    functionalKrwAmount = totalPayable,
                    counterpartyId = req.counterpartyId,
                    contractId = req.contractId,
                    makerPersonTokenId = req.makerPersonTokenId,
                    makerPrincipalKeyId = req.makerPrincipalKeyId,
                    rollingWindowDays = req.rollingWindowDays,
                    nowUtc = recordedAtUtc,
                ),
            )
            val actId = lookupAuthorityActId(conn, req.entityId, req.attributedPeriod, eventId)
            JeongyeolAndSplittingGuard.recordCounterpartyContractSpendInTx(
                conn = conn,
                entityId = req.entityId,
                counterpartyId = req.counterpartyId,
                contractId = req.contractId,
                recordType = "fin.ap_voucher",
                functionalKrwAmount = totalPayable,
                recordedAtUtc = recordedAtUtc,
                eventId = eventId,
                stagedProposalId = null,
                actorSeatId = req.actor.seatId,
                authorityActId = actId,
            )
            conn.prepareStatement(
                """
                INSERT INTO l1_acct.vat_invoice_registry
                    (invoice_id, entity_id, attributed_period, vat_quarter, direction, tax_kind,
                     counterparty_id, write_date, supply_amount_krw, vat_amount_krw, zero_rate_doc_ref,
                     nts_state, event_id, authority_act_id)
                VALUES (?,?,?,?,'PURCHASE_INPUT',?,?,?,?,?,?,'TRANSMITTED_NTS',?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, generatedInvoiceId)
                ps.setString(2, req.entityId.value)
                ps.setString(3, req.attributedPeriod.value)
                ps.setString(4, KoreanHolidayCalendar.vatQuarterLabel(req.occurredOn))
                ps.setString(5, req.taxKind)
                ps.setString(6, req.counterpartyId)
                ps.setObject(7, req.occurredOn)
                ps.setLong(8, req.supplyAmountKrw)
                ps.setLong(9, vatKrw)
                ps.setString(10, req.zeroRateDocRef)
                ps.setObject(11, eventId)
                ps.setObject(12, actId)
                ps.executeUpdate()
            }
            persistedInvoiceId = generatedInvoiceId
            apLegId = lookupLegIdForAccount(conn, req.entityId, req.attributedPeriod, eventId, KoreanAccounts.AP_TRADE)
        }

        val eventId = res.eventId!!
        val finalApLegId = apLegId ?: writerPool.connection.use { c ->
            c.autoCommit = true
            lookupLegIdForAccount(c, req.entityId, req.attributedPeriod, eventId, KoreanAccounts.AP_TRADE)
        }
        val finalInvoiceId = persistedInvoiceId ?: lookupVatInvoiceIdByEvent(req.entityId, eventId)
        return ApVoucherResult(
            eventId = eventId,
            t3ActId = res.t3ActId,
            invoiceId = finalInvoiceId,
            apLegId = finalApLegId,
            supplyAmountKrw = req.supplyAmountKrw,
            vatAmountKrw = vatKrw,
            totalPayableKrw = totalPayable,
            violationFlags = subResult.violationFlags,
        )
    }

    /**
     * FN-01 Monthly Consolidated AP (`월합` 세금계산서 정산): consolidates multiple delivery/GRN records
     * into one month-end AP voucher linked atomically via `public.record_link`, enforcing atomic period lock
     * and FB-1.3 `전결` & rolling 24h-30d splitting limits.
     */
    fun postMonthlyConsolidatedAp(
        entityId: EntityId,
        actor: ActorRef,
        consolidationDate: LocalDate,
        attributedPeriod: PeriodId,
        counterpartyId: String,
        contractId: String,
        deliveryRecordIds: List<UUID>,
        consolidatedSupplyKrw: Long,
        expenseAccountId: String = KoreanAccounts.INVENTORY,
        makerPersonTokenId: String? = null,
        makerPrincipalKeyId: String? = null,
        compartmentId: String = "FINANCE",
        bundleId: UUID = UUID.randomUUID(),
        nowUtc: Instant = Instant.now(),
    ): ApVoucherResult {
        val touchesFixedAssets = Layer1FixedAssetOffSwitchGuard.isFixedAssetOrDepreciationAccount(expenseAccountId)
        if (touchesFixedAssets) {
            writerPool.connection.use { conn ->
                conn.autoCommit = true
                Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(conn, entityId)
            }
        }
        if (deliveryRecordIds.isEmpty() || consolidatedSupplyKrw <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Monthly consolidation requires >= 1 delivery record and positive supply KRW")
        }
        val vatKrw = ExactMath.applyBpsTruncWon(consolidatedSupplyKrw, KoreanStatutoryConstants.VAT_STANDARD_RATE_BPS)
        val totalPayable = consolidatedSupplyKrw + vatKrw
        val generatedInvoiceId = UUID.randomUUID()
        val consolidatedRecordId = bundleId
        var apLegId: UUID? = null
        var persistedInvoiceId: UUID? = null

        val res = writeGate.submitWithTx(
            SubmitBundle(
                bundleId = bundleId,
                entityId = entityId,
                actor = actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_FN01_AP,
                recordType = "fin.ap_wolhap_consolidated",
                recordId = consolidatedRecordId,
                occurredOn = consolidationDate,
                attributedPeriod = attributedPeriod,
                compartmentId = compartmentId,
                uiLaneLabel = "5C",
                payload = mapOf(
                    "counterparty_id" to counterpartyId,
                    "contract_id" to contractId,
                    "delivery_count" to deliveryRecordIds.size,
                    "supply_krw" to consolidatedSupplyKrw,
                    "vat_krw" to vatKrw,
                    "total_payable_krw" to totalPayable,
                ),
                legs = listOf(
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = expenseAccountId,
                        amount = MinorAmount(consolidatedSupplyKrw, "KRW", 0),
                        partyId = counterpartyId,
                        orderOrProjectId = contractId,
                    ),
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = KoreanAccounts.VAT_INPUT,
                        amount = MinorAmount(vatKrw, "KRW", 0),
                        partyId = counterpartyId,
                        orderOrProjectId = contractId,
                    ),
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = KoreanAccounts.AP_TRADE,
                        amount = MinorAmount(-totalPayable, "KRW", 0),
                        partyId = counterpartyId,
                        orderOrProjectId = contractId,
                    ),
                ),
                nowUtc = nowUtc,
            ),
        ) { tx, eventId ->
            val exec = tx.moduleExecutor()
            if (touchesFixedAssets) {
                Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(exec, entityId)
            }
            Layer1PeriodLockGuard.assertPeriodWritableInTx(exec, entityId, "STATUTORY", attributedPeriod, actor)
            val seq = lookupEventRecordedSeq(exec, entityId, attributedPeriod, eventId)
            val actId = lookupAuthorityActId(exec, entityId, attributedPeriod, eventId)
            val recordedAtUtc = Layer1PeriodLockGuard.lookupEventRecordedAt(exec, entityId, attributedPeriod, eventId)

            JeongyeolAndSplittingGuard.assertAuthorityAndNoSplitting(
                exec = exec,
                req = JeongyeolCheckRequest(
                    entityId = entityId,
                    actor = actor,
                    packId = Layer1AccountingModule.PACK_ID_FINANCE,
                    recordType = "fin.ap_wolhap_consolidated",
                    amount = MinorAmount(totalPayable, "KRW", 0),
                    functionalKrwAmount = totalPayable,
                    counterpartyId = counterpartyId,
                    contractId = contractId,
                    makerPersonTokenId = makerPersonTokenId,
                    makerPrincipalKeyId = makerPrincipalKeyId,
                    nowUtc = recordedAtUtc,
                ),
            )
            JeongyeolAndSplittingGuard.recordCounterpartyContractSpendInTx(
                exec = exec,
                entityId = entityId,
                counterpartyId = counterpartyId,
                contractId = contractId,
                recordType = "fin.ap_wolhap_consolidated",
                functionalKrwAmount = totalPayable,
                recordedAtUtc = recordedAtUtc,
                eventId = eventId,
                stagedProposalId = null,
                actorSeatId = actor.seatId,
                authorityActId = actId,
            )

            for (delivId in deliveryRecordIds) {
                tx.insertRecordLink(
                    recordedSeq = seq,
                    occurredOn = consolidationDate,
                    attributedPeriod = attributedPeriod,
                    eventId = eventId,
                    fromRecordType = "fin.ap_wolhap_consolidated",
                    fromRecordId = consolidatedRecordId,
                    toRecordType = "inv.physical_receipt",
                    toRecordId = delivId,
                    linkKind = "MONTHLY_CONSOLIDATION_WOLHAP",
                    compartmentId = compartmentId,
                    authorityActId = actId,
                )
            }
            exec.executeModuleOwnedWrite(
                allowedSchema = "l1_acct",
                sql = """
                    INSERT INTO l1_acct.vat_invoice_registry
                        (invoice_id, entity_id, attributed_period, vat_quarter, direction, tax_kind,
                         counterparty_id, write_date, supply_amount_krw, vat_amount_krw, nts_state, event_id, authority_act_id)
                    VALUES (?,?,?,?,'PURCHASE_INPUT','TAXABLE_10',?,?,?,?,'TRANSMITTED_NTS',?,?)
                """.trimIndent(),
                binder = { ps ->
                    ps.setObject(1, generatedInvoiceId)
                    ps.setString(2, entityId.value)
                    ps.setString(3, attributedPeriod.value)
                    ps.setString(4, KoreanHolidayCalendar.vatQuarterLabel(consolidationDate))
                    ps.setString(5, counterpartyId)
                    ps.setObject(6, consolidationDate)
                    ps.setLong(7, consolidatedSupplyKrw)
                    ps.setLong(8, vatKrw)
                    ps.setObject(9, eventId)
                    ps.setObject(10, actId)
                },
            )
            persistedInvoiceId = generatedInvoiceId
            apLegId = lookupLegIdForAccount(exec, entityId, attributedPeriod, eventId, KoreanAccounts.AP_TRADE)
        }

        val eventId = res.eventId!!
        val finalApLegId = apLegId ?: writerPool.connection.use { c ->
            c.autoCommit = true
            lookupLegIdForAccount(c, entityId, attributedPeriod, eventId, KoreanAccounts.AP_TRADE)
        }
        val finalInvoiceId = persistedInvoiceId ?: lookupVatInvoiceIdByEvent(entityId, eventId)
        return ApVoucherResult(
            eventId = eventId,
            t3ActId = res.t3ActId,
            invoiceId = finalInvoiceId,
            apLegId = finalApLegId,
            supplyAmountKrw = consolidatedSupplyKrw,
            vatAmountKrw = vatKrw,
            totalPayableKrw = totalPayable,
            violationFlags = emptyList(),
        )
    }

    /**
     * SL-03 AR Sales Invoice with Spec 11 §0.2B NTS handoff mode (`NEXT_BUSINESS_DAY_1500` vs
     * `IMMEDIATE_SEND_TO_NTS` on/within 2 days of the 10th cliff), D3 margin/credit-limit checks, and outbox queueing.
     */
    fun postArSalesInvoice(req: ArSalesInvoiceRequest): ArSalesInvoiceResult {
        if (req.supplyAmountKrw <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "AR supply amount must be > 0 KRW")
        }
        val vatKrw = when (req.taxKind) {
            "TAXABLE_10" -> ExactMath.applyBpsTruncWon(req.supplyAmountKrw, KoreanStatutoryConstants.VAT_STANDARD_RATE_BPS)
            "EXEMPT" -> 0L
            "ZERO_RATED_EXPORT" -> {
                if (req.zeroRateDocRef.isNullOrBlank()) {
                    throw Layer0Error("ERR_ZERO_RATE_DOC_REQUIRED", "Zero-rated VAT requires export/L/C doc ref")
                }
                0L
            }
            else -> throw Layer0Error("ERR_INVALID_TAX_KIND", "Unknown tax_kind '${req.taxKind}'")
        }
        if (phase1DraftOnlyTaxInvoice && (req.requestLivePopbillIssuance || !req.phase1DraftOnlyTaxInvoice)) {
            throw Layer0Error(
                "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
                "WR-01 Phase 1 forbids direct Popbill/NTS tax-invoice issuance in Room 1; generate unsigned TAX_INVOICE_DRAFT_XML instead",
            )
        }
        val useDraftOnly = phase1DraftOnlyTaxInvoice || req.phase1DraftOnlyTaxInvoice
        val totalAr = Math.addExact(req.supplyAmountKrw, vatKrw)
        val handoffMode = if (useDraftOnly) {
            "PORTAL_DRAFT_EXPORT"
        } else if (!req.issueDate.isBefore(KoreanHolidayCalendar.etaxDeadlineForSupplyDate(req.occurredOn).minusDays(2))) {
            "IMMEDIATE_SEND_TO_NTS"
        } else {
            "NEXT_BUSINESS_DAY_1500"
        }
        val initialNtsState = when {
            useDraftOnly -> "DRAFT_STAGED"
            handoffMode == "IMMEDIATE_SEND_TO_NTS" -> "TRANSMITTED_NTS"
            else -> "ISSUED_PRE_NTS"
        }

        val generatedInvoiceId = UUID.randomUUID()
        val exportKey = if (useDraftOnly) {
            "ETAX_DRAFT_SL03:${req.entityId.value}:${req.bundleId}"
        } else {
            "ETAX_SL03:${req.entityId.value}:${req.bundleId}"
        }
        val outboxChannel = if (useDraftOnly) "TAX_INVOICE_DRAFT_XML" else "POPBILL_ETAX_SL03"
        val draftArtifact = if (useDraftOnly) {
            TaxInvoiceDraftStager.generateUnsignedDraftXml(
                invoiceId = generatedInvoiceId,
                entityId = req.entityId,
                attributedPeriod = req.attributedPeriod,
                counterpartyId = req.counterpartyId,
                taxKind = req.taxKind,
                writeDate = req.occurredOn,
                issueDate = req.issueDate,
                supplyAmountKrw = req.supplyAmountKrw,
                vatAmountKrw = vatKrw,
                totalAmountKrw = totalAr,
                zeroRateDocRef = req.zeroRateDocRef,
                portalStagingBatchKey = exportKey,
            )
        } else {
            null
        }
        val legs = buildList {
            add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.AR_TRADE,
                    amount = MinorAmount(totalAr, "KRW", 0),
                    partyId = req.counterpartyId,
                ),
            )
            add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = if (req.taxKind == "ZERO_RATED_EXPORT") {
                        KoreanAccounts.EXPORT_REVENUE_ZERO_VAT
                    } else {
                        KoreanAccounts.SALES_REVENUE
                    },
                    amount = MinorAmount(-req.supplyAmountKrw, "KRW", 0),
                    partyId = req.counterpartyId,
                ),
            )
            if (vatKrw > 0L) {
                add(
                    LedgerLegInput(
                        compartmentId = req.compartmentId,
                        accountOrBinId = KoreanAccounts.VAT_OUTPUT,
                        amount = MinorAmount(-vatKrw, "KRW", 0),
                        partyId = req.counterpartyId,
                    ),
                )
            }
        }

        var arLegId: UUID? = null
        var persistedInvoiceId: UUID? = null
        var persistedOutboxId: UUID? = null
        val res = writeGate.submit(
            SubmitBundle(
                bundleId = req.bundleId,
                entityId = req.entityId,
                actor = req.actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_SL03_AR_SALES,
                recordType = "fin.ar_sales_invoice",
                recordId = req.bundleId,
                occurredOn = req.occurredOn,
                attributedPeriod = req.attributedPeriod,
                compartmentId = req.compartmentId,
                uiLaneLabel = "5C",
                payload = buildMap {
                    put("counterparty_id", req.counterpartyId)
                    put("tax_kind", req.taxKind)
                    put("supply_krw", req.supplyAmountKrw)
                    put("vat_krw", vatKrw)
                    put("total_ar_krw", totalAr)
                    put("nts_handoff_mode", handoffMode)
                    put("tax_invoice_draft_only", useDraftOnly)
                    if (draftArtifact != null) {
                        put("draft_channel", draftArtifact.portalStagingChannel)
                    }
                },
                legs = legs,
                queueOutboxExportKey = exportKey,
                queueOutboxChannel = outboxChannel,
                nowUtc = req.nowUtc,
            ),
        ) { conn, eventId ->
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, req.entityId, "STATUTORY", req.attributedPeriod, req.actor)
            val marginFloorBps = Layer1PolicyStore.requireLongParam(
                conn, req.entityId, CommercialParamKey.SALES_MARGIN_FLOOR_BPS, "bps",
            )
            val creditLimitKrw = Layer1PolicyStore.requireLongParam(
                conn, req.entityId, CommercialParamKey.AR_CREDIT_LIMIT_MINOR, "amount_minor",
            )
            if (req.estimatedCostKrw != null) {
                if (req.estimatedCostKrw < 0L) {
                    throw Layer0Error("ERR_INVALID_AMOUNT", "Estimated cost cannot be negative")
                }
                val grossProfit = req.supplyAmountKrw - req.estimatedCostKrw
                val actualMarginLhs = BigInteger.valueOf(grossProfit).multiply(BigInteger.valueOf(10_000L))
                val minMarginRhs = BigInteger.valueOf(req.supplyAmountKrw).multiply(BigInteger.valueOf(marginFloorBps))
                if (actualMarginLhs < minMarginRhs) {
                    throw Layer0Error(
                        "ERR_SALES_MARGIN_BELOW_FLOOR",
                        "Sales margin ($grossProfit / ${req.supplyAmountKrw}) falls below entity D3 floor ${marginFloorBps}bps",
                    )
                }
            }
            val openArAfterPost = conn.prepareStatement(
                """
                SELECT COALESCE(SUM(functional_amount), 0)
                FROM public.ledger_leg
                WHERE entity_id = ? AND book_id = 'STATUTORY' AND account_or_bin_id = ? AND party_id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, req.entityId.value)
                ps.setString(2, KoreanAccounts.AR_TRADE)
                ps.setString(3, req.counterpartyId)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            if (openArAfterPost > creditLimitKrw) {
                throw Layer0Error(
                    "ERR_AR_CREDIT_LIMIT_EXCEEDED",
                    "Customer '${req.counterpartyId}' open AR ($openArAfterPost KRW) exceeds entity D3 credit limit ($creditLimitKrw KRW)",
                )
            }

            val actId = lookupAuthorityActId(conn, req.entityId, req.attributedPeriod, eventId)
            val outboxId = lookupOutboxIdForEvent(conn, req.entityId, eventId)
            conn.prepareStatement(
                """
                INSERT INTO l1_acct.vat_invoice_registry
                    (invoice_id, entity_id, attributed_period, vat_quarter, direction, tax_kind,
                     counterparty_id, write_date, issue_date, supply_amount_krw, vat_amount_krw, zero_rate_doc_ref,
                     nts_handoff_mode, nts_state, draft_mode, draft_xml_sha256, event_id, outbox_id, authority_act_id)
                VALUES (?,?,?,?,'SALES_OUTPUT',?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, generatedInvoiceId)
                ps.setString(2, req.entityId.value)
                ps.setString(3, req.attributedPeriod.value)
                ps.setString(4, KoreanHolidayCalendar.vatQuarterLabel(req.occurredOn))
                ps.setString(5, req.taxKind)
                ps.setString(6, req.counterpartyId)
                ps.setObject(7, req.occurredOn)
                ps.setObject(8, req.issueDate)
                ps.setLong(9, req.supplyAmountKrw)
                ps.setLong(10, vatKrw)
                ps.setString(11, req.zeroRateDocRef)
                ps.setString(12, handoffMode)
                ps.setString(13, initialNtsState)
                ps.setString(14, if (useDraftOnly) "PHASE1_DRAFT_ONLY" else "PHASE2_LIVE_ISSUANCE")
                ps.setString(15, draftArtifact?.sha256)
                ps.setObject(16, eventId)
                if (outboxId != null) ps.setObject(17, outboxId) else ps.setNull(17, java.sql.Types.OTHER)
                ps.setObject(18, actId)
                ps.executeUpdate()
            }
            persistedInvoiceId = generatedInvoiceId
            persistedOutboxId = outboxId
            arLegId = lookupLegIdForAccount(conn, req.entityId, req.attributedPeriod, eventId, KoreanAccounts.AR_TRADE)
        }

        val eventId = res.eventId!!
        val finalArLegId = arLegId ?: writerPool.connection.use { c ->
            c.autoCommit = true
            lookupLegIdForAccount(c, req.entityId, req.attributedPeriod, eventId, KoreanAccounts.AR_TRADE)
        }
        val finalInvoiceId = persistedInvoiceId ?: lookupVatInvoiceIdByEvent(req.entityId, eventId)
        val finalOutboxId = res.outboxId ?: persistedOutboxId ?: writerPool.connection.use { c ->
            c.autoCommit = true
            lookupOutboxIdForEvent(c, req.entityId, eventId)
                ?: throw Layer0Error("ERR_OUTBOX_NOT_FOUND", "Outbox row missing for AR event $eventId")
        }
        return ArSalesInvoiceResult(
            eventId = eventId,
            t3ActId = res.t3ActId,
            invoiceId = finalInvoiceId,
            arLegId = finalArLegId,
            outboxId = finalOutboxId,
            supplyAmountKrw = req.supplyAmountKrw,
            vatAmountKrw = vatKrw,
            totalReceivableKrw = totalAr,
            ntsHandoffMode = handoffMode,
            outboxChannel = outboxChannel,
            draftArtifact = draftArtifact,
        )
    }

    /**
     * FN-05 AR Cash Application with M:N `leg_settlement_alloc`, strict allocation conservation
     * (`0 <= SUM(alloc) <= ABS(orig_leg.txn_amount)` on BOTH settled and settling legs), and unit parity.
     */
    fun applyCashReceipt(
        entityId: EntityId,
        actor: ActorRef,
        occurredOn: LocalDate,
        attributedPeriod: PeriodId,
        counterpartyId: String,
        cashAmount: MinorAmount,
        cashFunctionalKrw: Long = cashAmount.amountMinor,
        allocations: List<SettlementAllocationTarget>,
        compartmentId: String = "FINANCE",
        bundleId: UUID = UUID.randomUUID(),
        nowUtc: Instant = Instant.now(),
    ): CashApplicationResult {
        if (cashAmount.amountMinor <= 0L || allocations.isEmpty()) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Cash receipt requires positive amount and >= 1 allocation")
        }
        val totalAllocTxn = allocations.sumOf { it.allocateTxnAmount }
        if (totalAllocTxn > cashAmount.amountMinor) {
            throw Layer0Error(
                "ERR_SETTLING_LEG_OVER_ALLOCATED",
                "Allocated txn sum ($totalAllocTxn) exceeds cash receipt (${cashAmount.amountMinor})",
            )
        }
        if (totalAllocTxn != cashAmount.amountMinor) {
            throw Layer0Error(
                "ERR_UNALLOCATED_CASH_REQUIRES_ADVANCE_LINE",
                "Allocated txn sum ($totalAllocTxn) must equal cash receipt (${cashAmount.amountMinor}); route excess to customer advance liability",
            )
        }
        val totalAllocFunc = allocations.sumOf { it.allocateFunctionalAmount }
        val totalFxDelta = allocations.sumOf { it.realizedFxGainLossMinor }
        if (totalAllocFunc + totalFxDelta != cashFunctionalKrw) {
            throw Layer0Error(
                "ERR_NON_ZERO_SUM_UNIT_LEGS",
                "Cash functional KRW ($cashFunctionalKrw) != allocated KRW ($totalAllocFunc) + FX delta ($totalFxDelta)",
            )
        }
        val fxOrderTag = if (cashAmount.unitCode != "KRW") {
            FxAccountingService.fxCurrencyTag(cashAmount.unitCode, cashAmount.unitScale)
        } else {
            null
        }

        val legs = buildList {
            add(
                LedgerLegInput(
                    compartmentId = compartmentId,
                    accountOrBinId = KoreanAccounts.CASH_BANK,
                    amount = cashAmount,
                    functionalCurrency = "KRW",
                    functionalAmount = cashFunctionalKrw,
                    partyId = counterpartyId,
                    orderOrProjectId = fxOrderTag,
                    isCashLeg = true,
                ),
            )
            add(
                LedgerLegInput(
                    compartmentId = compartmentId,
                    accountOrBinId = KoreanAccounts.AR_TRADE,
                    amount = MinorAmount(-cashAmount.amountMinor, cashAmount.unitCode, cashAmount.unitScale),
                    functionalCurrency = "KRW",
                    functionalAmount = -totalAllocFunc,
                    partyId = counterpartyId,
                    orderOrProjectId = fxOrderTag,
                ),
            )
            if (totalFxDelta > 0L) {
                add(
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = KoreanAccounts.FX_GAIN_REALIZED,
                        amount = MinorAmount(0L, cashAmount.unitCode, cashAmount.unitScale),
                        functionalCurrency = "KRW",
                        functionalAmount = -totalFxDelta,
                        partyId = counterpartyId,
                        orderOrProjectId = fxOrderTag,
                    ),
                )
            } else if (totalFxDelta < 0L) {
                add(
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = KoreanAccounts.FX_LOSS_REALIZED,
                        amount = MinorAmount(0L, cashAmount.unitCode, cashAmount.unitScale),
                        functionalCurrency = "KRW",
                        functionalAmount = -totalFxDelta,
                        partyId = counterpartyId,
                        orderOrProjectId = fxOrderTag,
                    ),
                )
            }
        }

        var cashLegId: UUID? = null
        val allocIds = mutableListOf<UUID>()

        val res = writeGate.submitWithTx(
            SubmitBundle(
                bundleId = bundleId,
                entityId = entityId,
                actor = actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_FN05_AR_CASH,
                recordType = "fin.ar_cash_application",
                recordId = bundleId,
                occurredOn = occurredOn,
                attributedPeriod = attributedPeriod,
                compartmentId = compartmentId,
                uiLaneLabel = "5C",
                payload = mapOf(
                    "counterparty_id" to counterpartyId,
                    "cash_amount_minor" to cashAmount.amountMinor,
                    "currency_code" to cashAmount.unitCode,
                    "allocation_count" to allocations.size,
                ),
                legs = legs,
                nowUtc = nowUtc,
            ),
        ) { tx, eventId ->
            val exec = tx.moduleExecutor()
            Layer1PeriodLockGuard.assertPeriodWritableInTx(exec, entityId, "STATUTORY", attributedPeriod, actor)
            Layer1PolicyStore.requireLongParam(exec, entityId, CommercialParamKey.AR_CREDIT_LIMIT_MINOR, "amount_minor")
            val seq = lookupEventRecordedSeq(exec, entityId, attributedPeriod, eventId)
            val actId = lookupAuthorityActId(exec, entityId, attributedPeriod, eventId)
            val settlingArLegId = lookupLegIdForAccount(exec, entityId, attributedPeriod, eventId, KoreanAccounts.AR_TRADE)
            cashLegId = lookupLegIdForAccount(exec, entityId, attributedPeriod, eventId, KoreanAccounts.CASH_BANK)

            for (target in allocations) {
                val aid = insertVerifiedSettlementAlloc(
                    tx = tx,
                    entityId = entityId,
                    recordedSeq = seq,
                    occurredOn = occurredOn,
                    attributedPeriod = attributedPeriod,
                    eventId = eventId,
                    settlingPeriod = attributedPeriod,
                    settlingLegId = settlingArLegId,
                    settledPeriod = target.settledLegPeriod,
                    settledLegId = target.settledLegId,
                    expectedSettledAccount = KoreanAccounts.AR_TRADE,
                    expectedCounterpartyId = counterpartyId,
                    unitCode = cashAmount.unitCode,
                    unitScale = cashAmount.unitScale,
                    allocatedTxn = target.allocateTxnAmount,
                    allocatedFunc = target.allocateFunctionalAmount,
                    realizedFx = target.realizedFxGainLossMinor,
                    isCashSettlement = true,
                    authorityActId = actId,
                )
                allocIds.add(aid)
            }
        }

        val eventId = res.eventId!!
        val finalCashLegId = cashLegId ?: writerPool.connection.use { c ->
            c.autoCommit = true
            lookupLegIdForAccount(c, entityId, attributedPeriod, eventId, KoreanAccounts.CASH_BANK)
        }
        val finalAllocIds = if (allocIds.isNotEmpty()) allocIds else lookupAllocIdsForEvent(entityId, eventId)
        return CashApplicationResult(eventId, res.t3ActId, finalCashLegId, finalAllocIds)
    }

    /**
     * Records a settled bank cash disbursement against AP (`is_cash_leg = true`, `is_cash_settlement = true`).
     */
    fun recordApCashDisbursement(
        entityId: EntityId,
        actor: ActorRef,
        occurredOn: LocalDate,
        attributedPeriod: PeriodId,
        counterpartyId: String,
        amountKrw: Long,
        apLegPeriod: PeriodId,
        apLegId: UUID,
        compartmentId: String = "FINANCE",
        bundleId: UUID = UUID.randomUUID(),
        nowUtc: Instant = Instant.now(),
    ): CashApplicationResult {
        if (amountKrw <= 0L) throw Layer0Error("ERR_INVALID_AMOUNT", "Disbursement amount must be > 0 KRW")
        var cashLegId: UUID? = null
        val allocIds = mutableListOf<UUID>()

        val res = writeGate.submitWithTx(
            SubmitBundle(
                bundleId = bundleId,
                entityId = entityId,
                actor = actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_FN01_AP,
                recordType = "fin.ap_cash_disbursement_bank_feed",
                recordId = bundleId,
                occurredOn = occurredOn,
                attributedPeriod = attributedPeriod,
                compartmentId = compartmentId,
                uiLaneLabel = "5C",
                payload = mapOf(
                    "counterparty_id" to counterpartyId,
                    "disbursed_krw" to amountKrw,
                ),
                legs = listOf(
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = KoreanAccounts.AP_TRADE,
                        amount = MinorAmount(amountKrw, "KRW", 0),
                        partyId = counterpartyId,
                    ),
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = KoreanAccounts.CASH_BANK,
                        amount = MinorAmount(-amountKrw, "KRW", 0),
                        partyId = counterpartyId,
                        isCashLeg = true,
                    ),
                ),
                nowUtc = nowUtc,
            ),
        ) { tx, eventId ->
            val exec = tx.moduleExecutor()
            Layer1PeriodLockGuard.assertPeriodWritableInTx(exec, entityId, "STATUTORY", attributedPeriod, actor)
            val seq = lookupEventRecordedSeq(exec, entityId, attributedPeriod, eventId)
            val actId = lookupAuthorityActId(exec, entityId, attributedPeriod, eventId)
            val settlingApLegId = lookupLegIdForAccount(exec, entityId, attributedPeriod, eventId, KoreanAccounts.AP_TRADE)
            cashLegId = lookupLegIdForAccount(exec, entityId, attributedPeriod, eventId, KoreanAccounts.CASH_BANK)
            val aid = insertVerifiedSettlementAlloc(
                tx = tx,
                entityId = entityId,
                recordedSeq = seq,
                occurredOn = occurredOn,
                attributedPeriod = attributedPeriod,
                eventId = eventId,
                settlingPeriod = attributedPeriod,
                settlingLegId = settlingApLegId,
                settledPeriod = apLegPeriod,
                settledLegId = apLegId,
                expectedSettledAccount = KoreanAccounts.AP_TRADE,
                expectedCounterpartyId = counterpartyId,
                unitCode = "KRW",
                unitScale = 0,
                allocatedTxn = amountKrw,
                allocatedFunc = amountKrw,
                realizedFx = 0L,
                isCashSettlement = true,
                authorityActId = actId,
            )
            allocIds.add(aid)
        }
        val eventId = res.eventId!!
        val finalCashLegId = cashLegId ?: writerPool.connection.use { c ->
            c.autoCommit = true
            lookupLegIdForAccount(c, entityId, attributedPeriod, eventId, KoreanAccounts.CASH_BANK)
        }
        val finalAllocIds = if (allocIds.isNotEmpty()) allocIds else lookupAllocIdsForEvent(entityId, eventId)
        return CashApplicationResult(eventId, res.t3ActId, finalCashLegId, finalAllocIds)
    }

    /**
     * FN-01 Bilateral AP/AR Netting (`상계`): settles equal AP and AR exposure for the same counterparty
     * via exact `₩0` double-entry legs + M:N `leg_settlement_alloc` (`is_cash_settlement = false`).
     */
    fun postApArNetting(
        entityId: EntityId,
        actor: ActorRef,
        occurredOn: LocalDate,
        attributedPeriod: PeriodId,
        counterpartyId: String,
        nettingAgreementRef: String,
        netAmountKrw: Long,
        apLegPeriod: PeriodId,
        apLegId: UUID,
        arLegPeriod: PeriodId,
        arLegId: UUID,
        compartmentId: String = "FINANCE",
        bundleId: UUID = UUID.randomUUID(),
        nowUtc: Instant = Instant.now(),
    ): Pair<UUID, List<UUID>> {
        if (netAmountKrw <= 0L) throw Layer0Error("ERR_INVALID_AMOUNT", "Netting amount must be > 0 KRW")
        if (nettingAgreementRef.isBlank()) throw Layer0Error("ERR_NETTING_AGREEMENT_REQUIRED", "상계 requires bilateral agreement ref")

        val allocIds = mutableListOf<UUID>()
        val res = writeGate.submitWithTx(
            SubmitBundle(
                bundleId = bundleId,
                entityId = entityId,
                actor = actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_FN01_AP,
                recordType = "fin.ap_ar_netting",
                recordId = bundleId,
                occurredOn = occurredOn,
                attributedPeriod = attributedPeriod,
                compartmentId = compartmentId,
                uiLaneLabel = "5C",
                payload = mapOf(
                    "counterparty_id" to counterpartyId,
                    "netting_agreement_ref" to nettingAgreementRef,
                    "net_amount_krw" to netAmountKrw,
                ),
                legs = listOf(
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = KoreanAccounts.AP_TRADE,
                        amount = MinorAmount(netAmountKrw, "KRW", 0),
                        partyId = counterpartyId,
                    ),
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = KoreanAccounts.AR_TRADE,
                        amount = MinorAmount(-netAmountKrw, "KRW", 0),
                        partyId = counterpartyId,
                    ),
                ),
                nowUtc = nowUtc,
            ),
        ) { tx, eventId ->
            val exec = tx.moduleExecutor()
            Layer1PeriodLockGuard.assertPeriodWritableInTx(exec, entityId, "STATUTORY", attributedPeriod, actor)
            val seq = lookupEventRecordedSeq(exec, entityId, attributedPeriod, eventId)
            val actId = lookupAuthorityActId(exec, entityId, attributedPeriod, eventId)
            val settleApLeg = lookupLegIdForAccount(exec, entityId, attributedPeriod, eventId, KoreanAccounts.AP_TRADE)
            val settleArLeg = lookupLegIdForAccount(exec, entityId, attributedPeriod, eventId, KoreanAccounts.AR_TRADE)
            allocIds.add(
                insertVerifiedSettlementAlloc(
                    tx, entityId, seq, occurredOn, attributedPeriod, eventId,
                    attributedPeriod, settleApLeg, apLegPeriod, apLegId,
                    KoreanAccounts.AP_TRADE, counterpartyId,
                    "KRW", 0, netAmountKrw, netAmountKrw, 0L, isCashSettlement = false, authorityActId = actId,
                ),
            )
            allocIds.add(
                insertVerifiedSettlementAlloc(
                    tx, entityId, seq, occurredOn, attributedPeriod, eventId,
                    attributedPeriod, settleArLeg, arLegPeriod, arLegId,
                    KoreanAccounts.AR_TRADE, counterpartyId,
                    "KRW", 0, netAmountKrw, netAmountKrw, 0L, isCashSettlement = false, authorityActId = actId,
                ),
            )
        }
        val eventId = res.eventId!!
        val finalAllocIds = if (allocIds.isNotEmpty()) allocIds else lookupAllocIdsForEvent(entityId, eventId)
        return eventId to finalAllocIds
    }

    /**
     * TX-02 Quarterly VAT Return Packager (`홈택스` unsigned schedule tied ₩0 to GL `ledger_leg` VAT accounts).
     */
    fun packageQuarterlyVatReturn(entityId: EntityId, year: Int, quarter: Int): QuarterlyVatReturnPack {
        val qLabel = "$year-Q$quarter"
        val startMonth = (quarter - 1) * 3 + 1
        val periods = (0..2).map { String.format("%04d-%02d", year, startMonth + it) }
        val dueDate = KoreanHolidayCalendar.vatReturnDeadlineForQuarter(year, quarter)

        var salesTaxableSupply = 0L
        var salesTaxableVat = 0L
        var salesZeroSupply = 0L
        var purchaseInputSupply = 0L
        var purchaseInputVat = 0L
        var ledgerOutputVat = 0L
        var ledgerInputVat = 0L

        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                """
                SELECT direction, tax_kind, total_supply_krw, total_vat_krw
                FROM l1_acct.v_vat_quarter_summary
                WHERE entity_id = ? AND vat_quarter = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, qLabel)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        val dir = rs.getString("direction")
                        val kind = rs.getString("tax_kind")
                        val sup = rs.getLong("total_supply_krw")
                        val vat = rs.getLong("total_vat_krw")
                        if (dir == "SALES_OUTPUT" && kind == "TAXABLE_10") {
                            salesTaxableSupply += sup
                            salesTaxableVat += vat
                        } else if (dir == "SALES_OUTPUT" && kind == "ZERO_RATED_EXPORT") {
                            salesZeroSupply += sup
                        } else if (dir == "PURCHASE_INPUT") {
                            purchaseInputSupply += sup
                            purchaseInputVat += vat
                        }
                    }
                }
            }

            conn.prepareStatement(
                """
                SELECT account_or_bin_id, COALESCE(SUM(functional_amount), 0)::BIGINT AS net_krw
                FROM public.ledger_leg
                WHERE entity_id = ? AND book_id = 'STATUTORY' AND resource_class = 'CURRENCY'
                  AND attributed_period = ANY(?)
                  AND account_or_bin_id IN (?, ?)
                GROUP BY account_or_bin_id
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, conn.createArrayOf("text", periods.toTypedArray()))
                ps.setString(3, KoreanAccounts.VAT_OUTPUT)
                ps.setString(4, KoreanAccounts.VAT_INPUT)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        val acct = rs.getString("account_or_bin_id")
                        val net = rs.getLong("net_krw")
                        if (acct == KoreanAccounts.VAT_OUTPUT) ledgerOutputVat = -net // Liability credit -> positive output VAT
                        if (acct == KoreanAccounts.VAT_INPUT) ledgerInputVat = net    // Asset debit -> positive input VAT
                    }
                }
            }
        }

        val netVatPayable = salesTaxableVat - purchaseInputVat
        val ledgerNetVat = ledgerOutputVat - ledgerInputVat
        val tieOutDrift = netVatPayable - ledgerNetVat

        val unsignedJson = CanonicalJson.serialize(
            mapOf(
                "schema" to "KoreanVatReturnUnsignedPackV1",
                "execution_mode" to "UNSIGNED_FILE_EXPORT_ONLY",
                "entity_id" to entityId.value,
                "vat_quarter" to qLabel,
                "filing_due_date" to dueDate.toString(),
                "sales_taxable_supply_krw" to salesTaxableSupply,
                "sales_taxable_vat_krw" to salesTaxableVat,
                "sales_zero_rated_supply_krw" to salesZeroSupply,
                "purchase_input_supply_krw" to purchaseInputSupply,
                "purchase_input_vat_krw" to purchaseInputVat,
                "net_vat_payable_krw" to netVatPayable,
                "ledger_tie_out_drift_krw" to tieOutDrift,
            ),
        )
        return QuarterlyVatReturnPack(
            entityId = entityId.value,
            vatQuarter = qLabel,
            filingDueDate = dueDate,
            salesTaxableSupplyKrw = salesTaxableSupply,
            salesTaxableVatKrw = salesTaxableVat,
            salesZeroRatedSupplyKrw = salesZeroSupply,
            purchaseInputSupplyKrw = purchaseInputSupply,
            purchaseInputVatKrw = purchaseInputVat,
            netVatPayableKrw = netVatPayable,
            ledgerOutputVatKrw = ledgerOutputVat,
            ledgerInputVatKrw = ledgerInputVat,
            ledgerTieOutDriftKrw = tieOutDrift,
            unsignedReturnJson = unsignedJson,
            unsignedReturnSha256 = CanonicalJson.sha256Tagged(unsignedJson),
        )
    }

    private data class SettlementLegMeta(
        val accountOrBinId: String,
        val partyId: String?,
        val unitCode: String,
        val unitScale: Short,
        val signedTxnAmount: Long,
    ) {
        val absTxnAmount: Long get() = abs(signedTxnAmount)
    }

    private fun insertVerifiedSettlementAlloc(
        tx: WriteGate.WriteGateTx,
        entityId: EntityId,
        recordedSeq: Long,
        occurredOn: LocalDate,
        attributedPeriod: PeriodId,
        eventId: UUID,
        settlingPeriod: PeriodId,
        settlingLegId: UUID,
        settledPeriod: PeriodId,
        settledLegId: UUID,
        expectedSettledAccount: String,
        expectedCounterpartyId: String,
        unitCode: String,
        unitScale: Short,
        allocatedTxn: Long,
        allocatedFunc: Long,
        realizedFx: Long,
        isCashSettlement: Boolean,
        authorityActId: UUID,
    ): UUID {
        if (allocatedTxn <= 0L) throw Layer0Error("ERR_INVALID_AMOUNT", "Allocation must be > 0, got $allocatedTxn")
        val exec = tx.moduleExecutor()

        val settled = loadLegMeta(exec, entityId, settledPeriod, settledLegId)
        val settling = loadLegMeta(exec, entityId, settlingPeriod, settlingLegId)
        if (settled.accountOrBinId != expectedSettledAccount || settling.accountOrBinId != expectedSettledAccount) {
            throw Layer0Error(
                "ERR_SETTLEMENT_ACCOUNT_MISMATCH",
                "Expected account '$expectedSettledAccount', got settled='${settled.accountOrBinId}' settling='${settling.accountOrBinId}'",
            )
        }
        if (settled.partyId != expectedCounterpartyId || settling.partyId != expectedCounterpartyId) {
            throw Layer0Error(
                "ERR_SETTLEMENT_PARTY_MISMATCH",
                "Expected counterparty '$expectedCounterpartyId', got settled='${settled.partyId}' settling='${settling.partyId}'",
            )
        }
        val oppositeSigns = (settled.signedTxnAmount > 0L && settling.signedTxnAmount < 0L) ||
            (settled.signedTxnAmount < 0L && settling.signedTxnAmount > 0L)
        if (!oppositeSigns) {
            throw Layer0Error(
                "ERR_SETTLEMENT_SIGN_MISMATCH",
                "Settled leg ($settledLegId: ${settled.signedTxnAmount}) and settling leg ($settlingLegId: ${settling.signedTxnAmount}) must have opposite signs",
            )
        }
        if (settled.unitCode != unitCode || settled.unitScale != unitScale ||
            settling.unitCode != unitCode || settling.unitScale != unitScale
        ) {
            throw Layer0Error(
                "ERR_SETTLEMENT_UNIT_MISMATCH",
                "Settlement unit mismatch: alloc=($unitCode,$unitScale) settled=(${settled.unitCode},${settled.unitScale}) settling=(${settling.unitCode},${settling.unitScale})",
            )
        }

        val priorSettled = sumAllocatedForSettledLeg(exec, entityId, settledPeriod, settledLegId)
        if (priorSettled + allocatedTxn > settled.absTxnAmount) {
            throw Layer0Error(
                "ERR_SETTLEMENT_OVER_ALLOCATED",
                "Settled leg $settledLegId over-allocated: ${priorSettled + allocatedTxn} > ${settled.absTxnAmount}",
            )
        }
        val priorSettling = sumAllocatedForSettlingLeg(exec, entityId, settlingPeriod, settlingLegId)
        if (priorSettling + allocatedTxn > settling.absTxnAmount) {
            throw Layer0Error(
                "ERR_SETTLING_LEG_OVER_ALLOCATED",
                "Settling leg $settlingLegId over-allocated: ${priorSettling + allocatedTxn} > ${settling.absTxnAmount}",
            )
        }

        return tx.insertSettlementAlloc(
            recordedSeq = recordedSeq,
            occurredOn = occurredOn,
            attributedPeriod = attributedPeriod,
            eventId = eventId,
            alloc = SettlementAllocInput(
                settlingLegPeriod = settlingPeriod.value,
                settlingLegId = settlingLegId,
                settledLegPeriod = settledPeriod.value,
                settledLegId = settledLegId,
                unitCode = unitCode,
                unitScale = unitScale,
                functionalCurrency = "KRW",
                allocatedTxnAmount = allocatedTxn,
                allocatedFunctionalAmount = allocatedFunc,
                realizedFxGainLossMinor = realizedFx,
                isCashSettlement = isCashSettlement,
                isReversal = false,
            ),
            authorityActId = authorityActId,
        )
    }

    private fun loadLegMeta(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        period: PeriodId,
        legId: UUID,
    ): SettlementLegMeta = exec.queryReadOnly(
        sql = """
            SELECT account_or_bin_id, party_id, unit_code, unit_scale, txn_amount
            FROM public.ledger_leg
            WHERE entity_id = ? AND attributed_period = ? AND leg_id = ?
        """.trimIndent(),
        binder = { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, period.value)
            ps.setObject(3, legId)
        },
        mapper = { rs ->
            if (!rs.next()) throw Layer0Error("ERR_SETTLEMENT_LEG_NOT_FOUND", "Ledger leg $legId not found in $period")
            SettlementLegMeta(
                accountOrBinId = rs.getString("account_or_bin_id"),
                partyId = rs.getString("party_id"),
                unitCode = rs.getString("unit_code"),
                unitScale = rs.getShort("unit_scale"),
                signedTxnAmount = rs.getLong("txn_amount"),
            )
        },
    )

    private fun sumAllocatedForSettledLeg(exec: ModuleTxExecutor, entityId: EntityId, period: PeriodId, legId: UUID): Long =
        exec.queryReadOnly(
            sql = """
                SELECT COALESCE(SUM(CASE WHEN is_reversal AND allocated_txn_amount > 0 THEN -allocated_txn_amount ELSE allocated_txn_amount END), 0)
                FROM public.leg_settlement_alloc
                WHERE entity_id = ? AND settled_leg_period = ? AND settled_leg_id = ?
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, period.value)
                ps.setObject(3, legId)
            },
            mapper = { rs -> rs.next(); rs.getLong(1) },
        )

    private fun sumAllocatedForSettlingLeg(exec: ModuleTxExecutor, entityId: EntityId, period: PeriodId, legId: UUID): Long =
        exec.queryReadOnly(
            sql = """
                SELECT COALESCE(SUM(CASE WHEN is_reversal AND allocated_txn_amount > 0 THEN -allocated_txn_amount ELSE allocated_txn_amount END), 0)
                FROM public.leg_settlement_alloc
                WHERE entity_id = ? AND settling_leg_period = ? AND settling_leg_id = ?
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, period.value)
                ps.setObject(3, legId)
            },
            mapper = { rs -> rs.next(); rs.getLong(1) },
        )

    fun lookupPeriodState(conn: Connection, entityId: EntityId, bookId: String, period: PeriodId): String =
        Layer1PeriodLockGuard.lookupPeriodState(conn, entityId, bookId, period)

    private fun lookupAuthorityActId(exec: ModuleTxExecutor, entityId: EntityId, period: PeriodId, eventId: UUID): UUID =
        exec.queryReadOnly(
            sql = "SELECT authority_act_id FROM public.event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, period.value)
                ps.setObject(3, eventId)
            },
            mapper = { rs -> rs.next(); rs.getObject(1) as UUID },
        )

    private fun lookupEventRecordedSeq(exec: ModuleTxExecutor, entityId: EntityId, period: PeriodId, eventId: UUID): Long =
        exec.queryReadOnly(
            sql = "SELECT recorded_seq FROM public.event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, period.value)
                ps.setObject(3, eventId)
            },
            mapper = { rs -> rs.next(); rs.getLong(1) },
        )

    private fun lookupLegIdForAccount(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        period: PeriodId,
        eventId: UUID,
        accountId: String,
    ): UUID = exec.queryReadOnly(
        sql = "SELECT leg_id FROM public.ledger_leg WHERE entity_id = ? AND attributed_period = ? AND event_id = ? AND account_or_bin_id = ? LIMIT 1",
        binder = { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, period.value)
            ps.setObject(3, eventId)
            ps.setString(4, accountId)
        },
        mapper = { rs ->
            if (!rs.next()) throw Layer0Error("ERR_LEG_NOT_FOUND", "Leg for $accountId on event $eventId not found")
            rs.getObject(1) as UUID
        },
    )

    private fun lookupAuthorityActId(conn: Connection, entityId: EntityId, period: PeriodId, eventId: UUID): UUID {
        conn.prepareStatement(
            "SELECT authority_act_id FROM public.event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, period.value)
            ps.setObject(3, eventId)
            ps.executeQuery().use { rs -> rs.next(); return rs.getObject(1) as UUID }
        }
    }

    private fun lookupLegIdForAccount(
        conn: Connection,
        entityId: EntityId,
        period: PeriodId,
        eventId: UUID,
        accountId: String,
    ): UUID {
        conn.prepareStatement(
            "SELECT leg_id FROM public.ledger_leg WHERE entity_id = ? AND attributed_period = ? AND event_id = ? AND account_or_bin_id = ? LIMIT 1",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, period.value)
            ps.setObject(3, eventId)
            ps.setString(4, accountId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) throw Layer0Error("ERR_LEG_NOT_FOUND", "Leg for $accountId on event $eventId not found")
                return rs.getObject(1) as UUID
            }
        }
    }

    private fun lookupOutboxIdForEvent(conn: Connection, entityId: EntityId, eventId: UUID): UUID? {
        conn.prepareStatement(
            "SELECT outbox_id FROM public.outbound_dispatch_outbox WHERE entity_id = ? AND linked_event_id = ? LIMIT 1",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setObject(2, eventId)
            ps.executeQuery().use { rs ->
                return if (rs.next()) rs.getObject(1) as UUID else null
            }
        }
    }

    private fun lookupVatInvoiceIdByEvent(entityId: EntityId, eventId: UUID): UUID {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT invoice_id FROM l1_acct.vat_invoice_registry WHERE entity_id = ? AND event_id = ? LIMIT 1",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, eventId)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) throw Layer0Error("ERR_EVENT_NOT_FOUND", "VAT invoice missing for event $eventId")
                    return rs.getObject(1) as UUID
                }
            }
        }
    }

    private fun lookupAllocIdsForEvent(entityId: EntityId, eventId: UUID): List<UUID> {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val ids = mutableListOf<UUID>()
            conn.prepareStatement(
                "SELECT alloc_id FROM public.leg_settlement_alloc WHERE entity_id = ? AND event_id = ? ORDER BY alloc_id",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, eventId)
                ps.executeQuery().use { rs ->
                    while (rs.next()) ids.add(rs.getObject(1) as UUID)
                }
            }
            return ids
        }
    }
}
