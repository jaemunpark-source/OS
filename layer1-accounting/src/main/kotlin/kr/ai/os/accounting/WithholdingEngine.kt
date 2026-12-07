package kr.ai.os.accounting

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorRef
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import java.sql.Connection
import java.time.Instant
import java.time.LocalDate
import java.util.UUID

/**
 * CS-051 Withholding scope selector: Phase-1 allows ONLY AP contractor 3.3% / 8.8% withholding.
 * Employee wage payroll (HR-03) is permanently excluded from Phase 1.
 */
enum class ContractorIncomeKind {
    BUSINESS_INCOME_3_3,
    OTHER_INCOME_8_8,
    EMPLOYEE_PAYROLL_HR03,
}

enum class WithholdingExemptReason {
    NONE,
    SMALL_AMOUNT_ART86,
    MIN_TAXABLE_ART84_3,
}

data class ContractorWithholdingCalculation(
    val incomeKind: ContractorIncomeKind,
    val grossAmountKrw: Long,
    val necessaryExpenseKrw: Long,
    val taxableBaseKrw: Long,
    val nationalTaxKrw: Long,
    val localTaxKrw: Long,
    val totalWithholdingKrw: Long,
    val netPayableKrw: Long,
    val smallAmountExempt: Boolean,
    val exemptReason: WithholdingExemptReason = WithholdingExemptReason.NONE,
    val filingDueDate: LocalDate,
)

data class ContractorWithholdingPostRequest(
    val bundleId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val actor: ActorRef,
    val paymentDate: LocalDate,
    val attributedPeriod: PeriodId,
    val contractorPartyId: String,
    val piiSubjectToken: String,
    val incomeKind: ContractorIncomeKind,
    val grossAmountKrw: Long,
    val contractId: String? = null,
    val makerPersonTokenId: String? = null,
    val makerPrincipalKeyId: String? = null,
    val compartmentId: String = "FINANCE",
    val memoNote: String? = null,
    val nowUtc: Instant = Instant.now(),
)

data class ContractorWithholdingPostResult(
    val withholdingId: UUID,
    val eventId: UUID,
    val t3ActId: UUID,
    val calculation: ContractorWithholdingCalculation,
)

/**
 * Pure CS-051 statutory calculator with exact 10-won/won truncation (국고금 관리법 §47, 소득세법 §§84, 86, 129).
 */
object WithholdingCalculator {
    fun calculate(
        incomeKind: ContractorIncomeKind,
        grossAmountKrw: Long,
        paymentDate: LocalDate,
    ): ContractorWithholdingCalculation {
        if (incomeKind == ContractorIncomeKind.EMPLOYEE_PAYROLL_HR03) {
            throw Layer0Error(
                "ERR_HR03_PAYROLL_OUT_OF_PHASE1_SCOPE",
                "Employee wage payroll (HR-03) is excluded from Phase 1; use CS-051 AP contractor 3.3%/8.8% only",
            )
        }
        if (grossAmountKrw <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Contractor gross amount must be > 0 KRW, got $grossAmountKrw")
        }

        val filingDue = KoreanHolidayCalendar.withholdingDeadlineForPaymentDate(paymentDate)

        return when (incomeKind) {
            ContractorIncomeKind.BUSINESS_INCOME_3_3 -> {
                val rawNational = ExactMath.applyBpsTruncWon(
                    grossAmountKrw,
                    KoreanStatutoryConstants.WHT_BUSINESS_INCOME_NAT_BPS,
                )
                if (rawNational < KoreanStatutoryConstants.WHT_SMALL_AMOUNT_EXEMPT_KRW) {
                    ContractorWithholdingCalculation(
                        incomeKind = incomeKind,
                        grossAmountKrw = grossAmountKrw,
                        necessaryExpenseKrw = 0L,
                        taxableBaseKrw = grossAmountKrw,
                        nationalTaxKrw = 0L,
                        localTaxKrw = 0L,
                        totalWithholdingKrw = 0L,
                        netPayableKrw = grossAmountKrw,
                        smallAmountExempt = true,
                        exemptReason = WithholdingExemptReason.SMALL_AMOUNT_ART86,
                        filingDueDate = filingDue,
                    )
                } else {
                    val national = ExactMath.truncateToTenWon(rawNational)
                    val local = ExactMath.truncateToTenWon(
                        ExactMath.applyBpsTruncWon(national, KoreanStatutoryConstants.WHT_LOCAL_INCOME_SURTAX_BPS),
                    )
                    val totalWht = national + local
                    ContractorWithholdingCalculation(
                        incomeKind = incomeKind,
                        grossAmountKrw = grossAmountKrw,
                        necessaryExpenseKrw = 0L,
                        taxableBaseKrw = grossAmountKrw,
                        nationalTaxKrw = national,
                        localTaxKrw = local,
                        totalWithholdingKrw = totalWht,
                        netPayableKrw = grossAmountKrw - totalWht,
                        smallAmountExempt = false,
                        exemptReason = WithholdingExemptReason.NONE,
                        filingDueDate = filingDue,
                    )
                }
            }

            ContractorIncomeKind.OTHER_INCOME_8_8 -> {
                val necessaryExpense = ExactMath.applyBpsTruncWon(
                    grossAmountKrw,
                    KoreanStatutoryConstants.WHT_OTHER_INCOME_STATUTORY_EXPENSE_BPS,
                )
                val taxableBase = grossAmountKrw - necessaryExpense
                if (taxableBase <= KoreanStatutoryConstants.WHT_OTHER_INCOME_MIN_TAXABLE_KRW) {
                    ContractorWithholdingCalculation(
                        incomeKind = incomeKind,
                        grossAmountKrw = grossAmountKrw,
                        necessaryExpenseKrw = necessaryExpense,
                        taxableBaseKrw = taxableBase,
                        nationalTaxKrw = 0L,
                        localTaxKrw = 0L,
                        totalWithholdingKrw = 0L,
                        netPayableKrw = grossAmountKrw,
                        smallAmountExempt = true,
                        exemptReason = WithholdingExemptReason.MIN_TAXABLE_ART84_3,
                        filingDueDate = filingDue,
                    )
                } else {
                    // For taxableBase > 50,000 KRW, 20% national tax is always >= 10,000 KRW (>= 1,000 KRW Art. 86 floor).
                    val rawNational = ExactMath.applyBpsTruncWon(
                        taxableBase,
                        KoreanStatutoryConstants.WHT_OTHER_INCOME_NAT_BPS,
                    )
                    val national = ExactMath.truncateToTenWon(rawNational)
                    val local = ExactMath.truncateToTenWon(
                        ExactMath.applyBpsTruncWon(national, KoreanStatutoryConstants.WHT_LOCAL_INCOME_SURTAX_BPS),
                    )
                    val totalWht = national + local
                    ContractorWithholdingCalculation(
                        incomeKind = incomeKind,
                        grossAmountKrw = grossAmountKrw,
                        necessaryExpenseKrw = necessaryExpense,
                        taxableBaseKrw = taxableBase,
                        nationalTaxKrw = national,
                        localTaxKrw = local,
                        totalWithholdingKrw = totalWht,
                        netPayableKrw = grossAmountKrw - totalWht,
                        smallAmountExempt = false,
                        exemptReason = WithholdingExemptReason.NONE,
                        filingDueDate = filingDue,
                    )
                }
            }

            ContractorIncomeKind.EMPLOYEE_PAYROLL_HR03 ->
                throw Layer0Error("ERR_HR03_PAYROLL_OUT_OF_PHASE1_SCOPE", "HR-03 employee payroll is out of Phase-1 scope")
        }
    }
}

class WithholdingService(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate,
) {
    /**
     * Posts a CS-051 AP contractor withholding voucher with exact ₩0 double-entry conservation,
     * atomic period-lock enforcement, unconditional FB-1.3 authority/splitting checks, and
     * immutable persistence into `l1_acct.contractor_withholding_ledger`.
     */
    fun postContractorWithholding(req: ContractorWithholdingPostRequest): ContractorWithholdingPostResult {
        val calc = WithholdingCalculator.calculate(
            incomeKind = req.incomeKind,
            grossAmountKrw = req.grossAmountKrw,
            paymentDate = req.paymentDate,
        )

        val legs = buildList {
            add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE,
                    amount = MinorAmount(calc.grossAmountKrw, "KRW", 0),
                    partyId = req.contractorPartyId,
                ),
            )
            if (calc.nationalTaxKrw > 0L) {
                add(
                    LedgerLegInput(
                        compartmentId = req.compartmentId,
                        accountOrBinId = KoreanAccounts.WITHHOLDING_NAT_PAYABLE,
                        amount = MinorAmount(-calc.nationalTaxKrw, "KRW", 0),
                        partyId = req.contractorPartyId,
                    ),
                )
            }
            if (calc.localTaxKrw > 0L) {
                add(
                    LedgerLegInput(
                        compartmentId = req.compartmentId,
                        accountOrBinId = KoreanAccounts.WITHHOLDING_LOCAL_PAYABLE,
                        amount = MinorAmount(-calc.localTaxKrw, "KRW", 0),
                        partyId = req.contractorPartyId,
                    ),
                )
            }
            add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.AP_TRADE,
                    amount = MinorAmount(-calc.netPayableKrw, "KRW", 0),
                    partyId = req.contractorPartyId,
                ),
            )
        }

        val generatedWithholdingId = UUID.randomUUID()
        val bundle = SubmitBundle(
            bundleId = req.bundleId,
            entityId = req.entityId,
            actor = req.actor,
            packId = Layer1AccountingModule.PACK_ID_FINANCE,
            moduleId = Layer1AccountingModule.MOD_CS051_WHT,
            recordType = "fin.ap_contractor_withholding",
            recordId = req.bundleId,
            occurredOn = req.paymentDate,
            attributedPeriod = req.attributedPeriod,
            compartmentId = req.compartmentId,
            uiLaneLabel = "5C",
            payload = mapOf(
                "income_kind" to calc.incomeKind.name,
                "contractor_party_id" to req.contractorPartyId,
                "pii_subject_token" to req.piiSubjectToken,
                "gross_krw" to calc.grossAmountKrw,
                "necessary_expense_krw" to calc.necessaryExpenseKrw,
                "taxable_base_krw" to calc.taxableBaseKrw,
                "national_tax_krw" to calc.nationalTaxKrw,
                "local_tax_krw" to calc.localTaxKrw,
                "net_payable_krw" to calc.netPayableKrw,
                "small_amount_exempt" to calc.smallAmountExempt,
                "exempt_reason" to calc.exemptReason.name,
                "filing_due_date" to calc.filingDueDate.toString(),
            ),
            freeTextSlots = req.memoNote?.let { mapOf("memo" to it) } ?: emptyMap(),
            piiSubjectTokens = listOf(req.piiSubjectToken),
            legs = legs,
            nowUtc = req.nowUtc,
        )

        var resolvedWithholdingId: UUID? = null
        val submitRes = writeGate.submit(bundle) { conn, eventId ->
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, req.entityId, "STATUTORY", req.attributedPeriod, req.actor)
            assertPiiSubjectExists(conn, req.entityId, req.piiSubjectToken)
            val actId = lookupAuthorityActId(conn, req.entityId, req.attributedPeriod, eventId)
            val recordedAtUtc = Layer1PeriodLockGuard.lookupEventRecordedAt(conn, req.entityId, req.attributedPeriod, eventId)

            JeongyeolAndSplittingGuard.assertAuthorityAndNoSplitting(
                conn = conn,
                req = JeongyeolCheckRequest(
                    entityId = req.entityId,
                    actor = req.actor,
                    packId = Layer1AccountingModule.PACK_ID_FINANCE,
                    recordType = "fin.ap_contractor_withholding",
                    amount = MinorAmount(calc.grossAmountKrw, "KRW", 0),
                    functionalKrwAmount = calc.grossAmountKrw,
                    counterpartyId = req.contractorPartyId,
                    contractId = req.contractId,
                    makerPersonTokenId = req.makerPersonTokenId,
                    makerPrincipalKeyId = req.makerPrincipalKeyId,
                    nowUtc = recordedAtUtc,
                ),
            )
            JeongyeolAndSplittingGuard.recordCounterpartyContractSpendInTx(
                conn = conn,
                entityId = req.entityId,
                counterpartyId = req.contractorPartyId,
                contractId = req.contractId,
                recordType = "fin.ap_contractor_withholding",
                functionalKrwAmount = calc.grossAmountKrw,
                recordedAtUtc = recordedAtUtc,
                eventId = eventId,
                stagedProposalId = null,
                actorSeatId = req.actor.seatId,
                authorityActId = actId,
            )

            conn.prepareStatement(
                """
                INSERT INTO l1_acct.contractor_withholding_ledger
                    (withholding_id, entity_id, attributed_period, payment_date, filing_due_date,
                     income_kind, contractor_party_id, pii_subject_token,
                     gross_amount_krw, necessary_expense_krw, taxable_base_krw,
                     national_tax_krw, local_tax_krw, net_payable_krw, small_amount_exempt, exempt_reason,
                     event_id, authority_act_id)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, generatedWithholdingId)
                ps.setString(2, req.entityId.value)
                ps.setString(3, req.attributedPeriod.value)
                ps.setObject(4, req.paymentDate)
                ps.setObject(5, calc.filingDueDate)
                ps.setString(6, calc.incomeKind.name)
                ps.setString(7, req.contractorPartyId)
                ps.setString(8, req.piiSubjectToken)
                ps.setLong(9, calc.grossAmountKrw)
                ps.setLong(10, calc.necessaryExpenseKrw)
                ps.setLong(11, calc.taxableBaseKrw)
                ps.setLong(12, calc.nationalTaxKrw)
                ps.setLong(13, calc.localTaxKrw)
                ps.setLong(14, calc.netPayableKrw)
                ps.setBoolean(15, calc.smallAmountExempt)
                if (calc.exemptReason == WithholdingExemptReason.NONE) {
                    ps.setNull(16, java.sql.Types.VARCHAR)
                } else {
                    ps.setString(16, calc.exemptReason.name)
                }
                ps.setObject(17, eventId)
                ps.setObject(18, actId)
                ps.executeUpdate()
            }
            resolvedWithholdingId = generatedWithholdingId
        }

        val eventId = submitRes.eventId!!
        val finalWithholdingId = resolvedWithholdingId ?: lookupWithholdingIdByEvent(req.entityId, eventId)
        return ContractorWithholdingPostResult(
            withholdingId = finalWithholdingId,
            eventId = eventId,
            t3ActId = submitRes.t3ActId,
            calculation = calc,
        )
    }

    private fun lookupWithholdingIdByEvent(entityId: EntityId, eventId: UUID): UUID {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT withholding_id FROM l1_acct.contractor_withholding_ledger WHERE entity_id = ? AND event_id = ? LIMIT 1",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, eventId)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) throw Layer0Error("ERR_EVENT_NOT_FOUND", "Withholding row missing for event $eventId")
                    return rs.getObject(1) as UUID
                }
            }
        }
    }

    private fun assertPiiSubjectExists(conn: Connection, entityId: EntityId, piiSubjectToken: String) {
        conn.prepareStatement(
            "SELECT 1 FROM pii_vault.person_pii WHERE entity_id = ? AND pii_token_id = ? AND vault_state = 'ACTIVE'",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, piiSubjectToken)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error(
                        "ERR_CONTRACTOR_PII_TOKEN_MISSING",
                        "Contractor pii_subject_token '$piiSubjectToken' not found active in pii_vault.person_pii",
                    )
                }
            }
        }
    }

    private fun lookupAuthorityActId(conn: Connection, entityId: EntityId, period: PeriodId, eventId: UUID): UUID {
        conn.prepareStatement(
            "SELECT authority_act_id FROM event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, period.value)
            ps.setObject(3, eventId)
            ps.executeQuery().use { rs ->
                rs.next()
                return rs.getObject(1) as UUID
            }
        }
    }
}
