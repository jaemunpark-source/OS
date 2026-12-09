package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.WriteGate
import java.math.BigInteger
import java.sql.Timestamp
import java.time.DayOfWeek
import java.time.Instant
import java.time.LocalDate
import java.time.YearMonth
import java.time.ZoneId
import java.time.temporal.ChronoUnit
import java.util.UUID
import kotlin.math.abs

enum class Sw00ExecutionMode {
    FIRM1_SHADOW_SCOPED,
    NON_SHADOW_FREE_SCAN,
}

enum class BouncerTier { GREEN, YELLOW, RED }

enum class ReportingTier {
    TIER1_SETTLED_HARD_WON,
    TIER2_WORKING_CAPITAL_SPEED,
    TIER3_STATUTORY_CONTROL_FLOOR,
    TIER4_STATEMENT_BRIDGE,
}

data class Sw00BankStatementRow(
    val bankTxRef: String,
    val txDate: LocalDate,
    val counterpartyCode: String,
    val depositKrw: Long,
    val withdrawalKrw: Long,
    val memo: String = "",
)

data class Sw00BouncerScore(
    val tier: BouncerTier,
    val abstainedForLumpedBooks: Boolean,
    val joinableRateBps: Int,
    val lumpedSummaryRateBps: Int,
    val unexplainedResidualRateBps: Int,
    val totalVouchers: Int,
    val joinableVouchers: Int,
    val lumpedVouchers: Int,
    val residualVouchers: Int,
    val trialBalanceDriftKrw: Long,
    val reasons: List<String>,
)

data class Sw00DiagnosticFinding(
    val findingId: UUID = UUID.randomUUID(),
    val workflowRowNo: Int,
    val workflowCode: String,
    val reportingTier: ReportingTier,
    val sourceDocId: String,
    val amountKrw: Long,
    val lagDays: Int? = null,
    val isMisconductOrStatutory: Boolean = false,
    val collapsedByBrakeB: Boolean = false,
    val brakeBClusterKey: String? = null,
    val detail: Map<String, Any?> = emptyMap(),
)

data class BrakeBClusterCard(
    val clusterKey: String,
    val collapsedCount: Int,
    val sampleDocIds: List<String>,
)

data class Sw00FinancialBridge(
    val totalDebitKrw: Long,
    val totalCreditKrw: Long,
    val trialBalanceDriftKrw: Long,
    val accountNetBalancesKrw: Map<String, Long>,
    val revenueKrw: Long,
    val cogsKrw: Long,
    val sgaKrw: Long,
    val ebitKrw: Long,
    val arNetKrw: Long,
    val inventoryNetKrw: Long,
    val apNetKrw: Long,
    val cashNetKrw: Long,
    val workingCapitalNetKrw: Long,
    val bankReconVarianceKrw: Long,
)

data class Sw00ScanResult(
    val scanId: UUID,
    val entityId: EntityId,
    val erpProfile: Sw00ErpProfile,
    val zeroPiiCertificate: Sw00ZeroPiiCertificate,
    val audienceRoles: Set<Sw00AudienceRole>,
    val bouncer: Sw00BouncerScore,
    val totalLineCount: Int,
    val workflowsExecuted: List<Int>,
    val findings: List<Sw00DiagnosticFinding>,
    val brakeBClusters: List<BrakeBClusterCard>,
    val tier1SettledHardWonKrw: Long,
    val tier2WorkingCapitalKrw: Long,
    val tier3ControlExposureKrw: Long,
    val tier4StatementBridgeKrw: Long,
    val financialBridge: Sw00FinancialBridge,
    val buyerSafeSummaryKo: String,
    val scorecardSha256: String,
    val scannedAtUtc: Instant,
    val discoveredProfileId: String? = null,
) {
    fun effectiveProfileId(): String = discoveredProfileId ?: erpProfile.name
}

object KoreanStatutoryCalendar {
    // 2025-2026 Korean public holidays (statutory + substitute holidays) for 국세기본법 §5 deadline shifts.
    private val KR_HOLIDAYS: Set<LocalDate> = setOf(
        // 2025
        LocalDate.of(2025, 1, 1),
        LocalDate.of(2025, 1, 28), LocalDate.of(2025, 1, 29), LocalDate.of(2025, 1, 30),
        LocalDate.of(2025, 3, 1), LocalDate.of(2025, 3, 3),
        LocalDate.of(2025, 5, 5), LocalDate.of(2025, 5, 6),
        LocalDate.of(2025, 6, 6),
        LocalDate.of(2025, 8, 15),
        LocalDate.of(2025, 10, 3), LocalDate.of(2025, 10, 5), LocalDate.of(2025, 10, 6),
        LocalDate.of(2025, 10, 7), LocalDate.of(2025, 10, 8), LocalDate.of(2025, 10, 9),
        LocalDate.of(2025, 12, 25),
        // 2026
        LocalDate.of(2026, 1, 1),
        LocalDate.of(2026, 2, 16), LocalDate.of(2026, 2, 17), LocalDate.of(2026, 2, 18),
        LocalDate.of(2026, 3, 1), LocalDate.of(2026, 3, 2),
        LocalDate.of(2026, 5, 5), LocalDate.of(2026, 5, 24), LocalDate.of(2026, 5, 25),
        LocalDate.of(2026, 6, 6),
        LocalDate.of(2026, 8, 15), LocalDate.of(2026, 8, 17),
        LocalDate.of(2026, 9, 24), LocalDate.of(2026, 9, 25), LocalDate.of(2026, 9, 26),
        LocalDate.of(2026, 10, 3), LocalDate.of(2026, 10, 5), LocalDate.of(2026, 10, 9),
        LocalDate.of(2026, 12, 25),
    )

    fun isWeekendOrHoliday(date: LocalDate): Boolean =
        date.dayOfWeek == DayOfWeek.SATURDAY || date.dayOfWeek == DayOfWeek.SUNDAY || date in KR_HOLIDAYS

    fun nextBusinessDay(date: LocalDate): LocalDate {
        var cur = date
        while (isWeekendOrHoliday(cur)) {
            cur = cur.plusDays(1)
        }
        return cur
    }

    /**
     * 부가가치세법 §34(1) + 국세기본법 §5: 10th of next month, shifted forward if weekend or Korean public holiday.
     */
    fun etax10thCliffDeadline(supplyDate: LocalDate): LocalDate {
        val nextMonth10 = YearMonth.from(supplyDate).plusMonths(1).atDay(10)
        return nextBusinessDay(nextMonth10)
    }

    /**
     * 부가가치세법 시행령 §70(1) 제4호: 25 days after end of VAT taxable period (Jun 30 / Dec 31), holiday-adjusted.
     */
    fun postLocalLcDeadline(supplyDate: LocalDate): LocalDate {
        val periodEnd = if (supplyDate.monthValue <= 6) {
            LocalDate.of(supplyDate.year, 6, 30)
        } else {
            LocalDate.of(supplyDate.year, 12, 31)
        }
        return nextBusinessDay(periodEnd.plusDays(25))
    }
}

object Sw00FreeScanAnalyzer {
    val DAY1_WORKFLOW_ROWS: List<Int> = listOf(4, 5, 6, 13, 14, 15, 16, 22, 29, 32, 36, 37)

    private val RESTRICTED_CARD_MERCHANTS = listOf("골프", "유흥", "단란주점", "카지노", "룸살롱", "GOLF", "BAR", "CASINO")
    private val NO_EVIDENCE_MARKERS = setOf("", "NONE", "SIMPLE_RECEIPT", "간이영수증", "무증빙", "영수증미수취")
    private val INTERNAL_CODE_LEAK_PATTERNS = listOf(
        Regex("""\bSW00\b"""),
        Regex("""\bWF\d{2}_"""),
        Regex("""\bFN\d{2}_"""),
        Regex("""\bTX\d{2}_"""),
        Regex("""\bSL\d{2}_"""),
        Regex("""\bAI_WKCARD\w*\b"""),
        Regex("""\bWR-01\b"""),
        Regex("""\bCS-021\b"""),
        Regex("""\bEX-H04\b"""),
        Regex("""\bIN10\b"""),
        Regex("""\bIN07B\b"""),
        Regex("""\bSpec\s*4[A-E]\b""", RegexOption.IGNORE_CASE),
        Regex("""\br16[a-c]\b"""),
        Regex("""\bB-07\b"""),
        Regex("""\bG9\b"""),
    )

    private const val CORP_TAX_116_THRESHOLD_KRW = 30_000L
    private const val CARD_SPLIT_CAP_KRW = 500_000L
    private const val BRAKE_B_COLLAPSE_FLOOR = 3

    private fun buildVoucherDateDisambiguator(lines: List<NormalizedJournalLine>): Map<String, Set<LocalDate>> =
        lines.groupBy { it.voucherNo }.mapValues { (_, ls) -> ls.map { it.postingDate }.toSet() }

    private fun disambiguatedVoucherDocId(
        postingDate: LocalDate,
        voucherNo: String,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
    ): String {
        if ((datesByVoucherNo[voucherNo]?.size ?: 0) <= 1) {
            return voucherNo
        }
        val standard = "$postingDate:$voucherNo"
        // M-05: Keep user-visible disambiguated ID strictly injective even if another voucherNo literally equals "YYYY-MM-DD:V".
        return if (standard !in datesByVoucherNo) standard else "$postingDate#$voucherNo"
    }

    private fun disambiguatedVoucherDocId(
        line: NormalizedJournalLine,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
    ): String = disambiguatedVoucherDocId(line.postingDate, line.voucherNo, datesByVoucherNo)

    private fun groupByDateAndVoucher(
        lines: List<NormalizedJournalLine>,
    ): Map<Pair<LocalDate, String>, List<NormalizedJournalLine>> {
        // M-05: Group internally strictly by typed Pair<LocalDate, String> so delimiter chars in voucherNo can NEVER collide.
        val grouped = linkedMapOf<Pair<LocalDate, String>, MutableList<NormalizedJournalLine>>()
        for (line in lines) {
            val key = line.postingDate to line.voucherNo
            grouped.getOrPut(key) { mutableListOf() }.add(line)
        }
        return grouped
    }

    fun evaluateBouncer(ledger: Sw00NormalizedLedger): Sw00BouncerScore {
        // CG4 Major #8(a) & M-05: Group vouchers by typed (postingDate, voucherNo) pair.
        val byVoucher = groupByDateAndVoucher(ledger.lines)
        val totalVouchers = byVoucher.size
        var lumpedVouchers = 0
        var joinableVouchers = 0
        var residualVouchers = 0
        var unbalancedVouchers = 0

        for ((vKey, vLines) in byVoucher) {
            val vLabel = "${vKey.first}|${vKey.second}"
            val vDr = vLines.sumOfExactKrw("bouncer.vDr@$vLabel") { it.debitKrw }
            val vCr = vLines.sumOfExactKrw("bouncer.vCr@$vLabel") { it.creditKrw }
            if (vDr != vCr) {
                unbalancedVouchers++
            }
            val isLumped = vLines.any { it.isLumpedSummary }
            val isJoinable = !isLumped && vLines.all { it.isJoinable }
            when {
                isLumped -> lumpedVouchers++
                isJoinable -> joinableVouchers++
                else -> residualVouchers++
            }
        }

        val joinableBps = if (totalVouchers == 0) 0 else ((joinableVouchers.toLong() * 10_000L) / totalVouchers).toInt()
        // G4-B08: Use ceiling rounding for lumpedBps/residualBps + exact cross-multiplication so 77/513 (15.0097% > 15%)
        // reports 1501 bps, abstains unconditionally, and aligns with DB CHECK (lumped_summary_rate_bps <= 1500 OR ...).
        val lumpedBps = if (totalVouchers == 0 || lumpedVouchers == 0) {
            0
        } else {
            ((lumpedVouchers.toLong() * 10_000L + totalVouchers.toLong() - 1L) / totalVouchers.toLong()).toInt()
        }
        val residualBps = if (totalVouchers == 0 || residualVouchers == 0) {
            0
        } else {
            ((residualVouchers.toLong() * 10_000L + totalVouchers.toLong() - 1L) / totalVouchers.toLong()).toInt()
        }
        val totalDr = ledger.lines.sumOfExactKrw("bouncer.totalDr") { it.debitKrw }
        val totalCr = ledger.lines.sumOfExactKrw("bouncer.totalCr") { it.creditKrw }
        val tbDrift = subtractExactKrw(totalDr, totalCr, "bouncer.tbDrift")
        val abstained = totalVouchers > 0 && (lumpedVouchers.toLong() * 10_000L > totalVouchers.toLong() * 1500L)

        val reasons = mutableListOf<String>()
        if (tbDrift != 0L) reasons.add("TRIAL_BALANCE_BREAK:${absExactKrw(tbDrift, "bouncer.absDrift")}_KRW")
        if (unbalancedVouchers > 0) reasons.add("UNBALANCED_VOUCHERS:$unbalancedVouchers")
        if (abstained) reasons.add("LUMPED_TAX_AGENT_BOOKS_ABSTAIN:${lumpedBps}_BPS")
        if (joinableBps < 8000) reasons.add("LOW_JOINABILITY:${joinableBps}_BPS")
        if (residualBps > 800) reasons.add("HIGH_UNEXPLAINED_RESIDUAL:${residualBps}_BPS")

        val tier = when {
            tbDrift != 0L || unbalancedVouchers > 0 || abstained || joinableBps < 8000 || residualBps > 800 -> BouncerTier.RED
            joinableBps < 9200 || lumpedBps > 500 || residualBps > 300 -> {
                if (joinableBps < 9200) reasons.add("MODERATE_JOINABILITY:${joinableBps}_BPS")
                if (lumpedBps > 500) reasons.add("MODERATE_LUMPED_BOOKS:${lumpedBps}_BPS")
                if (residualBps > 300) reasons.add("MODERATE_RESIDUAL:${residualBps}_BPS")
                BouncerTier.YELLOW
            }
            else -> {
                reasons.add("CLEAN_JOINABLE_AND_BALANCED")
                BouncerTier.GREEN
            }
        }

        return Sw00BouncerScore(
            tier = tier,
            abstainedForLumpedBooks = abstained,
            joinableRateBps = joinableBps,
            lumpedSummaryRateBps = lumpedBps,
            unexplainedResidualRateBps = residualBps,
            totalVouchers = totalVouchers,
            joinableVouchers = joinableVouchers,
            lumpedVouchers = lumpedVouchers,
            residualVouchers = residualVouchers,
            trialBalanceDriftKrw = tbDrift,
            reasons = reasons,
        )
    }

    private val KST_ZONE: ZoneId = ZoneId.of("Asia/Seoul")

    fun analyze(
        artifact: Sw00ScrubbedArtifact,
        audienceRoles: Set<Sw00AudienceRole> = setOf(Sw00AudienceRole.CFO, Sw00AudienceRole.ACCOUNTING_MANAGER),
        bankStatements: List<Sw00BankStatementRow> = emptyList(),
        asOfDate: LocalDate? = null,
        profileOverride: Sw00ErpProfile? = null,
        nowUtc: Instant = Instant.now(),
        frozenMapper: FrozenDeterministicErpMapper? = null,
        resolvedClusterKeys: Set<String> = emptySet(),
        unseenSchemaFallback: ((Sw00ScrubbedArtifact) -> Sw00NormalizedLedger)? = null,
        shadowScope: Firm1ShadowScopeConfig? = null,
        workflowCode: String = Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
        verifierKey: ByteArray? = null,
    ): Sw00ScanResult {
        // G2-M11: Derive default asOfDate from nowUtc in Asia/Seoul (KST) instead of hardcoded 2026-12-05.
        val effectiveAsOfDate = asOfDate ?: nowUtc.atZone(KST_ZONE).toLocalDate()
        if (shadowScope != null) {
            Bt05ShadowScopeGate.assertSourceFileWithinShadowScope(
                scope = shadowScope,
                entityId = artifact.certificate.entityId,
                fileName = artifact.fileName,
                contentBytes = artifact.scrubbedBytes,
                workflowCode = workflowCode,
            )
        }
        if (audienceRoles.isEmpty() || !audienceRoles.all { it == Sw00AudienceRole.CFO || it == Sw00AudienceRole.ACCOUNTING_MANAGER }) {
            throw OnboardingError(
                "ERR_SW00_PRIVATE_AUDIENCE_VIOLATION",
                "WR-01 restricts SW00 scan audience strictly to CFO and ACCOUNTING_MANAGER",
            )
        }
        // CG4-OB-B05(e): Enforce Room-1 zero-PII air-lock on bankStatements feed before analysis/persistence.
        Sw00LocalPiiScrubber.assertZeroRawPiiInBankStatements(bankStatements)

        val ledger = if (frozenMapper != null) {
            Bt17UnseenSchemaMapper.applyFrozenMapper(artifact, frozenMapper, verifierKey = verifierKey)
        } else {
            Sw00ErpNormalizer.normalizeScrubbedArtifact(
                artifact = artifact,
                profileOverride = profileOverride,
                unseenSchemaFallback = unseenSchemaFallback,
                verifierKey = verifierKey,
            )
        }
        if (shadowScope != null) {
            Bt05ShadowScopeGate.assertJournalLinesWithinShadowScope(shadowScope, ledger.lines)
        }
        val bouncer = evaluateBouncer(ledger)
        val rawFindings = mutableListOf<Sw00DiagnosticFinding>()
        val datesByVoucherNo = buildVoucherDateDisambiguator(ledger.lines)
        val byVoucher = groupByDateAndVoucher(ledger.lines)

        // --- Workflow 4: Duplicate AP payments (same counterparty + same amount within <=7d OR duplicate taxInvoiceRef) ---
        detectWorkflow04DuplicatePayments(byVoucher, datesByVoucherNo, rawFindings)

        // --- Workflow 5: Overbill / VAT math variance (supply * 10% != vat beyond ₩10 rounding, or supply+vat != total) ---
        detectWorkflow05OverbillVatMath(byVoucher, datesByVoucherNo, rawFindings)

        // --- Workflow 6: 부가세법 §34(1) + 국세기본법 §5 holiday-adjusted 10th-cliff late e-tax trap ---
        detectWorkflow06Vat10thCliff(byVoucher, datesByVoucherNo, rawFindings)

        // --- Workflow 13: 부가세법 시행령 §70(1) amended e-tax dating traps ---
        detectWorkflow13AmendedEtaxDating(byVoucher, datesByVoucherNo, rawFindings)

        // --- Workflow 14: Overdue AR aging (>0 days past dueDate with unpaid receivable) ---
        detectWorkflow14OverdueAr(ledger.lines, datesByVoucherNo, effectiveAsOfDate, rawFindings)

        // --- Workflow 15: Early AP payout (>=7 days before dueDate without discount) ---
        detectWorkflow15EarlyApPayout(ledger.lines, datesByVoucherNo, rawFindings)

        // --- Workflow 16: Cash/Bank tie-out vs external bank statement (strictly Tier 4 Statement Bridge) ---
        val bankReconVarianceKrw = detectWorkflow16BankRecon(ledger.lines, datesByVoucherNo, bankStatements, rawFindings)

        // --- Workflow 22: 법인세법 §116 >₩30,000 missing qualifying evidence (2% statutory penalty exposure) ---
        detectWorkflow22MissingEvidence(ledger.lines, datesByVoucherNo, rawFindings)

        // --- Workflow 29: 하도급법 §13 60-day payment cap breach ---
        detectWorkflow29Subcontract60d(ledger.lines, datesByVoucherNo, effectiveAsOfDate, rawFindings)

        // --- Workflow 32: Corporate card traps (weekend/holiday, late-night, golf/bar, same-day split billing) ---
        detectWorkflow32CorpCardAnomalies(ledger.lines, datesByVoucherNo, rawFindings)

        // --- Workflow 36: 의제매입세액 (4/104 integer floor, Tier 3) + 상법 §398 unapproved related-party check ---
        detectWorkflow36DeemedVatAndComm398(ledger.lines, datesByVoucherNo, rawFindings)

        // --- Workflow 37: Exact ₩0 Trial Balance, Account-Level P&L (EBIT) & Working-Capital Bridge ---
        val rawBridge = computeWorkflow37FinancialBridge(ledger.lines, byVoucher, datesByVoucherNo, bankReconVarianceKrw, rawFindings)

        // Wire Seam 2 ConventionClusterDeduplicator into production SW00 analyzer (Brake B routine convention collapse).
        collectRoutineConventionFindings(ledger.lines, datesByVoucherNo, rawFindings)
        val dedupeReport = ConventionClusterDeduplicator.deduplicateFindings(
            rawFindings = rawFindings,
            resolvedClusterKeys = resolvedClusterKeys,
            recurringClusterFloor = BRAKE_B_COLLAPSE_FLOOR,
        )
        val rawActiveFindings = dedupeReport.activeDefectFlagsAfterDedupe
        val brakeBClusters = dedupeReport.clustersDetected.map { c ->
            BrakeBClusterCard(
                clusterKey = c.clusterKey,
                collapsedCount = c.collapsedRowCount,
                sampleDocIds = c.sampleDocIds.take(3),
            )
        }

        // Strictly unblended 4-tier sums with zero cross-tier or intra-tier double-counting across Tiers 1/2/3.
        // G4-M08(a): Include member voucher doc IDs from Tier-1 split clusters (e.g. WF32 detail["vouchers"]) in tier1ExcludedDocs
        // so Tier-2 (WF15) and Tier-3 never double-count vouchers already captured inside a Tier-1 split cluster!
        val tier1ByDoc = linkedMapOf<String, Long>()
        val tier1ExcludedDocs = linkedSetOf<String>()
        for (f in rawActiveFindings) {
            if (f.reportingTier == ReportingTier.TIER1_SETTLED_HARD_WON) {
                val prev = tier1ByDoc[f.sourceDocId] ?: 0L
                tier1ByDoc[f.sourceDocId] = maxOf(prev, f.amountKrw)
                tier1ExcludedDocs.add(f.sourceDocId)
                val memberVouchers = f.detail["vouchers"] as? Collection<*>
                memberVouchers?.forEach { v -> if (v != null) tier1ExcludedDocs.add(v.toString()) }
            }
        }
        val tier2ByDoc = linkedMapOf<Triple<String, String, Int?>, Long>()
        val tier2BaseDocs = linkedSetOf<String>()
        for (f in rawActiveFindings) {
            val baseDocId = f.detail["base_voucher_doc_id"]?.toString() ?: f.sourceDocId
            val disambigLineNo = f.detail["disambiguated_line_no"] as? Int
            val tierKey = Triple(f.sourceDocId, baseDocId, disambigLineNo)
            if (f.reportingTier == ReportingTier.TIER2_WORKING_CAPITAL_SPEED &&
                baseDocId !in tier1ExcludedDocs &&
                (disambigLineNo != null || f.sourceDocId !in tier1ExcludedDocs)
            ) {
                val prev = tier2ByDoc[tierKey] ?: 0L
                tier2ByDoc[tierKey] = maxOf(prev, f.amountKrw)
                tier2BaseDocs.add(baseDocId)
            }
        }
        // D4-m02: Key Tier-3 deduplication by non-colliding Triple(sourceDocId, baseDocId, disambiguatedLineNo)
        // so a separate voucher literally named "V:L2" NEVER collides with WF22/WF36's disambiguated line key!
        val tier3ByDoc = linkedMapOf<Triple<String, String, Int?>, Long>()
        var tier4Sum = 0L
        for (f in rawActiveFindings) {
            val baseDocId = f.detail["base_voucher_doc_id"]?.toString() ?: f.sourceDocId
            val disambigLineNo = f.detail["disambiguated_line_no"] as? Int
            val tierKey = Triple(f.sourceDocId, baseDocId, disambigLineNo)
            when (f.reportingTier) {
                ReportingTier.TIER1_SETTLED_HARD_WON, ReportingTier.TIER2_WORKING_CAPITAL_SPEED -> Unit
                ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR -> {
                    if (baseDocId !in tier1ExcludedDocs &&
                        (disambigLineNo != null || f.sourceDocId !in tier1ExcludedDocs) &&
                        baseDocId !in tier2BaseDocs &&
                        tierKey !in tier2ByDoc
                    ) {
                        val prev = tier3ByDoc[tierKey] ?: 0L
                        tier3ByDoc[tierKey] = maxOf(prev, f.amountKrw)
                    }
                }
                ReportingTier.TIER4_STATEMENT_BRIDGE -> {
                    tier4Sum = addExactKrw(tier4Sum, f.amountKrw, "analyze.tier4Sum")
                }
            }
        }
        val rawTier1Sum = tier1ByDoc.values.fold(0L) { acc, v -> addExactKrw(acc, v, "analyze.tier1Sum") }
        val rawTier2Sum = tier2ByDoc.values.fold(0L) { acc, v -> addExactKrw(acc, v, "analyze.tier2Sum") }
        val rawTier3Sum = tier3ByDoc.values.fold(0L) { acc, v -> addExactKrw(acc, v, "analyze.tier3Sum") }

        // M-08 & CG4-OB-B06: On BouncerTier.RED / ABSTAIN, zero headline Tier 1-3 totals, zero ALL bridge P&L/WC/cash
        // metrics (`workingCapitalNetKrw`, `cashNetKrw`, `ebitKrw`, etc.), AND zero/suppress monetary amounts & detail
        // figures on all Tier 1-3 findings BEFORE hashing, rendering, returning, or persisting.
        val isRed = bouncer.tier == BouncerTier.RED || bouncer.abstainedForLumpedBooks
        val tier1Sum = if (isRed) 0L else rawTier1Sum
        val tier2Sum = if (isRed) 0L else rawTier2Sum
        val tier3Sum = if (isRed) 0L else rawTier3Sum
        val bridge = if (isRed) {
            rawBridge.copy(
                accountNetBalancesKrw = emptyMap(),
                revenueKrw = 0L,
                cogsKrw = 0L,
                sgaKrw = 0L,
                ebitKrw = 0L,
                arNetKrw = 0L,
                inventoryNetKrw = 0L,
                apNetKrw = 0L,
                cashNetKrw = 0L,
                workingCapitalNetKrw = 0L,
            )
        } else {
            rawBridge
        }
        val redSafeDetailKeys = setOf(
            "reason", "bouncer_tier", "statute", "anomalies", "recon_gap_kind",
            "gap_kind", "violation", "amend_reason_code", "account_code", "evidence_type",
            "base_voucher_doc_id", "already_counted_in_tier1",
        )
        val findings = if (isRed) {
            rawActiveFindings.map { f ->
                if (f.reportingTier == ReportingTier.TIER4_STATEMENT_BRIDGE) {
                    f
                } else {
                    // G4-M08(b): Strict allowlist of safe structural detail keys on RED/ABSTAIN scans
                    // (suppresses monetary figures AND free-text fields such as WF32 merchant_category).
                    val sanitizedDetail = f.detail.filterKeys { it in redSafeDetailKeys } +
                        ("monetary_suppressed_for_red_bouncer" to true)
                    f.copy(amountKrw = 0L, detail = sanitizedDetail)
                }
            }
        } else {
            rawActiveFindings
        }

        val resolvedDiscoveredProfileId = ledger.discoveredProfileId ?: artifact.certificate.discoveredProfileId
        val effectiveProfileName = resolvedDiscoveredProfileId ?: ledger.erpProfile.name

        val summaryKo = renderBuyerSafeSummary(
            entityId = artifact.certificate.entityId,
            effectiveProfileName = effectiveProfileName,
            bouncer = bouncer,
            bridge = bridge,
            tier1Won = tier1Sum,
            tier2Won = tier2Sum,
            tier3Won = tier3Sum,
            tier4Won = tier4Sum,
            findingCount = findings.size,
        )
        assertBuyerSafeCopy(summaryKo)

        val scorecardSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                linkedMapOf(
                    "scan_id" to artifact.certificate.scanId.toString(),
                    "entity_id" to artifact.certificate.entityId.value,
                    "erp_profile" to effectiveProfileName,
                    "zero_pii_cert_sha256" to artifact.certificate.certificateSha256,
                    "bouncer_tier" to bouncer.tier.name,
                    "joinable_rate_bps" to bouncer.joinableRateBps,
                    "lumped_summary_rate_bps" to bouncer.lumpedSummaryRateBps,
                    "unexplained_residual_rate_bps" to bouncer.unexplainedResidualRateBps,
                    "trial_balance_drift_krw" to bridge.trialBalanceDriftKrw,
                    "tier1_krw" to tier1Sum,
                    "tier2_krw" to tier2Sum,
                    "tier3_krw" to tier3Sum,
                    "tier4_krw" to tier4Sum,
                    "ebit_krw" to bridge.ebitKrw,
                    "working_capital_net_krw" to bridge.workingCapitalNetKrw,
                    "cash_net_krw" to bridge.cashNetKrw,
                    "workflows_executed" to DAY1_WORKFLOW_ROWS,
                ),
            ),
        )

        return Sw00ScanResult(
            scanId = artifact.certificate.scanId,
            entityId = artifact.certificate.entityId,
            erpProfile = ledger.erpProfile,
            zeroPiiCertificate = artifact.certificate,
            audienceRoles = audienceRoles,
            bouncer = bouncer,
            totalLineCount = ledger.lines.size,
            workflowsExecuted = DAY1_WORKFLOW_ROWS,
            findings = findings,
            brakeBClusters = brakeBClusters,
            tier1SettledHardWonKrw = tier1Sum,
            tier2WorkingCapitalKrw = tier2Sum,
            tier3ControlExposureKrw = tier3Sum,
            tier4StatementBridgeKrw = tier4Sum,
            financialBridge = bridge,
            buyerSafeSummaryKo = summaryKo,
            scorecardSha256 = scorecardSha,
            scannedAtUtc = nowUtc,
            discoveredProfileId = resolvedDiscoveredProfileId,
        )
    }

    private fun detectWorkflow04DuplicatePayments(
        byVoucher: Map<Pair<LocalDate, String>, List<NormalizedJournalLine>>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        findings: MutableList<Sw00DiagnosticFinding>,
    ) {
        data class ApPayout(val vKey: Pair<LocalDate, String>, val docId: String, val date: LocalDate, val cp: String, val amount: Long, val taxRef: String)
        val payouts = mutableListOf<ApPayout>()
        for ((vKey, lines) in byVoucher) {
            val vNo = disambiguatedVoucherDocId(vKey.first, vKey.second, datesByVoucherNo)
            val apClearingLines = lines.filter { KoreanAccountClassifier.isAccountsPayable(it) && it.debitKrw > 0L }
            val cashOutLines = lines.filter { KoreanAccountClassifier.isBankDepositAccount(it) && it.creditKrw > 0L }
            if (apClearingLines.isNotEmpty() && cashOutLines.isNotEmpty()) {
                val cp = apClearingLines.first().counterpartyCode
                val amt = apClearingLines.sumOfExactKrw("wf04.amt@$vNo") { it.debitKrw }
                val dt = apClearingLines.first().paidDate ?: apClearingLines.first().postingDate
                val taxRef = lines.firstOrNull { it.taxInvoiceRef.isNotBlank() }?.taxInvoiceRef ?: ""
                if (cp.isNotBlank() && amt > 0L) {
                    payouts.add(ApPayout(vKey, vNo, dt, cp, amt, taxRef))
                }
            }
        }
        val sorted = payouts.sortedWith(compareBy<ApPayout> { it.date }.thenBy { it.docId })
        val seenByCpAmt = linkedMapOf<Pair<String, Long>, ApPayout>()
        val seenByTaxRef = linkedMapOf<String, ApPayout>()

        for (p in sorted) {
            val prevSameTax = if (p.taxRef.isNotBlank()) seenByTaxRef[p.taxRef] else null
            val prevSameCpAmt = seenByCpAmt[p.cp to p.amount]
            val isDupTax = prevSameTax != null && prevSameTax.vKey != p.vKey
            val isDupWindow = prevSameCpAmt != null &&
                prevSameCpAmt.vKey != p.vKey &&
                abs(ChronoUnit.DAYS.between(prevSameCpAmt.date, p.date)) <= 7L
            if (isDupTax || isDupWindow) {
                val original = prevSameTax ?: prevSameCpAmt!!
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 4,
                        workflowCode = "WF04_DUPLICATE_PAYMENT",
                        reportingTier = ReportingTier.TIER1_SETTLED_HARD_WON,
                        sourceDocId = p.docId,
                        amountKrw = p.amount,
                        isMisconductOrStatutory = true,
                        detail = mapOf(
                            "duplicate_of_voucher" to original.docId,
                            "counterparty_code" to p.cp,
                            "tax_invoice_ref" to p.taxRef,
                        ),
                    ),
                )
            }
            // G3-M03(d): Always advance seenByCpAmt to the latest payout date so rolling <=7d chains (e.g. Nov 1/7/13) are caught!
            seenByCpAmt[p.cp to p.amount] = p
            if (p.taxRef.isNotBlank()) seenByTaxRef.putIfAbsent(p.taxRef, p)
        }
    }

    private fun detectWorkflow05OverbillVatMath(
        byVoucher: Map<Pair<LocalDate, String>, List<NormalizedJournalLine>>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        findings: MutableList<Sw00DiagnosticFinding>,
    ) {
        for ((vKey, lines) in byVoucher) {
            val vNo = disambiguatedVoucherDocId(vKey.first, vKey.second, datesByVoucherNo)
            val taxLine = lines.firstOrNull { it.supplyAmountKrw != null && it.vatAmountKrw != null } ?: continue
            val evUpper = taxLine.evidenceType.uppercase()
            // G3-M03(a): Skip deemed-input-VAT vouchers (`의제매입`, 4/104 handled by WF36 Tier-3) so they are not misclassified as 10% VAT overbill in WF05 Tier-1!
            if (lines.any { it.isDeemedVatEligible } ||
                evUpper.contains("ZERO") || evUpper.contains("영세") ||
                evUpper.contains("EXEMPT") || evUpper.contains("면세") ||
                evUpper.contains("의제매입") || taxLine.memo.contains("의제매입")
            ) {
                continue
            }
            val supply = taxLine.supplyAmountKrw!!
            val vat = taxLine.vatAmountKrw!!
            val expectedVat = supply / 10L
            val vatDiff = absExactKrw(subtractExactKrw(vat, expectedVat, "wf05.vatDiff@$vNo"), "wf05.absVatDiff@$vNo")
            val voucherTotal = lines.sumOfExactKrw("wf05.voucherTotal@$vNo") { it.debitKrw }
            val expectedTotal = addExactKrw(supply, vat, "wf05.expectedTotal@$vNo")
            val totalDiff = if (voucherTotal > 0L && expectedTotal > 0L) {
                absExactKrw(subtractExactKrw(voucherTotal, expectedTotal, "wf05.totalDiff@$vNo"), "wf05.absTotalDiff@$vNo")
            } else {
                0L
            }

            if (vatDiff > 10L || (lines.any { KoreanAccountClassifier.isVatAccount(it) } && totalDiff > 10L)) {
                val variance = maxOf(vatDiff, totalDiff)
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 5,
                        workflowCode = "WF05_OVERBILL_ALIAS_VARIANCE",
                        reportingTier = ReportingTier.TIER1_SETTLED_HARD_WON,
                        sourceDocId = vNo,
                        amountKrw = variance,
                        isMisconductOrStatutory = true,
                        detail = mapOf(
                            "supply_krw" to supply,
                            "stated_vat_krw" to vat,
                            "expected_vat_krw" to expectedVat,
                            "voucher_debit_total_krw" to voucherTotal,
                        ),
                    ),
                )
            }
        }
    }

    private fun detectWorkflow06Vat10thCliff(
        byVoucher: Map<Pair<LocalDate, String>, List<NormalizedJournalLine>>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        findings: MutableList<Sw00DiagnosticFinding>,
    ) {
        for ((vKey, lines) in byVoucher) {
            val vNo = disambiguatedVoucherDocId(vKey.first, vKey.second, datesByVoucherNo)
            val taxLine = lines.firstOrNull {
                it.supplyDate != null &&
                    (it.evidenceType.contains("TAX", ignoreCase = true) || it.evidenceType.contains("세금계산서")) &&
                    it.amendReasonCode.isBlank()
            } ?: continue
            val deadline = KoreanStatutoryCalendar.etax10thCliffDeadline(taxLine.supplyDate!!)
            if (taxLine.postingDate.isAfter(deadline)) {
                val lateDays = ChronoUnit.DAYS.between(deadline, taxLine.postingDate).toInt()
                val supply = taxLine.supplyAmountKrw
                    ?: lines.filter { !KoreanAccountClassifier.isVatAccount(it) && it.debitKrw > 0L }
                        .sumOfExactKrw("wf06.supply@$vNo") { it.debitKrw }
                // Late issuance penalty exposure (1% supply amount statutory floor reported in Tier 3, never Tier 1).
                val penaltyExposure = absExactKrw(supply, "wf06.absSupply@$vNo") / 100L
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 6,
                        workflowCode = "WF06_VAT_10TH_CLIFF_TRAP",
                        reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
                        sourceDocId = vNo,
                        amountKrw = penaltyExposure,
                        lagDays = lateDays,
                        isMisconductOrStatutory = true,
                        detail = mapOf(
                            "supply_date" to taxLine.supplyDate.toString(),
                            "statutory_deadline" to deadline.toString(),
                            "issued_date" to taxLine.postingDate.toString(),
                        ),
                    ),
                )
            }
        }
    }

    private fun detectWorkflow13AmendedEtaxDating(
        byVoucher: Map<Pair<LocalDate, String>, List<NormalizedJournalLine>>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        findings: MutableList<Sw00DiagnosticFinding>,
    ) {
        val groundOccurrenceDateCodes = setOf("02", "2", "PRICE_CHANGE", "03", "3", "RETURN", "04", "4", "RESCISSION")
        val originalSupplyDateCodes = setOf("01", "1", "ERROR_CORRECTION", "06", "6", "DUPLICATE")
        val postLcCodes = setOf("05", "5", "POST_LOCAL_LC")

        for ((vKey, lines) in byVoucher) {
            val vNo = disambiguatedVoucherDocId(vKey.first, vKey.second, datesByVoucherNo)
            val amendLine = lines.firstOrNull { it.amendReasonCode.isNotBlank() && it.supplyDate != null } ?: continue
            val code = amendLine.amendReasonCode.trim().uppercase()
            val supplyDate = amendLine.supplyDate!!
            val writeDate = amendLine.postingDate
            val violation: String? = when {
                code in groundOccurrenceDateCodes && writeDate == supplyDate ->
                    "AMEND_BACKDATED_TO_ORIGINAL_SUPPLY_DATE"
                code in originalSupplyDateCodes && writeDate != supplyDate ->
                    "AMEND_MUST_PRESERVE_ORIGINAL_SUPPLY_DATE"
                code in postLcCodes && writeDate.isAfter(KoreanStatutoryCalendar.postLocalLcDeadline(supplyDate)) ->
                    "POST_LOCAL_LC_EXCEEDED_25D_WINDOW"
                else -> null
            }
            if (violation != null) {
                val baseSupply = amendLine.supplyAmountKrw
                    ?: lines.sumOfExactKrw("wf13.baseSupply@$vNo") { absExactKrw(it.debitKrw, "wf13.absDebit@$vNo") }
                val exposure = absExactKrw(baseSupply, "wf13.absBase@$vNo") / 100L
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 13,
                        workflowCode = "WF13_AMENDED_ETAX_DATING_TRAP",
                        reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
                        sourceDocId = vNo,
                        amountKrw = exposure,
                        isMisconductOrStatutory = true,
                        detail = mapOf(
                            "amend_reason_code" to code,
                            "violation" to violation,
                            "supply_date" to supplyDate.toString(),
                            "write_date" to writeDate.toString(),
                        ),
                    ),
                )
            }
        }
    }

    private fun detectWorkflow14OverdueAr(
        lines: List<NormalizedJournalLine>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        asOfDate: LocalDate,
        findings: MutableList<Sw00DiagnosticFinding>,
    ) {
        val overdueLines = lines.filter { line ->
            KoreanAccountClassifier.isAccountsReceivable(line) &&
                line.debitKrw > 0L &&
                line.dueDate != null &&
                line.paidDate == null &&
                asOfDate.isAfter(line.dueDate)
        }
        // CG4 Major #8(c): Disambiguate per-item overdue AR lines inside a multi-customer voucher so smaller items aren't dropped.
        val countsByDoc = overdueLines.groupingBy { disambiguatedVoucherDocId(it, datesByVoucherNo) }.eachCount()
        for (line in overdueLines) {
            val baseDocId = disambiguatedVoucherDocId(line, datesByVoucherNo)
            val docId = if ((countsByDoc[baseDocId] ?: 0) > 1) "$baseDocId:L${line.sourceLineNo}" else baseDocId
            val overdueDays = ChronoUnit.DAYS.between(line.dueDate!!, asOfDate).toInt()
            findings.add(
                Sw00DiagnosticFinding(
                    workflowRowNo = 14,
                    workflowCode = "WF14_OVERDUE_AR_AGING",
                    reportingTier = ReportingTier.TIER2_WORKING_CAPITAL_SPEED,
                    sourceDocId = docId,
                    amountKrw = line.debitKrw,
                    lagDays = overdueDays,
                    detail = mapOf(
                        "base_voucher_doc_id" to baseDocId,
                        "counterparty_code" to line.counterpartyCode,
                        "due_date" to line.dueDate.toString(),
                        "as_of_date" to asOfDate.toString(),
                    ),
                ),
            )
        }
    }

    private fun detectWorkflow15EarlyApPayout(
        lines: List<NormalizedJournalLine>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        findings: MutableList<Sw00DiagnosticFinding>,
    ) {
        val earlyLines = lines.filter { line ->
            KoreanAccountClassifier.isAccountsPayable(line) &&
                line.debitKrw > 0L &&
                line.dueDate != null &&
                line.paidDate != null &&
                ChronoUnit.DAYS.between(line.paidDate, line.dueDate).toInt() >= 7
        }
        val countsByDoc = earlyLines.groupingBy { disambiguatedVoucherDocId(it, datesByVoucherNo) }.eachCount()
        for (line in earlyLines) {
            val baseDocId = disambiguatedVoucherDocId(line, datesByVoucherNo)
            val docId = if ((countsByDoc[baseDocId] ?: 0) > 1) "$baseDocId:L${line.sourceLineNo}" else baseDocId
            val earlyDays = ChronoUnit.DAYS.between(line.paidDate!!, line.dueDate!!).toInt()
            findings.add(
                Sw00DiagnosticFinding(
                    workflowRowNo = 15,
                    workflowCode = "WF15_EARLY_AP_PAYOUT",
                    reportingTier = ReportingTier.TIER2_WORKING_CAPITAL_SPEED,
                    sourceDocId = docId,
                    amountKrw = line.debitKrw,
                    lagDays = earlyDays,
                    detail = mapOf(
                        "base_voucher_doc_id" to baseDocId,
                        "counterparty_code" to line.counterpartyCode,
                        "paid_date" to line.paidDate.toString(),
                        "due_date" to line.dueDate.toString(),
                    ),
                ),
            )
        }
    }

    private fun detectWorkflow16BankRecon(
        lines: List<NormalizedJournalLine>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        bankStatements: List<Sw00BankStatementRow>,
        findings: MutableList<Sw00DiagnosticFinding>,
    ): Long {
        if (bankStatements.isEmpty()) return 0L
        val allGlBankLines = lines.filter { KoreanAccountClassifier.isBankDepositAccount(it) }
        val glBankByRef = allGlBankLines.filter { it.bankTxRef.isNotBlank() }.groupBy { it.bankTxRef }
        val unreferencedGlBankLines = allGlBankLines.filter { it.bankTxRef.isBlank() }
        // G3-M03(e): Reconcile blank bankTxRef rows individually (never group & net unrelated +₩100k/-₩100k blank-ref statement rows to ₩0!).
        val stmtByRef = bankStatements.filter { it.bankTxRef.isNotBlank() }.groupBy { it.bankTxRef }
        val unreferencedStmts = bankStatements.withIndex().filter { it.value.bankTxRef.isBlank() }

        var totalVariance = 0L
        for ((idx, stmtRow) in unreferencedStmts) {
            val absAmt = absExactKrw(
                subtractExactKrw(stmtRow.depositKrw, stmtRow.withdrawalKrw, "wf16.unrefStmt@$idx"),
                "wf16.absUnrefStmt@$idx",
            )
            if (absAmt == 0L) continue
            totalVariance = addExactKrw(totalVariance, absAmt, "wf16.totalVariance")
            findings.add(
                Sw00DiagnosticFinding(
                    workflowRowNo = 16,
                    workflowCode = "WF16_BANK_RECON_TIEOUT",
                    reportingTier = ReportingTier.TIER4_STATEMENT_BRIDGE,
                    sourceDocId = "UNREF_STMT:${stmtRow.txDate}:${idx + 1}",
                    amountKrw = absAmt,
                    detail = mapOf("recon_gap_kind" to "UNREFERENCED_BANK_STATEMENT_ROW", "tx_date" to stmtRow.txDate.toString()),
                ),
            )
        }
        for ((ref, stmtRows) in stmtByRef) {
            val stmtNet = stmtRows.sumOfExactKrw("wf16.stmtNet@$ref") {
                subtractExactKrw(it.depositKrw, it.withdrawalKrw, "wf16.stmtRowNet@$ref")
            }
            val glRows = glBankByRef[ref]
            if (glRows.isNullOrEmpty()) {
                val absAmt = absExactKrw(stmtNet, "wf16.absOrphanStmt@$ref")
                totalVariance = addExactKrw(totalVariance, absAmt, "wf16.totalVariance")
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 16,
                        workflowCode = "WF16_BANK_RECON_TIEOUT",
                        reportingTier = ReportingTier.TIER4_STATEMENT_BRIDGE,
                        sourceDocId = ref,
                        amountKrw = absAmt,
                        detail = mapOf("recon_gap_kind" to "ORPHAN_BANK_STATEMENT_ROW", "tx_date" to stmtRows.first().txDate.toString()),
                    ),
                )
            } else {
                val glNet = glRows.sumOfExactKrw("wf16.glNet@$ref") {
                    subtractExactKrw(it.debitKrw, it.creditKrw, "wf16.glRowNet@$ref")
                }
                if (glNet != stmtNet) {
                    val diff = absExactKrw(subtractExactKrw(glNet, stmtNet, "wf16.diff@$ref"), "wf16.absDiff@$ref")
                    totalVariance = addExactKrw(totalVariance, diff, "wf16.totalVariance")
                    findings.add(
                        Sw00DiagnosticFinding(
                            workflowRowNo = 16,
                            workflowCode = "WF16_BANK_RECON_TIEOUT",
                            reportingTier = ReportingTier.TIER4_STATEMENT_BRIDGE,
                            sourceDocId = ref,
                            amountKrw = diff,
                            detail = mapOf(
                                "recon_gap_kind" to "BANK_GL_AMOUNT_MISMATCH",
                                "gl_net_krw" to glNet,
                                "stmt_net_krw" to stmtNet,
                                "gl_row_count" to glRows.size,
                            ),
                        ),
                    )
                }
            }
        }
        for ((ref, glRows) in glBankByRef) {
            if (ref !in stmtByRef) {
                val glNet = glRows.sumOfExactKrw("wf16.orphanGl@$ref") {
                    subtractExactKrw(it.debitKrw, it.creditKrw, "wf16.orphanGlRow@$ref")
                }
                val absAmt = absExactKrw(glNet, "wf16.absOrphanGl@$ref")
                totalVariance = addExactKrw(totalVariance, absAmt, "wf16.totalVariance")
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 16,
                        workflowCode = "WF16_BANK_RECON_TIEOUT",
                        reportingTier = ReportingTier.TIER4_STATEMENT_BRIDGE,
                        sourceDocId = ref,
                        amountKrw = absAmt,
                        detail = mapOf("recon_gap_kind" to "ORPHAN_GL_CASH_ROW", "vouchers" to glRows.map { disambiguatedVoucherDocId(it, datesByVoucherNo) }),
                    ),
                )
            }
        }
        for (gl in unreferencedGlBankLines) {
            val absAmt = absExactKrw(subtractExactKrw(gl.debitKrw, gl.creditKrw, "wf16.unrefGl"), "wf16.absUnrefGl")
            if (absAmt == 0L) continue
            totalVariance = addExactKrw(totalVariance, absAmt, "wf16.totalVariance")
            val docKey = disambiguatedVoucherDocId(gl, datesByVoucherNo)
            findings.add(
                Sw00DiagnosticFinding(
                    workflowRowNo = 16,
                    workflowCode = "WF16_BANK_RECON_TIEOUT",
                    reportingTier = ReportingTier.TIER4_STATEMENT_BRIDGE,
                    sourceDocId = "UNREF_BANK:$docKey",
                    amountKrw = absAmt,
                    detail = mapOf("recon_gap_kind" to "UNREFERENCED_GL_CASH_ROW", "voucher_no" to docKey),
                ),
            )
        }
        return totalVariance
    }

    private fun detectWorkflow22MissingEvidence(
        lines: List<NormalizedJournalLine>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        findings: MutableList<Sw00DiagnosticFinding>,
    ) {
        // G4-M08(c): Disambiguate per-line WF22 doc IDs inside multi-line vouchers (like WF14/WF15) so all lines sum cleanly.
        val missingLines = lines.filter { line ->
            val isExpense = KoreanAccountClassifier.isExpenseAccount(line) &&
                line.debitKrw > CORP_TAX_116_THRESHOLD_KRW &&
                !line.accountName.contains("감가상각") &&
                !line.accountName.contains("급여") &&
                !line.isDeemedVatEligible
            isExpense && line.evidenceType.trim().uppercase() in NO_EVIDENCE_MARKERS
        }
        val countsByDoc = missingLines.groupingBy { disambiguatedVoucherDocId(it, datesByVoucherNo) }.eachCount()
        for (line in missingLines) {
            // 법인세법 §75의8: 2% statutory penalty exposure on missing qualifying evidence >₩30,000 (overflow-safe).
            val penaltyExposure = ratioFloorExactKrw(line.debitKrw, 2L, 100L, "wf22.penalty")
            val baseDocId = disambiguatedVoucherDocId(line, datesByVoucherNo)
            val isMultiLine = (countsByDoc[baseDocId] ?: 0) > 1
            val docId = if (isMultiLine) "$baseDocId:L${line.sourceLineNo}" else baseDocId
            val detailMap = linkedMapOf<String, Any>(
                "base_voucher_doc_id" to baseDocId,
                "expense_krw" to line.debitKrw,
                "account_code" to line.accountCode,
                "evidence_type" to line.evidenceType,
            )
            if (isMultiLine) detailMap["disambiguated_line_no"] = line.sourceLineNo
            findings.add(
                Sw00DiagnosticFinding(
                    workflowRowNo = 22,
                    workflowCode = "WF22_MISSING_QUALIFYING_EVIDENCE",
                    reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
                    sourceDocId = docId,
                    amountKrw = penaltyExposure,
                    isMisconductOrStatutory = true,
                    detail = detailMap,
                ),
            )
        }
    }

    private fun detectWorkflow29Subcontract60d(
        lines: List<NormalizedJournalLine>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        asOfDate: LocalDate,
        findings: MutableList<Sw00DiagnosticFinding>,
    ) {
        val seenVouchers = linkedSetOf<Pair<LocalDate, String>>()
        for (line in lines) {
            val vKey = line.postingDate to line.voucherNo
            val docKey = disambiguatedVoucherDocId(line, datesByVoucherNo)
            // G3-M03(c): Only mark seenVouchers when an actual >60d violation fires (don't let compliant line 1 suppress non-compliant line 2!).
            if (!line.isSubcontract || line.receiptDate == null || vKey in seenVouchers) continue
            val settleDate = line.paidDate ?: asOfDate
            val elapsedDays = ChronoUnit.DAYS.between(line.receiptDate, settleDate).toInt()
            if (elapsedDays > 60 && seenVouchers.add(vKey)) {
                val baseAmt = maxOf(line.debitKrw, line.creditKrw)
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 29,
                        workflowCode = "WF29_SUBCONTRACT_60D_CAP",
                        reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
                        sourceDocId = docKey,
                        amountKrw = baseAmt,
                        lagDays = elapsedDays - 60,
                        isMisconductOrStatutory = true,
                        detail = mapOf(
                            "receipt_date" to line.receiptDate.toString(),
                            "settle_date" to settleDate.toString(),
                            "elapsed_days" to elapsedDays,
                        ),
                    ),
                )
            }
        }
    }

    private fun detectWorkflow32CorpCardAnomalies(
        lines: List<NormalizedJournalLine>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        findings: MutableList<Sw00DiagnosticFinding>,
    ) {
        val cardLines = lines.filter {
            (it.evidenceType.contains("CARD", ignoreCase = true) || it.evidenceType.contains("법인카드")) && it.debitKrw > 0L
        }
        val flaggedVouchers = linkedSetOf<Pair<LocalDate, String>>()
        // G3-M03(b): Track vouchers already counted in Tier-1 (e.g. WF04 duplicate payments) so WF32 individual and
        // split-billing findings NEVER double-count Tier-1 above actual gross card spend!
        val priorTier1Docs = findings
            .filter { it.reportingTier == ReportingTier.TIER1_SETTLED_HARD_WON }
            .map { it.sourceDocId }
            .toSet()

        for (line in cardLines) {
            val reasons = mutableListOf<String>()
            if (KoreanStatutoryCalendar.isWeekendOrHoliday(line.postingDate)) {
                reasons.add("WEEKEND_OR_KR_HOLIDAY")
            }
            val hhmm = line.cardTxTimeHhmm.replace(":", "").trim()
            if (hhmm.length == 4 && hhmm.all { it.isDigit() }) {
                val hh = hhmm.substring(0, 2).toInt()
                if (hh >= 23 || hh < 5) reasons.add("LATE_NIGHT_$hhmm")
            }
            val combined = "${line.cardMerchantCategory} ${line.memo}".uppercase()
            if (RESTRICTED_CARD_MERCHANTS.any { combined.contains(it.uppercase()) }) {
                reasons.add("RESTRICTED_MERCHANT_CATEGORY")
            }
            val vKey = line.postingDate to line.voucherNo
            val docKey = disambiguatedVoucherDocId(line, datesByVoucherNo)
            if (reasons.isNotEmpty() && flaggedVouchers.add(vKey)) {
                val alreadyInTier1 = docKey in priorTier1Docs
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 32,
                        workflowCode = "WF32_CORP_CARD_POLICY_ANOMALY",
                        reportingTier = ReportingTier.TIER1_SETTLED_HARD_WON,
                        sourceDocId = docKey,
                        amountKrw = if (alreadyInTier1) 0L else line.debitKrw,
                        isMisconductOrStatutory = true,
                        detail = mapOf(
                            "anomalies" to reasons,
                            "merchant_category" to line.cardMerchantCategory,
                            "already_counted_in_tier1" to alreadyInTier1,
                        ),
                    ),
                )
            }
        }

        // Same-day, same-counterparty corporate card split-billing trap (never suppressed by individual flags).
        // G4-M08(a): Group strictly by distinct (postingDate, voucherNo) so a single multi-line voucher is never misflagged as split billing.
        val alreadyTier1FlaggedDocs = findings
            .filter { it.reportingTier == ReportingTier.TIER1_SETTLED_HARD_WON }
            .map { it.sourceDocId }
            .toSet()
        val groupedByDayMerchant = cardLines.groupBy { it.postingDate to it.counterpartyCode }
        for ((key, grp) in groupedByDayMerchant) {
            if (key.second.isBlank()) continue
            val byDistinctVoucher = grp.groupBy { it.postingDate to it.voucherNo }
            if (byDistinctVoucher.size < 2) continue
            val voucherTotals = byDistinctVoucher.map { (vKey, vLines) ->
                vKey to vLines.sumOfExactKrw("wf32.voucherTotal") { it.debitKrw }
            }
            val totalDay = voucherTotals.sumOfExactKrw("wf32.totalDay") { it.second }
            if (totalDay > CARD_SPLIT_CAP_KRW && voucherTotals.all { it.second <= CARD_SPLIT_CAP_KRW }) {
                val memberDocIds = voucherTotals.map { (vKey, _) ->
                    disambiguatedVoucherDocId(vKey.first, vKey.second, datesByVoucherNo)
                }
                val unflaggedSum = voucherTotals
                    .filter { (vKey, _) ->
                        val docId = disambiguatedVoucherDocId(vKey.first, vKey.second, datesByVoucherNo)
                        vKey !in flaggedVouchers && docId !in alreadyTier1FlaggedDocs
                    }
                    .sumOfExactKrw("wf32.unflaggedSum") { it.second }
                val clusterDocId = "SPLIT:${key.first}:${key.second}"
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 32,
                        workflowCode = "WF32_CORP_CARD_POLICY_ANOMALY",
                        reportingTier = ReportingTier.TIER1_SETTLED_HARD_WON,
                        sourceDocId = clusterDocId,
                        amountKrw = unflaggedSum,
                        isMisconductOrStatutory = true,
                        detail = mapOf(
                            "anomalies" to listOf("SAME_DAY_SPLIT_BILLING"),
                            "split_tx_count" to voucherTotals.size,
                            "total_cluster_krw" to totalDay,
                            "incremental_unflagged_krw" to unflaggedSum,
                            "vouchers" to memberDocIds,
                        ),
                    ),
                )
                voucherTotals.forEach { (vKey, _) -> flaggedVouchers.add(vKey) }
            }
        }
    }

    private fun detectWorkflow36DeemedVatAndComm398(
        lines: List<NormalizedJournalLine>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        findings: MutableList<Sw00DiagnosticFinding>,
    ) {
        // G4-M08(c): Scan ALL deemed-VAT gap lines inside every voucher and disambiguate multi-line doc IDs (`baseDocId:L<lineNo>`).
        val deemedGapRows = mutableListOf<Triple<NormalizedJournalLine, Long, Long>>() // (line, eligibleCredit, claimedVat)
        val seen398 = linkedSetOf<Pair<LocalDate, String>>()
        for (line in lines) {
            val vKey = line.postingDate to line.voucherNo
            val docKey = disambiguatedVoucherDocId(line, datesByVoucherNo)
            if (line.isDeemedVatEligible && line.debitKrw > 0L) {
                val claimedVat = line.vatAmountKrw ?: 0L
                // 부가가치세법 §42: 4/104 integer floor (overflow-safe via BigInteger ratio).
                // CG4 Major #8(d): Report statutory deemed-VAT gaps in TIER3_STATUTORY_CONTROL_FLOOR (never Tier 1 settled hard-won cash).
                val eligibleCredit = ratioFloorExactKrw(line.debitKrw, 4L, 104L, "wf36.deemedVat")
                if (claimedVat != eligibleCredit) {
                    deemedGapRows.add(Triple(line, eligibleCredit, claimedVat))
                }
            }
            if (line.isRelatedParty && !line.boardApproved398 && seen398.add(vKey)) {
                val amt = maxOf(line.debitKrw, line.creditKrw)
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 36,
                        workflowCode = "WF36_COMM_ACT_398_UNAPPROVED",
                        reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
                        sourceDocId = docKey,
                        amountKrw = amt,
                        isMisconductOrStatutory = true,
                        detail = mapOf("counterparty_code" to line.counterpartyCode, "statute" to "COMM_ACT_398"),
                    ),
                )
            }
        }
        val deemedCountsByDoc = deemedGapRows.groupingBy { disambiguatedVoucherDocId(it.first, datesByVoucherNo) }.eachCount()
        for ((line, eligibleCredit, claimedVat) in deemedGapRows) {
            val baseDocId = disambiguatedVoucherDocId(line, datesByVoucherNo)
            val isMultiLine = (deemedCountsByDoc[baseDocId] ?: 0) > 1
            val docId = if (isMultiLine) "$baseDocId:L${line.sourceLineNo}" else baseDocId
            val gap = absExactKrw(subtractExactKrw(eligibleCredit, claimedVat, "wf36.gap"), "wf36.absGap")
            val gapKind = if (claimedVat < eligibleCredit) "UNCLAIMED_DEEMED_VAT" else "OVERCLAIMED_DEEMED_VAT"
            val detailMap = linkedMapOf<String, Any>(
                "base_voucher_doc_id" to baseDocId,
                "gap_kind" to gapKind,
                "purchase_krw" to line.debitKrw,
                "eligible_4_104_krw" to eligibleCredit,
                "claimed_krw" to claimedVat,
            )
            if (isMultiLine) detailMap["disambiguated_line_no"] = line.sourceLineNo
            findings.add(
                Sw00DiagnosticFinding(
                    workflowRowNo = 36,
                    workflowCode = "WF36_DEEMED_INPUT_VAT_CHECK",
                    reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
                    sourceDocId = docId,
                    amountKrw = gap,
                    isMisconductOrStatutory = true,
                    detail = detailMap,
                ),
            )
        }
    }

    private fun computeWorkflow37FinancialBridge(
        lines: List<NormalizedJournalLine>,
        byVoucher: Map<Pair<LocalDate, String>, List<NormalizedJournalLine>>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        bankReconVarianceKrw: Long,
        findings: MutableList<Sw00DiagnosticFinding>,
    ): Sw00FinancialBridge {
        val accountNets = linkedMapOf<String, Long>()
        var totalDr = 0L
        var totalCr = 0L
        // G4-m04: Accumulate gross non-negative turnover in BigInteger so huge balanced ±5×10^18 reversal-only
        // ledgers (whose net totalDr/totalCr >= 0) never trigger avoidable intermediate Long overflow!
        var grossNonNegDr = BigInteger.ZERO
        var grossNonNegCr = BigInteger.ZERO
        var revenue = 0L
        var cogs = 0L
        var sga = 0L
        var arNet = 0L
        var invNet = 0L
        var apNet = 0L
        var cashNet = 0L

        for (line in lines) {
            totalDr = addExactKrw(totalDr, line.debitKrw, "wf37.totalDr")
            totalCr = addExactKrw(totalCr, line.creditKrw, "wf37.totalCr")
            // G3-M03(g) & G4-m04: Maintain non-negative gross turnover preserving exact identity grossNonNegDr - grossNonNegCr == totalDr - totalCr
            // so balanced negative reversal-only ledgers (-1000/-1000) never crash PG CHECK (total_debit_krw >= 0)!
            if (line.debitKrw >= 0L) {
                grossNonNegDr = grossNonNegDr.add(BigInteger.valueOf(line.debitKrw))
            } else {
                grossNonNegCr = grossNonNegCr.add(BigInteger.valueOf(line.debitKrw).abs())
            }
            if (line.creditKrw >= 0L) {
                grossNonNegCr = grossNonNegCr.add(BigInteger.valueOf(line.creditKrw))
            } else {
                grossNonNegDr = grossNonNegDr.add(BigInteger.valueOf(line.creditKrw).abs())
            }
            val net = subtractExactKrw(line.debitKrw, line.creditKrw, "wf37.lineNet")
            val crMinusDr = subtractExactKrw(line.creditKrw, line.debitKrw, "wf37.crMinusDr")
            accountNets[line.accountCode] = addExactKrw(accountNets[line.accountCode] ?: 0L, net, "wf37.accountNet")
            when (KoreanAccountClassifier.classify(line.accountCode, line.accountName)) {
                CanonicalKoreanAccountClass.REVENUE -> revenue = addExactKrw(revenue, crMinusDr, "wf37.revenue")
                CanonicalKoreanAccountClass.COGS -> cogs = addExactKrw(cogs, net, "wf37.cogs")
                CanonicalKoreanAccountClass.SGA_EXPENSE -> sga = addExactKrw(sga, net, "wf37.sga")
                CanonicalKoreanAccountClass.ACCOUNTS_RECEIVABLE -> arNet = addExactKrw(arNet, net, "wf37.arNet")
                CanonicalKoreanAccountClass.INVENTORY -> invNet = addExactKrw(invNet, net, "wf37.invNet")
                CanonicalKoreanAccountClass.ACCOUNTS_PAYABLE -> apNet = addExactKrw(apNet, crMinusDr, "wf37.apNet")
                CanonicalKoreanAccountClass.CASH_AND_BANK -> cashNet = addExactKrw(cashNet, net, "wf37.cashNet")
                else -> Unit
            }
        }

        // Catch unbalanced vouchers explicitly into Tier 4 Statement Bridge without silent plugging.
        for ((vKey, vLines) in byVoucher) {
            val vNo = disambiguatedVoucherDocId(vKey.first, vKey.second, datesByVoucherNo)
            val vDr = vLines.sumOfExactKrw("wf37.vDr@$vNo") { it.debitKrw }
            val vCr = vLines.sumOfExactKrw("wf37.vCr@$vNo") { it.creditKrw }
            val vDiff = subtractExactKrw(vDr, vCr, "wf37.vDiff@$vNo")
            if (vDiff != 0L) {
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 37,
                        workflowCode = "WF37_PNL_WC_TB_BRIDGE",
                        reportingTier = ReportingTier.TIER4_STATEMENT_BRIDGE,
                        sourceDocId = vNo,
                        amountKrw = absExactKrw(vDiff, "wf37.absVDiff@$vNo"),
                        isMisconductOrStatutory = true,
                        detail = mapOf("voucher_imbalance_krw" to vDiff),
                    ),
                )
            }
        }

        val tbDrift = subtractExactKrw(totalDr, totalCr, "wf37.tbDrift")
        val reportedDr = if (totalDr >= 0L && totalCr >= 0L) {
            totalDr
        } else {
            try {
                grossNonNegDr.longValueExact()
            } catch (_: ArithmeticException) {
                throw OnboardingError("ERR_AMOUNT_OVERFLOW", "Int64 overflow in wf37.reportedDr: $grossNonNegDr")
            }
        }
        val reportedCr = if (totalDr >= 0L && totalCr >= 0L) {
            totalCr
        } else {
            try {
                grossNonNegCr.longValueExact()
            } catch (_: ArithmeticException) {
                throw OnboardingError("ERR_AMOUNT_OVERFLOW", "Int64 overflow in wf37.reportedCr: $grossNonNegCr")
            }
        }
        val ebit = subtractExactKrw(subtractExactKrw(revenue, cogs, "wf37.grossProfit"), sga, "wf37.ebit")
        val wcNet = subtractExactKrw(addExactKrw(arNet, invNet, "wf37.arPlusInv"), apNet, "wf37.wcNet")

        return Sw00FinancialBridge(
            totalDebitKrw = reportedDr,
            totalCreditKrw = reportedCr,
            trialBalanceDriftKrw = tbDrift,
            accountNetBalancesKrw = accountNets.toSortedMap(),
            revenueKrw = revenue,
            cogsKrw = cogs,
            sgaKrw = sga,
            ebitKrw = ebit,
            arNetKrw = arNet,
            inventoryNetKrw = invNet,
            apNetKrw = apNet,
            cashNetKrw = cashNet,
            workingCapitalNetKrw = wcNet,
            bankReconVarianceKrw = bankReconVarianceKrw,
        )
    }

    private fun collectRoutineConventionFindings(
        lines: List<NormalizedJournalLine>,
        datesByVoucherNo: Map<String, Set<LocalDate>>,
        findings: MutableList<Sw00DiagnosticFinding>,
    ) {
        val missingCostCenterLines = lines.filter {
            KoreanAccountClassifier.isSgaExpense(it) && it.debitKrw > 0L && it.costCenter.isBlank() && !it.isLumpedSummary
        }
        if (missingCostCenterLines.size >= BRAKE_B_COLLAPSE_FLOOR) {
            val clusterKey = "CONV_MISSING_COST_CENTER"
            for (line in missingCostCenterLines) {
                findings.add(
                    Sw00DiagnosticFinding(
                        workflowRowNo = 37,
                        workflowCode = "WF37_ROUTINE_COST_CENTER_CONVENTION",
                        reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
                        sourceDocId = disambiguatedVoucherDocId(line, datesByVoucherNo),
                        amountKrw = 0L,
                        isMisconductOrStatutory = false,
                        collapsedByBrakeB = false,
                        brakeBClusterKey = clusterKey,
                        detail = mapOf("account_code" to line.accountCode),
                    ),
                )
            }
        }
    }

    private fun renderBuyerSafeSummary(
        entityId: EntityId,
        effectiveProfileName: String,
        bouncer: Sw00BouncerScore,
        bridge: Sw00FinancialBridge,
        tier1Won: Long,
        tier2Won: Long,
        tier3Won: Long,
        tier4Won: Long,
        findingCount: Int,
    ): String {
        val gradeKo = when (bouncer.tier) {
            BouncerTier.GREEN -> "적합(표준 도입 가능)"
            BouncerTier.YELLOW -> "검토 필요(복합 정합성 확인)"
            BouncerTier.RED -> "도입 보류(사전 원장 정비 필요)"
        }
        return buildString {
            appendLine("[비공개 재무 진단 요약 — CFO 및 회계팀장 전용]")
            appendLine("대상 법인: ${entityId.value} | ERP 형식: $effectiveProfileName | 데이터 정합성 등급: $gradeKo")
            if (bouncer.tier == BouncerTier.RED) {
                appendLine("보류 안내: 원장 정합성 미달(도입 보류)로 영업이익 및 1~3단계 금액 집계는 ₩0으로 보류 처리되었으며 시산표·재무제표 차이만 표시합니다.")
            }
            appendLine("개인정보 보호: 로컬 비식별화 완료(주민·외국인등록번호/전화/계좌 유출 0건, 홈페이지 개인정보 처리방침 변경 불필요)")
            appendLine("시산표 대차 검증: 차변 합계 ₩${bridge.totalDebitKrw} / 대변 합계 ₩${bridge.totalCreditKrw} / 차액 ₩${bridge.trialBalanceDriftKrw}")
            appendLine("손익·운전자본 요약: 영업이익 ₩${bridge.ebitKrw} | 순운전자본 ₩${bridge.workingCapitalNetKrw} | 보통예금 ₩${bridge.cashNetKrw}")
            appendLine("분리 집계(교차 합산 금지) — 확인 손실성 항목: ₩$tier1Won | 운전자본 회수·지급 개선대상: ₩$tier2Won | 법정 통제·증빙 점검대상: ₩$tier3Won | 재무제표·은행대사 차이: ₩$tier4Won")
            append("총 점검 건수: ${findingCount}건")
        }
    }

    fun assertBuyerSafeCopy(text: String) {
        for (rx in INTERNAL_CODE_LEAK_PATTERNS) {
            val match = rx.find(text)
            if (match != null) {
                throw OnboardingError(
                    "ERR_BUYER_COPY_INTERNAL_CODE_LEAK",
                    "Buyer-safe scorecard leaked internal code token '${match.value}'",
                )
            }
        }
    }
}

class Sw00FreeScanService(
    private val writerPool: HikariDataSource,
    private val shadowScope: Firm1ShadowScopeConfig? = null,
    private val executionMode: Sw00ExecutionMode = Sw00ExecutionMode.FIRM1_SHADOW_SCOPED,
    private val writeGate: WriteGate = WriteGate(writerPool),
    verifierKey: ByteArray? = null,
) {
    // G2-M05: Single constructor-injected verifierKey authority (defensively copied; no method-level override).
    private val serviceVerifierKey: ByteArray? = verifierKey?.copyOf()
    init {
        // CG4-OB-B01: Fail closed by default — never silently skip BT-05 shadow scope via `shadowScope = null`!
        if (executionMode == Sw00ExecutionMode.FIRM1_SHADOW_SCOPED && shadowScope == null) {
            throw OnboardingError(
                "ERR_BT05_SHADOW_SCOPE_REQUIRED",
                "Sw00FreeScanService requires an explicit Firm1ShadowScopeConfig in FIRM1_SHADOW_SCOPED mode " +
                    "(pass executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN explicitly for non-shadow scans)",
            )
        }
        if (executionMode == Sw00ExecutionMode.NON_SHADOW_FREE_SCAN && shadowScope != null) {
            throw OnboardingError(
                "ERR_BT05_AMBIGUOUS_SHADOW_MODE",
                "Sw00FreeScanService cannot combine NON_SHADOW_FREE_SCAN mode with a non-null Firm1ShadowScopeConfig",
            )
        }
    }

    /**
     * Executes Room-1 air-lock check (artifact + bankStatements), enforces BT-05 scope & disabled branches,
     * verifies active tenant-bound human finance seat (`CG4-OB-B11`), runs all 12 Day-1 Finance workflows +
     * Joinability Bouncer, and persists atomically to PostgreSQL 18 via `WriteGate`.
     */
    fun executeAndPersistScan(
        artifact: Sw00ScrubbedArtifact,
        actor: ActorRef,
        audienceRoles: Set<Sw00AudienceRole> = setOf(Sw00AudienceRole.CFO, Sw00AudienceRole.ACCOUNTING_MANAGER),
        bankStatements: List<Sw00BankStatementRow> = emptyList(),
        asOfDate: LocalDate? = null,
        profileOverride: Sw00ErpProfile? = null,
        nowUtc: Instant = Instant.now(),
        frozenMapper: FrozenDeterministicErpMapper? = null,
        resolvedClusterKeys: Set<String>? = null,
        workflowCode: String = Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
        requestLane5aLiveAutoPost: Boolean = false,
        requestStaffAi: Boolean = false,
        requestDailyDoubleApproval: Boolean = false,
    ): Sw00ScanResult {
        // Unconditionally enforce BT-05 disabled branches across ALL execution modes before touching DB.
        if (requestLane5aLiveAutoPost) {
            throw OnboardingError(
                "ERR_BT01_LANE5A_SIMULATION_ONLY",
                "Firm 1 shadow policy enforces Lane 5a SIMULATED_ONLY; live ERP auto-posting is forbidden",
            )
        }
        if (requestStaffAi) {
            throw OnboardingError(
                "ERR_M4_STAFF_AI_DISABLED_PRE_CUTOVER",
                "Staff AI is DISABLED_VERIFIED under WR-01 (CFO + Accounting Manager only)",
            )
        }
        if (requestDailyDoubleApproval) {
            throw OnboardingError(
                "ERR_BT03_DOUBLE_APPROVAL_DISABLED_IN_SHADOW",
                "Daily double-approval is forbidden under Firm 1 shadow policy",
            )
        }
        if (shadowScope != null) {
            Bt05ShadowScopeGate.assertLane5aSimulatedOnly(shadowScope, requestLane5aLiveAutoPost)
            Bt05ShadowScopeGate.assertStaffAiOff(shadowScope, requestStaffAi)
            Bt05ShadowScopeGate.assertNoDailyDoubleApproval(shadowScope, requestDailyDoubleApproval)
            Bt05ShadowScopeGate.assertSourceFileWithinShadowScope(
                scope = shadowScope,
                entityId = artifact.certificate.entityId,
                fileName = artifact.fileName,
                contentBytes = artifact.scrubbedBytes,
                workflowCode = workflowCode,
            )
        }
        if (audienceRoles.isEmpty() || !audienceRoles.all { it == Sw00AudienceRole.CFO || it == Sw00AudienceRole.ACCOUNTING_MANAGER }) {
            throw OnboardingError(
                "ERR_SW00_PRIVATE_AUDIENCE_VIOLATION",
                "WR-01 restricts SW00 scan audience strictly to CFO and ACCOUNTING_MANAGER",
            )
        }
        if (actor.actorKind != ActorKind.HUMAN) {
            throw OnboardingError(
                "ERR_AGENT_NO_JEONGYEOL",
                "SW00 scan persistence requires an active human finance/accounting actor (got ${actor.actorKind})",
            )
        }
        // D4-m03: Snapshot caller-supplied frozenMapper.canonicalToColumnIndex into an immutable Map ONCE before
        // shadow pre-check, DB registration verification, and execution (eliminates MutableMap TOCTOU).
        val snapshottedFrozenMapper = frozenMapper?.copy(
            canonicalToColumnIndex = frozenMapper.canonicalToColumnIndex.toMap(),
        )
        // Air-lock artifact + bank statements and verify BT-05 journal lines in-memory BEFORE opening any DB tx!
        Sw00LocalPiiScrubber.assertZeroRawPiiInBankStatements(bankStatements)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(artifact, verifierKey = serviceVerifierKey)
        if (shadowScope != null) {
            val preLedger = if (snapshottedFrozenMapper != null) {
                Bt17UnseenSchemaMapper.applyFrozenMapper(artifact, snapshottedFrozenMapper, verifierKey = serviceVerifierKey)
            } else {
                Sw00ErpNormalizer.normalizeScrubbedArtifact(artifact, profileOverride, verifierKey = serviceVerifierKey)
            }
            Bt05ShadowScopeGate.assertJournalLinesWithinShadowScope(shadowScope, preLedger.lines)
        }

        return writeGate.withEntityChainTx(
            entityId = artifact.certificate.entityId,
            requestedNowUtc = null,
        ) { tx ->
            // B-06: Enforce strict WR-01 audience role authorization (subset of {CFO, ACCOUNTING_MANAGER} — rejects CONTROLLER/CEO).
            verifyOnboardingFinanceSeat(
                tx = tx,
                actor = actor,
                allowedRoleCodes = audienceRoles.map { it.name }.toSet(),
            )

            // G4-B07 & D4-m03: Require caller-supplied frozenMapper to exist in onboarding.bt17_discovered_mapper AND
            // execute using the DB-persisted column_map_json snapshot (immune to caller MutableMap TOCTOU!).
            val effectiveFrozenMapper = if (snapshottedFrozenMapper != null) {
                val persistedColMapJson = tx.queryReadOnly(
                    sql = """
                        SELECT column_map_json::text
                        FROM onboarding.bt17_discovered_mapper
                        WHERE entity_id = ? AND mapper_sha256 = ? AND header_fingerprint_sha256 = ?
                        LIMIT 1
                    """.trimIndent(),
                    binder = { ps ->
                        ps.setString(1, artifact.certificate.entityId.value)
                        ps.setString(2, snapshottedFrozenMapper.mapperSha256)
                        ps.setString(3, snapshottedFrozenMapper.headerFingerprintSha256)
                    },
                    mapper = { rs -> if (rs.next()) rs.getString(1) else null },
                ) ?: throw OnboardingError(
                    "ERR_BT17_UNREGISTERED_MAPPER",
                    "FrozenDeterministicErpMapper '${snapshottedFrozenMapper.discoveredProfileId.value}' is not persisted in onboarding.bt17_discovered_mapper for entity '${artifact.certificate.entityId.value}'",
                )
                val parsedColMap = linkedMapOf<String, Int>()
                val colMapNode = CanonicalJson.mapper.readTree(persistedColMapJson)
                if (!colMapNode.isObject) {
                    throw OnboardingError("ERR_BT17_CORRUPT_CACHED_MAPPER", "Persisted column_map_json is not a JSON object")
                }
                val itFields = colMapNode.fields()
                while (itFields.hasNext()) {
                    val (k, v) = itFields.next()
                    if (!v.isIntegralNumber || !v.canConvertToInt()) {
                        throw OnboardingError("ERR_BT17_CORRUPT_CACHED_MAPPER", "Persisted column_map_json entry '$k' is not a valid Int")
                    }
                    parsedColMap[k] = v.intValue()
                }
                snapshottedFrozenMapper.copy(canonicalToColumnIndex = parsedColMap.toMap())
            } else {
                null
            }

            // G3-M03(f): Load tenant's persisted ratified cluster keys from PG18 unconditionally and intersect
            // any caller-supplied filter against them so untrusted callers can NEVER suppress active findings!
            val persistedClusterKeys = tx.queryReadOnly(
                sql = """
                    SELECT cluster_key
                    FROM onboarding.convention_cluster_rule
                    WHERE entity_id = ?
                    ORDER BY cluster_key ASC
                """.trimIndent(),
                binder = { ps -> ps.setString(1, artifact.certificate.entityId.value) },
                mapper = { rs ->
                    val out = linkedSetOf<String>()
                    while (rs.next()) out.add(rs.getString("cluster_key"))
                    out
                },
            )
            val effectiveResolvedKeys = if (resolvedClusterKeys == null) {
                persistedClusterKeys
            } else {
                persistedClusterKeys.intersect(resolvedClusterKeys.map { CanonicalJson.normalizeNfc(it).trim() }.toSet())
            }

            val result = Sw00FreeScanAnalyzer.analyze(
                artifact = artifact,
                audienceRoles = audienceRoles,
                bankStatements = bankStatements,
                asOfDate = asOfDate,
                profileOverride = profileOverride,
                nowUtc = nowUtc,
                frozenMapper = effectiveFrozenMapper,
                resolvedClusterKeys = effectiveResolvedKeys,
                shadowScope = shadowScope,
                workflowCode = workflowCode,
                verifierKey = serviceVerifierKey,
            )

            val exec = tx.moduleExecutor()
            val c = result.zeroPiiCertificate
            val persistedProfileId = result.effectiveProfileId()
            exec.executeModuleOwnedWrite(
                allowedSchema = "onboarding",
                sql = """
                    INSERT INTO onboarding.sw00_zero_pii_certificate (
                        cert_id, entity_id, scan_id, input_format, erp_profile,
                        input_sha256, scrubbed_output_sha256, redaction_counts_json,
                        total_redactions, residual_leak_count, pipa_basis, certificate_sha256, created_at_utc
                    ) VALUES (?,?,?,?,?,?,?,?::jsonb,?,?,?,?,?)
                """.trimIndent(),
                binder = { ps ->
                    ps.setObject(1, c.certId)
                    ps.setString(2, c.entityId.value)
                    ps.setObject(3, c.scanId)
                    ps.setString(4, c.inputFormat.name)
                    // M-11: Persist exact certificate profile matching certificate_sha256.
                    ps.setString(5, c.discoveredProfileId ?: c.erpProfile.name)
                    ps.setString(6, c.inputSha256)
                    ps.setString(7, c.scrubbedOutputSha256)
                    ps.setString(8, CanonicalJson.serialize(c.redactionCountsByKind))
                    ps.setInt(9, c.totalRedactions)
                    ps.setInt(10, c.residualLeakCount)
                    ps.setString(11, c.pipaBasis)
                    ps.setString(12, c.certificateSha256)
                    ps.setTimestamp(13, Timestamp.from(c.issuedAtUtc))
                },
            )

            val b = result.bouncer
            val br = result.financialBridge
            exec.executeModuleOwnedWrite(
                allowedSchema = "onboarding",
                sql = """
                    INSERT INTO onboarding.sw00_scan_run (
                        scan_id, entity_id, erp_profile, zero_pii_cert_id,
                        audience_roles, public_privacy_policy_edit_required,
                        bouncer_tier, abstained_for_lumped_books,
                        joinable_rate_bps, lumped_summary_rate_bps, unexplained_residual_rate_bps,
                        total_voucher_count, total_line_count,
                        total_debit_krw, total_credit_krw, trial_balance_drift_krw,
                        tier1_settled_hard_won_krw, tier2_working_capital_krw,
                        tier3_control_exposure_krw, tier4_statement_bridge_krw,
                        ebit_krw, working_capital_net_krw, workflows_executed_count,
                        scorecard_sha256, created_at_utc
                    ) VALUES (?,?,?,?,?,FALSE,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
                binder = { ps ->
                    ps.setObject(1, result.scanId)
                    ps.setString(2, result.entityId.value)
                    ps.setString(3, persistedProfileId)
                    ps.setObject(4, c.certId)
                    ps.setArray(5, exec.createArrayOf("text", result.audienceRoles.map { it.name }.sorted().toTypedArray()))
                    ps.setString(6, b.tier.name)
                    ps.setBoolean(7, b.abstainedForLumpedBooks)
                    ps.setInt(8, b.joinableRateBps)
                    ps.setInt(9, b.lumpedSummaryRateBps)
                    ps.setInt(10, b.unexplainedResidualRateBps)
                    ps.setInt(11, b.totalVouchers)
                    ps.setInt(12, result.totalLineCount)
                    ps.setLong(13, br.totalDebitKrw)
                    ps.setLong(14, br.totalCreditKrw)
                    ps.setLong(15, br.trialBalanceDriftKrw)
                    ps.setLong(16, result.tier1SettledHardWonKrw)
                    ps.setLong(17, result.tier2WorkingCapitalKrw)
                    ps.setLong(18, result.tier3ControlExposureKrw)
                    ps.setLong(19, result.tier4StatementBridgeKrw)
                    ps.setLong(20, br.ebitKrw)
                    ps.setLong(21, br.workingCapitalNetKrw)
                    ps.setShort(22, result.workflowsExecuted.size.toShort())
                    ps.setString(23, result.scorecardSha256)
                    ps.setTimestamp(24, Timestamp.from(result.scannedAtUtc))
                },
            )

            val insFinding = """
                INSERT INTO onboarding.sw00_diagnostic_finding (
                    finding_id, scan_id, entity_id, workflow_row_no, workflow_code,
                    reporting_tier, source_doc_id, amount_krw, lag_days,
                    is_misconduct_or_statutory, collapsed_by_brake_b, brake_b_cluster_key,
                    detail_json, created_at_utc
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?::jsonb,?)
            """.trimIndent()
            for (f in result.findings) {
                exec.executeModuleOwnedWrite(
                    allowedSchema = "onboarding",
                    sql = insFinding,
                    binder = { ps ->
                        ps.setObject(1, f.findingId)
                        ps.setObject(2, result.scanId)
                        ps.setString(3, result.entityId.value)
                        ps.setShort(4, f.workflowRowNo.toShort())
                        ps.setString(5, f.workflowCode)
                        ps.setString(6, f.reportingTier.name)
                        ps.setString(7, f.sourceDocId)
                        ps.setLong(8, f.amountKrw)
                        if (f.lagDays != null) ps.setInt(9, f.lagDays) else ps.setNull(9, java.sql.Types.INTEGER)
                        ps.setBoolean(10, f.isMisconductOrStatutory)
                        ps.setBoolean(11, f.collapsedByBrakeB)
                        ps.setString(12, f.brakeBClusterKey)
                        ps.setString(13, CanonicalJson.serialize(f.detail))
                        ps.setTimestamp(14, Timestamp.from(result.scannedAtUtc))
                    },
                )
            }
            result
        }
    }
}
