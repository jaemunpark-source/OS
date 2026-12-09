package kr.ai.os.cpa

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.sql.Connection
import java.time.LocalDate
import java.time.temporal.ChronoUnit

data class PbcTieOutReport(
    val entityId: String,
    val fiscalYear: Int,
    val asOfDate: LocalDate,
    val closingAssetsKrw: Long,
    val totalStatutoryLegs: Int,
    val totalPhysicalLegs: Int,
    val confirmationCount: Int,
    val relatedPartyTxCount: Int,
    val relatedPartyBoardLinkedCount: Int,
    val postCloseAdjustmentCount: Int,
    val layer2RuleCount: Int,
    val tbNetDriftKrw: Long,
    val tbVsGlDriftKrw: Long,
    val arAgingVsGlDriftKrw: Long,
    val apAgingVsGlDriftKrw: Long,
    val confirmationsVsAgingDriftKrw: Long,
    val inventoryEndingVsGlDriftKrw: Long,
    val cogsVsGlDriftKrw: Long,
    val fixedAssetsCostVsGlDriftKrw: Long,
    val fixedAssetsAccumDeprVsGlDriftKrw: Long,
    val fixedAssetsDeprExpVsGlDriftKrw: Long,
    val manifestSha256: String,
    val files: Map<String, String>,
) {
    fun allTieOutsZero(): Boolean =
        tbNetDriftKrw == 0L &&
            tbVsGlDriftKrw == 0L &&
            arAgingVsGlDriftKrw == 0L &&
            apAgingVsGlDriftKrw == 0L &&
            confirmationsVsAgingDriftKrw == 0L &&
            inventoryEndingVsGlDriftKrw == 0L &&
            cogsVsGlDriftKrw == 0L &&
            fixedAssetsCostVsGlDriftKrw == 0L &&
            fixedAssetsAccumDeprVsGlDriftKrw == 0L &&
            fixedAssetsDeprExpVsGlDriftKrw == 0L
}

/**
 * TX-05a (<₩500B unlisted external audit) 9-file PBC packager.
 * Executes strictly under `l0_auditor_readonly` against `audit_ro.*` security_barrier views.
 */
object Tx05aPbcPackager {
    private data class AccountMeta(val nameKo: String, val accountClass: String)

    private val ACCOUNT_CATALOG: Map<String, AccountMeta> = linkedMapOf(
        "1010" to AccountMeta("현금및현금성자산", "ASSET"),
        "1030" to AccountMeta("보통예금", "ASSET"),
        "1080" to AccountMeta("외상매출금", "ASSET"),
        "1081" to AccountMeta("대손충당금", "CONTRA_ASSET"),
        "1140" to AccountMeta("상품", "ASSET"),
        "1150" to AccountMeta("원재료", "ASSET"),
        "1160" to AccountMeta("제품", "ASSET"),
        "1350" to AccountMeta("부가가치세대급금", "ASSET"),
        "2010" to AccountMeta("토지", "ASSET"),
        "2020" to AccountMeta("건물", "ASSET"),
        "2021" to AccountMeta("건물감가상각누계액", "CONTRA_ASSET"),
        "2030" to AccountMeta("구축물", "ASSET"),
        "2031" to AccountMeta("구축물감가상각누계액", "CONTRA_ASSET"),
        "2040" to AccountMeta("기계장치", "ASSET"),
        "2041" to AccountMeta("기계장치감가상각누계액", "CONTRA_ASSET"),
        "2060" to AccountMeta("차량운반구", "ASSET"),
        "2061" to AccountMeta("차량운반구감가상각누계액", "CONTRA_ASSET"),
        "2080" to AccountMeta("비품", "ASSET"),
        "2081" to AccountMeta("비품감가상각누계액", "CONTRA_ASSET"),
        "2510" to AccountMeta("외상매입금", "LIABILITY"),
        "2550" to AccountMeta("부가가치세예수금", "LIABILITY"),
        "2590" to AccountMeta("미지급비용", "LIABILITY"),
        "2910" to AccountMeta("장기차입금", "LIABILITY"),
        "3110" to AccountMeta("자본금", "EQUITY"),
        "3750" to AccountMeta("이익잉여금", "EQUITY"),
        "4010" to AccountMeta("상품매출", "REVENUE"),
        "4020" to AccountMeta("제품매출", "REVENUE"),
        "4090" to AccountMeta("매출에누리및할인", "CONTRA_REVENUE"),
        "5010" to AccountMeta("상품매출원가", "COGS"),
        "5020" to AccountMeta("제품매출원가", "COGS"),
        "8010" to AccountMeta("급여", "EXPENSE"),
        "8180" to AccountMeta("감가상각비", "EXPENSE"),
        "8310" to AccountMeta("지급수수료", "EXPENSE"),
        // Layer-1 Korean K-GAAP 5-digit accounts (KoreanAccounts)
        "10100_CASH_BANK" to AccountMeta("보통예금(현금및현금성자산)", "ASSET"),
        "10800_AR_TRADE" to AccountMeta("외상매출금", "ASSET"),
        "11400_ADVANCE_OVERPAYMENT_AR" to AccountMeta("선급금(과오지급채권)", "ASSET"),
        "13500_VAT_INPUT" to AccountMeta("부가가치세대급금", "ASSET"),
        "14600_INVENTORY" to AccountMeta("상품(재고자산)", "ASSET"),
        "25100_AP_TRADE" to AccountMeta("외상매입금", "LIABILITY"),
        "25400_WITHHOLDING_NAT_PAYABLE" to AccountMeta("원천징수예수금(소득세)", "LIABILITY"),
        "25410_WITHHOLDING_LOCAL_PAYABLE" to AccountMeta("원천징수예수금(지방소득세)", "LIABILITY"),
        "25500_VAT_OUTPUT" to AccountMeta("부가가치세예수금", "LIABILITY"),
        "40100_SALES_REVENUE" to AccountMeta("상품매출", "REVENUE"),
        "40200_EXPORT_REVENUE_ZERO_VAT" to AccountMeta("수출매출(영세율)", "REVENUE"),
        "50100_COGS" to AccountMeta("상품매출원가", "COGS"),
        "51100_INVENTORY_SHRINKAGE_LOSS" to AccountMeta("재고자산감모손실", "COGS"),
        "51200_INVENTORY_SURPLUS_GAIN" to AccountMeta("재고자산수증이익", "REVENUE"),
        "61100_CONTRACTOR_SERVICE_EXPENSE" to AccountMeta("외주용역비", "EXPENSE"),
        "71100_FX_GAIN_REALIZED" to AccountMeta("외환차익", "REVENUE"),
        "71200_FX_GAIN_UNREALIZED" to AccountMeta("외화환산이익", "REVENUE"),
        "71900_OVERPAYMENT_RECOVERY_OFFSET" to AccountMeta("과오지급환입", "REVENUE"),
        "72100_FX_LOSS_REALIZED" to AccountMeta("외환차손", "EXPENSE"),
        "72200_FX_LOSS_UNREALIZED" to AccountMeta("외화환산손실", "EXPENSE"),
    )

    private val AR_ACCOUNTS = setOf("1080", "10800_AR_TRADE")
    private val AP_ACCOUNTS = setOf("2510", "25100_AP_TRADE")
    private val BASE_INVENTORY_ACCOUNTS = setOf("1140", "1150", "1160", "14600_INVENTORY")
    private val BASE_COGS_ACCOUNTS = setOf(
        "5010",
        "5020",
        "50100_COGS",
        "51100_INVENTORY_SHRINKAGE_LOSS",
        "51200_INVENTORY_SURPLUS_GAIN",
    )

    private fun absDiffExact(a: Long, b: Long): Long =
        BigInteger.valueOf(a).subtract(BigInteger.valueOf(b)).abs().longValueExact()

    private data class GlLegRow(
        val legId: String,
        val recordedSeq: Long,
        val occurredOn: LocalDate,
        val attributedPeriod: String,
        val bookId: String,
        val eventId: String,
        val recordType: String,
        val interventionTag: String,
        val targetRef: String?,
        val resourceClass: String,
        val itemId: String,
        val accountOrBinId: String,
        val unitCode: String,
        val unitScale: Int,
        val txnAmount: Long,
        val functionalAmount: Long,
        val partyId: String?,
        val orderOrProjectId: String?,
        val authorityActId: String,
        val payloadJson: String,
        val contextProvenanceJson: String?,
    )

    private data class CounterpartyInfo(
        val partyId: String,
        val canonicalName: String,
        val bizRegNo: String,
        val isRelatedParty: Boolean,
        val relationshipKind: String,
    )

    private data class ItemInfo(
        val itemId: String,
        val skuCode: String,
        val inventoryAccount: String,
        val cogsAccount: String,
        val valuationMethod: String,
    )

    fun assertAuditorReadOnlyConnection(conn: Connection, expectedRole: String = CpaAuditSchemaBootstrap.CANONICAL_AUDITOR_ROLE) {
        CpaAuditSchemaBootstrap.validateAuditorRoleName(expectedRole)
        val currentUser = conn.prepareStatement("SELECT current_user").use { ps ->
            ps.executeQuery().use { rs ->
                rs.next()
                rs.getString(1)
            }
        }
        if (currentUser != expectedRole) {
            throw CpaVerifierError(
                "ERR_AUDITOR_ROLE_REQUIRED",
                "Expected database role '$expectedRole', got '$currentUser'",
            )
        }
    }

    @JvmOverloads
    fun generatePackage(
        auditorConn: Connection,
        entityId: EntityId,
        fiscalYear: Int,
        outputDir: Path,
        expectedRole: String = CpaAuditSchemaBootstrap.CANONICAL_AUDITOR_ROLE,
    ): PbcTieOutReport = CpaAuditSchemaBootstrap.withAuditorEntityContext(auditorConn, entityId, expectedRole = expectedRole) {
        generatePackageScoped(auditorConn, entityId, fiscalYear, outputDir)
    }

    fun generatePackage(
        auditorConn: Connection,
        auditorCfg: CpaAuditorPgConfig,
        entityId: EntityId,
        fiscalYear: Int,
        outputDir: Path,
    ): PbcTieOutReport = generatePackage(auditorConn, entityId, fiscalYear, outputDir, expectedRole = auditorCfg.auditorRole)

    private fun generatePackageScoped(
        auditorConn: Connection,
        entityId: EntityId,
        fiscalYear: Int,
        outputDir: Path,
    ): PbcTieOutReport {
        Files.createDirectories(outputDir)
        val asOfDate = LocalDate.of(fiscalYear, 12, 31)
        val fyPrefix = "$fiscalYear-"

        val counterparties = loadCounterparties(auditorConn, entityId.value)
        val items = loadItems(auditorConn, entityId.value)
        val allLegs = loadLegsWithEventMeta(auditorConn, entityId.value, fyPrefix)
        val statutoryLegs = allLegs.filter { it.bookId == "STATUTORY" && it.resourceClass == "CURRENCY" }
        val physicalLegs = allLegs.filter { it.bookId == "PHYSICAL" && it.resourceClass == "INVENTORY_LOT" }
        val (allocBySettledLeg, allocBySettlingLeg) = loadFyAllocationTotals(auditorConn, entityId.value, fyPrefix)
        val rpLinks = loadBoardS398Links(auditorConn, entityId.value, fyPrefix)
        val actSignerMap = loadT3SignerMap(auditorConn, entityId.value)
        val l2Rules = loadLayer2RulesSnapshot(auditorConn, entityId.value, statutoryLegs)

        val generatedFiles = linkedMapOf<String, ByteArray>()

        // 01 Trial Balance & 02 General Ledger
        data class TbAccum(var openDr: Long = 0L, var openCr: Long = 0L, var perDr: Long = 0L, var perCr: Long = 0L)
        val tbMap = sortedMapOf<String, TbAccum>()
        val glEndingByAccount = linkedMapOf<String, Long>()
        val glCsv = StringBuilder()
        glCsv.appendLine(
            "recorded_seq,occurred_on,attributed_period,event_id,record_type,leg_id,account_code,party_id,debit_krw,credit_krw,net_krw,order_or_project_id,intervention_tag,authority_act_id",
        )
        for (l in statutoryLegs) {
            val acc = tbMap.getOrPut(l.accountOrBinId) { TbAccum() }
            val dr = if (l.functionalAmount > 0L) l.functionalAmount else 0L
            val cr = if (l.functionalAmount < 0L) -l.functionalAmount else 0L
            if (l.recordType == "gl.opening_balance_rp06a") {
                acc.openDr = Math.addExact(acc.openDr, dr)
                acc.openCr = Math.addExact(acc.openCr, cr)
            } else {
                acc.perDr = Math.addExact(acc.perDr, dr)
                acc.perCr = Math.addExact(acc.perCr, cr)
            }
            glEndingByAccount[l.accountOrBinId] = Math.addExact(glEndingByAccount[l.accountOrBinId] ?: 0L, l.functionalAmount)
            glCsv.appendLine(
                csvRow(
                    l.recordedSeq.toString(),
                    l.occurredOn.toString(),
                    l.attributedPeriod,
                    l.eventId,
                    l.recordType,
                    l.legId,
                    l.accountOrBinId,
                    l.partyId ?: "",
                    dr.toString(),
                    cr.toString(),
                    l.functionalAmount.toString(),
                    l.orderOrProjectId ?: "",
                    l.interventionTag,
                    l.authorityActId,
                ),
            )
        }

        val tbCsv = StringBuilder()
        tbCsv.appendLine(
            "account_code,account_name_ko,account_class,opening_debit_krw,opening_credit_krw,period_debit_krw,period_credit_krw,ending_debit_krw,ending_credit_krw,ending_net_krw",
        )
        var sumOpenDr = 0L
        var sumOpenCr = 0L
        var sumPerDr = 0L
        var sumPerCr = 0L
        var sumEndDr = 0L
        var sumEndCr = 0L
        var sumEndNet = 0L
        var closingAssetsKrw = 0L
        var tbVsGlDrift = 0L
        for ((acct, acc) in tbMap) {
            val meta = ACCOUNT_CATALOG[acct] ?: AccountMeta(acct, inferAccountClass(acct))
            val endNet = Math.addExact(Math.subtractExact(acc.openDr, acc.openCr), Math.subtractExact(acc.perDr, acc.perCr))
            val endDr = if (endNet > 0L) endNet else 0L
            val endCr = if (endNet < 0L) Math.negateExact(endNet) else 0L
            sumOpenDr = Math.addExact(sumOpenDr, acc.openDr)
            sumOpenCr = Math.addExact(sumOpenCr, acc.openCr)
            sumPerDr = Math.addExact(sumPerDr, acc.perDr)
            sumPerCr = Math.addExact(sumPerCr, acc.perCr)
            sumEndDr = Math.addExact(sumEndDr, endDr)
            sumEndCr = Math.addExact(sumEndCr, endCr)
            sumEndNet = Math.addExact(sumEndNet, endNet)
            if (meta.accountClass == "ASSET" || meta.accountClass == "CONTRA_ASSET") {
                closingAssetsKrw = Math.addExact(closingAssetsKrw, endNet)
            }
            tbVsGlDrift = Math.addExact(tbVsGlDrift, absDiffExact(endNet, glEndingByAccount[acct] ?: 0L))
            tbCsv.appendLine(
                csvRow(
                    acct,
                    meta.nameKo,
                    meta.accountClass,
                    acc.openDr.toString(),
                    acc.openCr.toString(),
                    acc.perDr.toString(),
                    acc.perCr.toString(),
                    endDr.toString(),
                    endCr.toString(),
                    endNet.toString(),
                ),
            )
        }
        tbCsv.appendLine(
            csvRow(
                "TOTAL",
                "합계",
                "TOTAL",
                sumOpenDr.toString(),
                sumOpenCr.toString(),
                sumPerDr.toString(),
                sumPerCr.toString(),
                sumEndDr.toString(),
                sumEndCr.toString(),
                sumEndNet.toString(),
            ),
        )
        if (closingAssetsKrw >= CpaVerifierModule.TX05A_MAX_ASSETS_EXCLUSIVE_KRW) {
            throw CpaVerifierError(
                "ERR_TX05A_EXCEEDS_500B_KSOX_THRESHOLD",
                "Closing assets $closingAssetsKrw KRW >= ₩500B K-SOX threshold (TX-05b required)",
            )
        }
        val tbNetDrift = Math.addExact(
            Math.addExact(absDiffExact(sumOpenDr, sumOpenCr), absDiffExact(sumPerDr, sumPerCr)),
            Math.addExact(absDiffExact(sumEndDr, sumEndCr), BigInteger.valueOf(sumEndNet).abs().longValueExact()),
        )

        generatedFiles["01_trial_balance_합계잔액시산표.csv"] = utf8NfcBytes(tbCsv.toString())
        generatedFiles["02_general_ledger_총계정원장.csv"] = utf8NfcBytes(glCsv.toString())

        // 03 AR/AP Aging (VAT-inclusive, FY cutoff enforced, unapplied credits/debits & reversals supported) & 04 Confirmations
        data class AgingBucket(
            var b0to30: Long = 0L,
            var b31to60: Long = 0L,
            var b61to90: Long = 0L,
            var bOver90: Long = 0L,
            var openInvoiceCount: Int = 0,
        ) {
            fun addToBucket(ageDays: Long, amount: Long) {
                when {
                    ageDays <= 30L -> b0to30 = Math.addExact(b0to30, amount)
                    ageDays <= 60L -> b31to60 = Math.addExact(b31to60, amount)
                    ageDays <= 90L -> b61to90 = Math.addExact(b61to90, amount)
                    else -> bOver90 = Math.addExact(bOver90, amount)
                }
            }

            fun total(): Long = Math.addExact(Math.addExact(b0to30, b31to60), Math.addExact(b61to90, bOver90))
        }
        val arAging = sortedMapOf<String, AgingBucket>()
        val apAging = sortedMapOf<String, AgingBucket>()
        for (l in statutoryLegs) {
            if (l.accountOrBinId !in AR_ACCOUNTS && l.accountOrBinId !in AP_ACCOUNTS) continue
            val pid = l.partyId
                ?: throw CpaVerifierError("ERR_MISSING_SUBLEDGER_PARTY", "Subledger leg ${l.legId} on ${l.accountOrBinId} missing party_id")
            val ageDays = ChronoUnit.DAYS.between(l.occurredOn, asOfDate)
            val key = "${l.accountOrBinId}|$pid"
            if (l.accountOrBinId in AR_ACCOUNTS) {
                if (l.functionalAmount > 0L) {
                    val settled = allocBySettledLeg[l.legId] ?: 0L
                    val open = Math.subtractExact(l.functionalAmount, settled)
                    if (open != 0L) {
                        val b = arAging.getOrPut(key) { AgingBucket() }
                        b.addToBucket(ageDays, open)
                        if (open > 0L) b.openInvoiceCount++
                    }
                } else if (l.functionalAmount < 0L) {
                    val grossCredit = Math.negateExact(l.functionalAmount)
                    val applied = allocBySettlingLeg[l.legId] ?: 0L
                    val unappliedCredit = Math.subtractExact(grossCredit, applied)
                    if (unappliedCredit != 0L) {
                        val b = arAging.getOrPut(key) { AgingBucket() }
                        b.addToBucket(ageDays, Math.negateExact(unappliedCredit))
                    }
                }
            } else {
                if (l.functionalAmount < 0L) {
                    val gross = Math.negateExact(l.functionalAmount)
                    val settled = allocBySettledLeg[l.legId] ?: 0L
                    val open = Math.subtractExact(gross, settled)
                    if (open != 0L) {
                        val b = apAging.getOrPut(key) { AgingBucket() }
                        b.addToBucket(ageDays, open)
                        if (open > 0L) b.openInvoiceCount++
                    }
                } else if (l.functionalAmount > 0L) {
                    val grossDebit = l.functionalAmount
                    val applied = allocBySettlingLeg[l.legId] ?: 0L
                    val unappliedDebit = Math.subtractExact(grossDebit, applied)
                    if (unappliedDebit != 0L) {
                        val b = apAging.getOrPut(key) { AgingBucket() }
                        b.addToBucket(ageDays, Math.negateExact(unappliedDebit))
                    }
                }
            }
        }

        val agingCsv = StringBuilder()
        agingCsv.appendLine("account_code,direction,party_id,canonical_name,bucket_0_30d_krw,bucket_31_60d_krw,bucket_61_90d_krw,bucket_over_90d_krw,total_open_krw,vat_inclusive")
        val confCsv = StringBuilder()
        confCsv.appendLine("confirmation_id,direction,account_code,party_id,canonical_name,biz_reg_no,as_of_date,confirmed_balance_krw,open_invoice_count,vat_inclusive")
        var sumArOpen = 0L
        var sumApOpen = 0L
        var sumArConf = 0L
        var sumApConf = 0L
        var confSeq = 0
        for ((key, b) in arAging) {
            val sep = key.indexOf('|')
            val acct = key.substring(0, sep)
            val pid = key.substring(sep + 1)
            val cp = counterparties[pid]
            val tot = b.total()
            sumArOpen = Math.addExact(sumArOpen, tot)
            agingCsv.appendLine(
                csvRow(acct, "AR", pid, cp?.canonicalName ?: pid, b.b0to30.toString(), b.b31to60.toString(), b.b61to90.toString(), b.bOver90.toString(), tot.toString(), "TRUE"),
            )
            if (tot != 0L) {
                confSeq++
                sumArConf = Math.addExact(sumArConf, tot)
                confCsv.appendLine(
                    csvRow("CONF-AR-${String.format("%03d", confSeq)}", "AR", acct, pid, cp?.canonicalName ?: pid, cp?.bizRegNo ?: "", asOfDate.toString(), tot.toString(), b.openInvoiceCount.toString(), "TRUE"),
                )
            }
        }
        for ((key, b) in apAging) {
            val sep = key.indexOf('|')
            val acct = key.substring(0, sep)
            val pid = key.substring(sep + 1)
            val cp = counterparties[pid]
            val tot = b.total()
            sumApOpen = Math.addExact(sumApOpen, tot)
            agingCsv.appendLine(
                csvRow(acct, "AP", pid, cp?.canonicalName ?: pid, b.b0to30.toString(), b.b31to60.toString(), b.b61to90.toString(), b.bOver90.toString(), tot.toString(), "TRUE"),
            )
            if (tot != 0L) {
                confSeq++
                sumApConf = Math.addExact(sumApConf, tot)
                confCsv.appendLine(
                    csvRow("CONF-AP-${String.format("%03d", confSeq)}", "AP", acct, pid, cp?.canonicalName ?: pid, cp?.bizRegNo ?: "", asOfDate.toString(), tot.toString(), b.openInvoiceCount.toString(), "TRUE"),
                )
            }
        }
        val arGl = AR_ACCOUNTS.fold(0L) { acc, acct -> Math.addExact(acc, glEndingByAccount[acct] ?: 0L) }
        val apGl = Math.negateExact(AP_ACCOUNTS.fold(0L) { acc, acct -> Math.addExact(acc, glEndingByAccount[acct] ?: 0L) })
        val arAgingVsGlDrift = absDiffExact(sumArOpen, arGl)
        val apAgingVsGlDrift = absDiffExact(sumApOpen, apGl)
        val confVsAgingDrift = Math.addExact(absDiffExact(sumArConf, sumArOpen), absDiffExact(sumApConf, sumApOpen))

        generatedFiles["03_ar_ap_aging_채권채무연령분석.csv"] = utf8NfcBytes(agingCsv.toString())
        generatedFiles["04_ar_ap_confirmations_채권채무조회서.csv"] = utf8NfcBytes(confCsv.toString())

        // 05 Related-Party Transactions (상법 §398)
        val rpCsv = StringBuilder()
        rpCsv.appendLine("event_id,occurred_on,attributed_period,party_id,canonical_name,relationship_kind,record_type,gross_amount_krw,board_resolution_event_id,board_authority_act_id")
        val rpEventsSeen = linkedSetOf<String>()
        var rpBoardLinked = 0
        val legsByEvent = statutoryLegs.groupBy { it.eventId }
        for ((evId, evLegs) in legsByEvent) {
            val rpPartyIds = evLegs.mapNotNull { it.partyId }.filter { counterparties[it]?.isRelatedParty == true }.distinct().sorted()
            if (rpPartyIds.isEmpty()) continue
            val first = evLegs.first()
            if (first.recordType == "gl.opening_balance_rp06a") continue
            for (pid in rpPartyIds) {
                val cp = counterparties.getValue(pid)
                val gross = evLegs.filter { it.functionalAmount > 0L }.fold(0L) { acc, r -> Math.addExact(acc, r.functionalAmount) }
                val board = rpLinks[evId to pid]
                if (board != null) rpBoardLinked++
                rpEventsSeen.add("$evId:$pid")
                rpCsv.appendLine(
                    csvRow(
                        evId,
                        first.occurredOn.toString(),
                        first.attributedPeriod,
                        pid,
                        cp.canonicalName,
                        cp.relationshipKind,
                        first.recordType,
                        gross.toString(),
                        board?.first ?: "",
                        board?.second ?: "",
                    ),
                )
            }
        }
        generatedFiles["05_related_party_transactions_특수관계자거래명세서.csv"] = utf8NfcBytes(rpCsv.toString())

        // 06 Post-Close Adjustments & Management Overrides (K-GAAS 240)
        val adjTags = setOf("CLOSED_PERIOD_CORRECTION", "REVERSAL", "SPOT_OVERRIDE", "HUMAN_EDITED_DRAFT")
        val adjCsv = StringBuilder()
        adjCsv.appendLine("event_id,occurred_on,attributed_period,record_type,intervention_tag,target_ref,debit_total_krw,signer_seat_id,signer_person_token_id,signer_saw_sha256,model_snapshot_id,authority_act_id")
        var postCloseCount = 0
        for ((evId, evLegs) in legsByEvent) {
            val first = evLegs.first()
            if (first.interventionTag in adjTags || first.attributedPeriod.contains("-ADJ")) {
                postCloseCount++
                val debitTotal = evLegs.filter { it.functionalAmount > 0L }.fold(0L) { acc, r -> Math.addExact(acc, r.functionalAmount) }
                val signer = actSignerMap[first.authorityActId]
                adjCsv.appendLine(
                    csvRow(
                        evId,
                        first.occurredOn.toString(),
                        first.attributedPeriod,
                        first.recordType,
                        first.interventionTag,
                        first.targetRef ?: "",
                        debitTotal.toString(),
                        signer?.seatId ?: "",
                        signer?.personTokenId ?: "",
                        signer?.signerSawSha256 ?: "",
                        signer?.modelSnapshotId ?: "NONE",
                        first.authorityActId,
                    ),
                )
            }
        }
        generatedFiles["06_post_close_adjustments_마감후수정분개명세서.csv"] = utf8NfcBytes(adjCsv.toString())

        // 07 TX-03a Inventory & COGS Rollforward (법인세법 시행령 §74)
        data class InvSkuRoll(
            var openQty: Long = 0L,
            var purchQty: Long = 0L,
            var bomConsQty: Long = 0L,
            var bomProdQty: Long = 0L,
            var soldQty: Long = 0L,
            var shrinkQty: Long = 0L,
            var openKrw: Long = 0L,
            var purchKrw: Long = 0L,
            var bomConvKrw: Long = 0L,
            var cogsKrw: Long = 0L,
            var shrinkKrw: Long = 0L,
        ) {
            fun endQty(): Long {
                val plus = Math.addExact(Math.addExact(openQty, purchQty), bomProdQty)
                val minus = Math.addExact(Math.addExact(bomConsQty, soldQty), shrinkQty)
                return Math.subtractExact(plus, minus)
            }
            fun endKrw(): Long {
                val plus = Math.addExact(Math.addExact(openKrw, purchKrw), bomConvKrw)
                val minus = Math.addExact(cogsKrw, shrinkKrw)
                return Math.subtractExact(plus, minus)
            }
            fun avgUnitCostKrw(): Long {
                val denom = Math.addExact(Math.addExact(openQty, purchQty), bomProdQty)
                if (denom <= 0L) return 0L
                val num = Math.addExact(Math.addExact(openKrw, purchKrw), if (bomConvKrw > 0L) bomConvKrw else 0L)
                return BigInteger.valueOf(num).divide(BigInteger.valueOf(denom)).longValueExact()
            }
        }
        val invRoll = sortedMapOf<String, InvSkuRoll>()
        for (itemId in items.keys.sorted()) invRoll[itemId] = InvSkuRoll()
        for (pl in physicalLegs) {
            if (pl.accountOrBinId.startsWith("WH_")) {
                val r = invRoll.getOrPut(pl.itemId) { InvSkuRoll() }
                when (pl.recordType) {
                    "inv.opening_balance_rp06a", "inv.physical_opening" -> if (pl.txnAmount > 0L) r.openQty = Math.addExact(r.openQty, pl.txnAmount)
                    "inv.purchase_receipt", "inv.physical_receipt" -> if (pl.txnAmount > 0L) r.purchQty = Math.addExact(r.purchQty, pl.txnAmount)
                    "inv.bom_conversion" -> {
                        if (pl.txnAmount < 0L) r.bomConsQty = Math.addExact(r.bomConsQty, Math.negateExact(pl.txnAmount)) else r.bomProdQty = Math.addExact(r.bomProdQty, pl.txnAmount)
                    }
                    "inv.sales_shipment", "inv.physical_shipment" -> if (pl.txnAmount < 0L) r.soldQty = Math.addExact(r.soldQty, Math.negateExact(pl.txnAmount))
                    "inv.stock_count_shrinkage" -> if (pl.txnAmount < 0L) r.shrinkQty = Math.addExact(r.shrinkQty, Math.negateExact(pl.txnAmount))
                    "fin.tx03a_month_end_cogs_close" -> {
                        if (pl.txnAmount < 0L) {
                            r.shrinkQty = Math.addExact(r.shrinkQty, Math.negateExact(pl.txnAmount))
                        } else if (pl.txnAmount > 0L) {
                            r.shrinkQty = Math.subtractExact(r.shrinkQty, pl.txnAmount)
                        }
                    }
                }
            }
        }
        val inventoryAccounts = BASE_INVENTORY_ACCOUNTS + items.values.map { it.inventoryAccount }
        val cogsAccounts = BASE_COGS_ACCOUNTS + items.values.map { it.cogsAccount }
        val itemsByInvAccount = items.values.groupBy { it.inventoryAccount }
        val tx03aShrinkRemainingByEvent = linkedMapOf<String, Long>()
        for (sl in statutoryLegs) {
            if (sl.accountOrBinId in inventoryAccounts) {
                val explicitSku = sl.itemId.ifBlank { extractPayloadString(sl.payloadJson, "item_id") }
                val skuId = if (explicitSku.isNotBlank()) {
                    explicitSku
                } else {
                    val candidates = itemsByInvAccount[sl.accountOrBinId].orEmpty()
                    when (candidates.size) {
                        1 -> candidates.first().itemId
                        0 -> throw CpaVerifierError(
                            "ERR_UNKNOWN_INVENTORY_SKU",
                            "No t1_item maps to inventory account ${sl.accountOrBinId} on leg ${sl.legId}",
                        )
                        else -> throw CpaVerifierError(
                            "ERR_AMBIGUOUS_SKU_ACCOUNT",
                            "Multiple SKUs (${candidates.map { it.itemId }}) share inventory account ${sl.accountOrBinId} on leg ${sl.legId} without explicit item_id",
                        )
                    }
                }
                val r = invRoll.getOrPut(skuId) { InvSkuRoll() }
                when (sl.recordType) {
                    "gl.opening_balance_rp06a" -> r.openKrw = Math.addExact(r.openKrw, sl.functionalAmount)
                    "ap.inventory_purchase" -> r.purchKrw = Math.addExact(r.purchKrw, sl.functionalAmount)
                    "inv.bom_cost_transfer" -> r.bomConvKrw = Math.addExact(r.bomConvKrw, sl.functionalAmount)
                    "tx03a.monthly_cogs_close" -> r.cogsKrw = Math.addExact(r.cogsKrw, Math.negateExact(sl.functionalAmount))
                    "inv.stock_count_shrinkage" -> r.shrinkKrw = Math.addExact(r.shrinkKrw, Math.negateExact(sl.functionalAmount))
                    "fin.tx03a_month_end_cogs_close" -> {
                        if (sl.functionalAmount > 0L) {
                            r.shrinkKrw = Math.subtractExact(r.shrinkKrw, sl.functionalAmount)
                        } else if (sl.functionalAmount < 0L) {
                            val absOut = Math.negateExact(sl.functionalAmount)
                            val shrinkHint = tx03aShrinkRemainingByEvent.getOrPut(sl.eventId) {
                                val rawShrink = extractPayloadString(sl.payloadJson, "shrinkage_loss_krw")
                                rawShrink.toLongOrNull() ?: 0L
                            }
                            if (shrinkHint > 0L && absOut == shrinkHint) {
                                r.shrinkKrw = Math.addExact(r.shrinkKrw, absOut)
                                tx03aShrinkRemainingByEvent[sl.eventId] = 0L
                            } else {
                                r.cogsKrw = Math.addExact(r.cogsKrw, absOut)
                            }
                        }
                    }
                    else -> {
                        if (sl.functionalAmount >= 0L) {
                            r.purchKrw = Math.addExact(r.purchKrw, sl.functionalAmount)
                        } else {
                            r.cogsKrw = Math.addExact(r.cogsKrw, Math.negateExact(sl.functionalAmount))
                        }
                    }
                }
            }
        }
        val invCsv = StringBuilder()
        invCsv.appendLine("item_id,sku_code,valuation_method,opening_qty,purchased_qty,bom_consumed_qty,bom_produced_qty,sold_qty,shrinkage_qty,ending_qty,opening_krw,purchases_krw,bom_conversion_krw,cogs_krw,shrinkage_krw,ending_krw,weighted_avg_unit_cost_krw")
        var totOpenQ = 0L
        var totPurchQ = 0L
        var totBomConsQ = 0L
        var totBomProdQ = 0L
        var totSoldQ = 0L
        var totShrinkQ = 0L
        var totEndQ = 0L
        var totOpenK = 0L
        var totPurchK = 0L
        var totBomConvK = 0L
        var totCogsK = 0L
        var totShrinkK = 0L
        var totEndK = 0L
        for ((itemId, r) in invRoll) {
            val info = items[itemId] ?: ItemInfo(itemId, itemId, "1140", "5010", "PERIODIC_AVG")
            val eq = r.endQty()
            val ek = r.endKrw()
            totOpenQ = Math.addExact(totOpenQ, r.openQty)
            totPurchQ = Math.addExact(totPurchQ, r.purchQty)
            totBomConsQ = Math.addExact(totBomConsQ, r.bomConsQty)
            totBomProdQ = Math.addExact(totBomProdQ, r.bomProdQty)
            totSoldQ = Math.addExact(totSoldQ, r.soldQty)
            totShrinkQ = Math.addExact(totShrinkQ, r.shrinkQty)
            totEndQ = Math.addExact(totEndQ, eq)
            totOpenK = Math.addExact(totOpenK, r.openKrw)
            totPurchK = Math.addExact(totPurchK, r.purchKrw)
            totBomConvK = Math.addExact(totBomConvK, r.bomConvKrw)
            totCogsK = Math.addExact(totCogsK, r.cogsKrw)
            totShrinkK = Math.addExact(totShrinkK, r.shrinkKrw)
            totEndK = Math.addExact(totEndK, ek)
            invCsv.appendLine(
                csvRow(
                    itemId,
                    info.skuCode,
                    info.valuationMethod,
                    r.openQty.toString(),
                    r.purchQty.toString(),
                    r.bomConsQty.toString(),
                    r.bomProdQty.toString(),
                    r.soldQty.toString(),
                    r.shrinkQty.toString(),
                    eq.toString(),
                    r.openKrw.toString(),
                    r.purchKrw.toString(),
                    r.bomConvKrw.toString(),
                    r.cogsKrw.toString(),
                    r.shrinkKrw.toString(),
                    ek.toString(),
                    r.avgUnitCostKrw().toString(),
                ),
            )
        }
        invCsv.appendLine(
            csvRow(
                "TOTAL",
                "합계",
                "PERIODIC_AVG",
                totOpenQ.toString(),
                totPurchQ.toString(),
                totBomConsQ.toString(),
                totBomProdQ.toString(),
                totSoldQ.toString(),
                totShrinkQ.toString(),
                totEndQ.toString(),
                totOpenK.toString(),
                totPurchK.toString(),
                totBomConvK.toString(),
                totCogsK.toString(),
                totShrinkK.toString(),
                totEndK.toString(),
                "0",
            ),
        )
        val glInvEnding = inventoryAccounts.fold(0L) { acc, acct -> Math.addExact(acc, glEndingByAccount[acct] ?: 0L) }
        val glCogsTotal = cogsAccounts.fold(0L) { acc, acct -> Math.addExact(acc, glEndingByAccount[acct] ?: 0L) }
        val invEndingVsGlDrift = absDiffExact(totEndK, glInvEnding)
        val cogsVsGlDrift = absDiffExact(Math.addExact(totCogsK, totShrinkK), glCogsTotal)
        generatedFiles["07_inventory_cogs_tx03a_재고자산수불원가명세서.csv"] = utf8NfcBytes(invCsv.toString())

        // 08 Fixed Assets Rollforward (dynamically discovers all 20xx cost/accum pairs present in GL)
        data class FaRoll(
            var openCost: Long = 0L,
            var additions: Long = 0L,
            var disposals: Long = 0L,
            var openAccum: Long = 0L,
            var periodDepr: Long = 0L,
            var dispAccum: Long = 0L,
        ) {
            fun endCost(): Long = Math.subtractExact(Math.addExact(openCost, additions), disposals)
            fun endAccum(): Long = Math.subtractExact(Math.addExact(openAccum, periodDepr), dispAccum)
            fun nbv(): Long = Math.subtractExact(endCost(), endAccum())
        }
        val discoveredCostAccts = sortedSetOf<String>()
        for (acct in tbMap.keys) {
            if (acct.length == 4 && acct.startsWith("20") && acct.all { it.isDigit() }) {
                val n = acct.toInt()
                if (n % 2 == 0) {
                    discoveredCostAccts.add(acct)
                } else {
                    discoveredCostAccts.add((n - 1).toString())
                }
            }
        }
        val faCostToAccum = linkedMapOf<String, String>()
        for (costAcct in discoveredCostAccts) {
            faCostToAccum[costAcct] = (costAcct.toInt() + 1).toString()
        }
        val faRolls = faCostToAccum.keys.associateWith { FaRoll() }.toMutableMap()
        val accumToCost = faCostToAccum.entries.associate { (c, a) -> a to c }
        for (sl in statutoryLegs) {
            if (sl.accountOrBinId in faCostToAccum) {
                val r = faRolls.getValue(sl.accountOrBinId)
                when {
                    sl.recordType == "gl.opening_balance_rp06a" -> r.openCost = Math.addExact(r.openCost, sl.functionalAmount)
                    sl.functionalAmount > 0L -> r.additions = Math.addExact(r.additions, sl.functionalAmount)
                    else -> r.disposals = Math.addExact(r.disposals, Math.negateExact(sl.functionalAmount))
                }
            } else if (sl.accountOrBinId in accumToCost) {
                val costAcct = accumToCost.getValue(sl.accountOrBinId)
                val r = faRolls.getValue(costAcct)
                when {
                    sl.recordType == "gl.opening_balance_rp06a" -> r.openAccum = Math.addExact(r.openAccum, Math.negateExact(sl.functionalAmount))
                    sl.functionalAmount < 0L -> r.periodDepr = Math.addExact(r.periodDepr, Math.negateExact(sl.functionalAmount))
                    else -> r.dispAccum = Math.addExact(r.dispAccum, sl.functionalAmount)
                }
            }
        }
        val faCsv = StringBuilder()
        faCsv.appendLine("asset_account_code,asset_class_ko,accum_depr_account_code,opening_cost_krw,additions_krw,disposals_krw,ending_cost_krw,opening_accum_depr_krw,period_depr_expense_krw,disposal_accum_depr_krw,ending_accum_depr_krw,net_book_value_krw")
        var faTotOpenC = 0L
        var faTotAdd = 0L
        var faTotDisp = 0L
        var faTotEndC = 0L
        var faTotOpenA = 0L
        var faTotDepr = 0L
        var faTotDispA = 0L
        var faTotEndA = 0L
        var faTotNbv = 0L
        for ((costAcct, accumAcct) in faCostToAccum) {
            val r = faRolls.getValue(costAcct)
            val ec = r.endCost()
            val ea = r.endAccum()
            val nbv = r.nbv()
            faTotOpenC = Math.addExact(faTotOpenC, r.openCost)
            faTotAdd = Math.addExact(faTotAdd, r.additions)
            faTotDisp = Math.addExact(faTotDisp, r.disposals)
            faTotEndC = Math.addExact(faTotEndC, ec)
            faTotOpenA = Math.addExact(faTotOpenA, r.openAccum)
            faTotDepr = Math.addExact(faTotDepr, r.periodDepr)
            faTotDispA = Math.addExact(faTotDispA, r.dispAccum)
            faTotEndA = Math.addExact(faTotEndA, ea)
            faTotNbv = Math.addExact(faTotNbv, nbv)
            faCsv.appendLine(
                csvRow(
                    costAcct,
                    ACCOUNT_CATALOG[costAcct]?.nameKo ?: costAcct,
                    accumAcct,
                    r.openCost.toString(),
                    r.additions.toString(),
                    r.disposals.toString(),
                    ec.toString(),
                    r.openAccum.toString(),
                    r.periodDepr.toString(),
                    r.dispAccum.toString(),
                    ea.toString(),
                    nbv.toString(),
                ),
            )
        }
        faCsv.appendLine(
            csvRow(
                "TOTAL",
                "합계",
                "",
                faTotOpenC.toString(),
                faTotAdd.toString(),
                faTotDisp.toString(),
                faTotEndC.toString(),
                faTotOpenA.toString(),
                faTotDepr.toString(),
                faTotDispA.toString(),
                faTotEndA.toString(),
                faTotNbv.toString(),
            ),
        )
        val glFaCost = faCostToAccum.keys.fold(0L) { acc, k -> Math.addExact(acc, glEndingByAccount[k] ?: 0L) }
        val glFaAccum = faCostToAccum.values.fold(0L) { acc, v -> Math.addExact(acc, Math.negateExact(glEndingByAccount[v] ?: 0L)) }
        val glFaDeprExp = glEndingByAccount["8180"] ?: 0L
        val faCostDrift = absDiffExact(faTotEndC, glFaCost)
        val faAccumDrift = absDiffExact(faTotEndA, glFaAccum)
        val faDeprExpDrift = absDiffExact(faTotDepr, glFaDeprExp)
        generatedFiles["08_fixed_assets_rollforward_유형자산명세서.csv"] = utf8NfcBytes(faCsv.toString())

        // 09 White-Box Layer-2 Custom Rules Snapshot
        val l2Json = CanonicalJson.serialize(
            mapOf(
                "schema_version" to "Layer2CustomRulesSnapshotV1",
                "entity_id" to entityId.value,
                "fiscal_year" to fiscalYear,
                "rules" to l2Rules,
            ),
        )
        generatedFiles["09_layer2_custom_rules_snapshot_맞춤수식명세서.json"] = utf8NfcBytes("$l2Json\n")

        // Write all 9 PBC files and compute deterministic manifest
        val fileHashes = linkedMapOf<String, String>()
        val fileDescriptors = linkedMapOf<String, Map<String, Any>>()
        for ((name, bytes) in generatedFiles.toSortedMap()) {
            Files.write(outputDir.resolve(name), bytes)
            val sha = CanonicalJson.sha256Tagged(bytes)
            fileHashes[name] = sha
            fileDescriptors[name] = mapOf("sha256" to sha, "bytes" to bytes.size.toLong())
        }

        val summaryObj = mapOf(
            "schema_version" to "Tx05aPbcManifestV1",
            "entity_id" to entityId.value,
            "fiscal_year" to fiscalYear,
            "as_of_date" to asOfDate.toString(),
            "closing_assets_krw" to closingAssetsKrw,
            "tx05a_threshold_exclusive_krw" to CpaVerifierModule.TX05A_MAX_ASSETS_EXCLUSIVE_KRW,
            "counts" to mapOf(
                "statutory_currency_legs" to statutoryLegs.size,
                "physical_inventory_legs" to physicalLegs.size,
                "confirmations" to confSeq,
                "related_party_transactions" to rpEventsSeen.size,
                "related_party_board_linked" to rpBoardLinked,
                "post_close_adjustments" to postCloseCount,
                "layer2_rules" to l2Rules.size,
            ),
            "tie_out_drifts_krw" to mapOf(
                "tb_net_drift_krw" to tbNetDrift,
                "tb_vs_gl_drift_krw" to tbVsGlDrift,
                "ar_aging_vs_gl_drift_krw" to arAgingVsGlDrift,
                "ap_aging_vs_gl_drift_krw" to apAgingVsGlDrift,
                "confirmations_vs_aging_drift_krw" to confVsAgingDrift,
                "inventory_ending_vs_gl_drift_krw" to invEndingVsGlDrift,
                "cogs_vs_gl_drift_krw" to cogsVsGlDrift,
                "fixed_assets_cost_vs_gl_drift_krw" to faCostDrift,
                "fixed_assets_accum_depr_vs_gl_drift_krw" to faAccumDrift,
                "fixed_assets_depr_exp_vs_gl_drift_krw" to faDeprExpDrift,
            ),
            "files" to fileDescriptors,
        )
        val manifestBytes = utf8NfcBytes("${CanonicalJson.serialize(summaryObj)}\n")
        Files.write(outputDir.resolve("pbc_summary_manifest.json"), manifestBytes)
        val manifestSha = CanonicalJson.sha256Tagged(manifestBytes)

        val report = PbcTieOutReport(
            entityId = entityId.value,
            fiscalYear = fiscalYear,
            asOfDate = asOfDate,
            closingAssetsKrw = closingAssetsKrw,
            totalStatutoryLegs = statutoryLegs.size,
            totalPhysicalLegs = physicalLegs.size,
            confirmationCount = confSeq,
            relatedPartyTxCount = rpEventsSeen.size,
            relatedPartyBoardLinkedCount = rpBoardLinked,
            postCloseAdjustmentCount = postCloseCount,
            layer2RuleCount = l2Rules.size,
            tbNetDriftKrw = tbNetDrift,
            tbVsGlDriftKrw = tbVsGlDrift,
            arAgingVsGlDriftKrw = arAgingVsGlDrift,
            apAgingVsGlDriftKrw = apAgingVsGlDrift,
            confirmationsVsAgingDriftKrw = confVsAgingDrift,
            inventoryEndingVsGlDriftKrw = invEndingVsGlDrift,
            cogsVsGlDriftKrw = cogsVsGlDrift,
            fixedAssetsCostVsGlDriftKrw = faCostDrift,
            fixedAssetsAccumDeprVsGlDriftKrw = faAccumDrift,
            fixedAssetsDeprExpVsGlDriftKrw = faDeprExpDrift,
            manifestSha256 = manifestSha,
            files = fileHashes,
        )
        if (!report.allTieOutsZero()) {
            throw CpaVerifierError("ERR_PBC_TIE_OUT_NONZERO", "TX-05a PBC tie-out drift non-zero: $report")
        }
        return report
    }

    private fun loadCounterparties(conn: Connection, entityId: String): Map<String, CounterpartyInfo> {
        val out = linkedMapOf<String, CounterpartyInfo>()
        val sql = """
            SELECT DISTINCT ON (party_id)
                party_id, canonical_name, external_reg_ids_json::text AS reg_json, attributes_json::text AS attr_json
            FROM audit_ro.v_t1_counterparty
            WHERE entity_id = ?
            ORDER BY party_id ASC, valid_from_seq DESC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val reg = Sw01CanonicalHash.parseJsonStrictNoFloats(rs.getString("reg_json"), "t1_counterparty.external_reg_ids")
                    val attr = Sw01CanonicalHash.parseJsonStrictNoFloats(rs.getString("attr_json"), "t1_counterparty.attributes")
                    val pid = rs.getString("party_id")
                    out[pid] = CounterpartyInfo(
                        partyId = pid,
                        canonicalName = CanonicalJson.normalizeNfc(rs.getString("canonical_name")),
                        bizRegNo = reg.get("biz_reg_no")?.asText() ?: "",
                        isRelatedParty = attr.get("is_related_party")?.asBoolean() ?: false,
                        relationshipKind = attr.get("relationship_kind")?.asText() ?: "",
                    )
                }
            }
        }
        return out
    }

    private fun loadItems(conn: Connection, entityId: String): Map<String, ItemInfo> {
        val out = linkedMapOf<String, ItemInfo>()
        val sql = """
            SELECT DISTINCT ON (item_id)
                item_id, sku_code, attributes_json::text AS attr_json
            FROM audit_ro.v_t1_item
            WHERE entity_id = ?
            ORDER BY item_id ASC, valid_from_seq DESC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val attr = Sw01CanonicalHash.parseJsonStrictNoFloats(rs.getString("attr_json"), "t1_item.attributes")
                    val iid = rs.getString("item_id")
                    out[iid] = ItemInfo(
                        itemId = iid,
                        skuCode = CanonicalJson.normalizeNfc(rs.getString("sku_code")),
                        inventoryAccount = attr.get("inventory_account")?.asText() ?: "1140",
                        cogsAccount = attr.get("cogs_account")?.asText() ?: "5010",
                        valuationMethod = attr.get("valuation_method")?.asText() ?: "PERIODIC_AVG",
                    )
                }
            }
        }
        return out
    }

    private fun loadLegsWithEventMeta(conn: Connection, entityId: String, fyPrefix: String): List<GlLegRow> {
        val out = mutableListOf<GlLegRow>()
        val sql = """
            SELECT l.leg_id, l.recorded_seq, l.occurred_on, l.attributed_period, l.book_id,
                   l.event_id, e.record_type, e.intervention_tag, e.target_ref,
                   l.resource_class, l.item_id, l.account_or_bin_id, l.unit_code, l.unit_scale,
                   l.txn_amount, l.functional_amount, l.party_id, l.order_or_project_id,
                   l.authority_act_id, e.payload_json::text AS payload_json,
                   e.context_provenance_json::text AS context_provenance_json
            FROM audit_ro.v_statutory_ledger_legs l
            JOIN audit_ro.v_statutory_events e
              ON e.entity_id = l.entity_id
             AND e.attributed_period = l.attributed_period
             AND e.event_id = l.event_id
            WHERE l.entity_id = ? AND l.attributed_period LIKE ?
            ORDER BY l.recorded_seq ASC, l.event_id ASC, l.leg_id ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, "$fyPrefix%")
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out.add(
                        GlLegRow(
                            legId = rs.getObject("leg_id").toString(),
                            recordedSeq = rs.getLong("recorded_seq"),
                            occurredOn = rs.getObject("occurred_on", LocalDate::class.java),
                            attributedPeriod = rs.getString("attributed_period"),
                            bookId = rs.getString("book_id"),
                            eventId = rs.getObject("event_id").toString(),
                            recordType = rs.getString("record_type"),
                            interventionTag = rs.getString("intervention_tag"),
                            targetRef = rs.getObject("target_ref")?.toString(),
                            resourceClass = rs.getString("resource_class"),
                            itemId = rs.getString("item_id"),
                            accountOrBinId = rs.getString("account_or_bin_id"),
                            unitCode = rs.getString("unit_code"),
                            unitScale = rs.getInt("unit_scale"),
                            txnAmount = rs.getLong("txn_amount"),
                            functionalAmount = rs.getLong("functional_amount"),
                            partyId = rs.getString("party_id"),
                            orderOrProjectId = rs.getString("order_or_project_id"),
                            authorityActId = rs.getObject("authority_act_id").toString(),
                            payloadJson = rs.getString("payload_json"),
                            contextProvenanceJson = rs.getString("context_provenance_json"),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun loadFyAllocationTotals(
        conn: Connection,
        entityId: String,
        fyPrefix: String,
    ): Pair<Map<String, Long>, Map<String, Long>> {
        val bySettled = linkedMapOf<String, Long>()
        val bySettling = linkedMapOf<String, Long>()
        val settledSql = """
            SELECT settled_leg_id, COALESCE(SUM(CASE WHEN is_reversal AND allocated_functional_amount > 0 THEN -allocated_functional_amount ELSE allocated_functional_amount END), 0) AS total_alloc
            FROM audit_ro.v_statutory_settlement_alloc
            WHERE entity_id = ? AND attributed_period LIKE ? AND settled_leg_period LIKE ?
            GROUP BY settled_leg_id
            ORDER BY settled_leg_id ASC
        """.trimIndent()
        conn.prepareStatement(settledSql).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, "$fyPrefix%")
            ps.setString(3, "$fyPrefix%")
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    bySettled[rs.getObject("settled_leg_id").toString()] = rs.getLong("total_alloc")
                }
            }
        }
        val settlingSql = """
            SELECT settling_leg_id, COALESCE(SUM(CASE WHEN is_reversal AND allocated_functional_amount > 0 THEN -allocated_functional_amount ELSE allocated_functional_amount END), 0) AS total_alloc
            FROM audit_ro.v_statutory_settlement_alloc
            WHERE entity_id = ? AND attributed_period LIKE ? AND settling_leg_period LIKE ?
            GROUP BY settling_leg_id
            ORDER BY settling_leg_id ASC
        """.trimIndent()
        conn.prepareStatement(settlingSql).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, "$fyPrefix%")
            ps.setString(3, "$fyPrefix%")
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    bySettling[rs.getObject("settling_leg_id").toString()] = rs.getLong("total_alloc")
                }
            }
        }
        return bySettled to bySettling
    }

    private fun loadBoardS398Links(conn: Connection, entityId: String, fyPrefix: String): Map<Pair<String, String>, Pair<String, String>> {
        val out = linkedMapOf<Pair<String, String>, Pair<String, String>>()
        val sql = """
            SELECT r.event_id, b.event_id AS board_event_id, b.authority_act_id AS board_act_id,
                   COALESCE(b.payload_json ->> 'party_id', '') AS board_party_id
            FROM audit_ro.v_statutory_record_links r
            JOIN audit_ro.v_statutory_events b
              ON b.entity_id = r.entity_id
             AND b.record_type = 'lg.board_resolution_s398'
             AND b.record_id = r.to_record_id
            WHERE r.entity_id = ? AND r.link_kind = 'BOARD_RESOLUTION_S398' AND r.attributed_period LIKE ?
              AND r.is_reversal = FALSE
              AND b.status <> 'REVERSED'
              AND NOT EXISTS (
                  SELECT 1
                  FROM audit_ro.v_statutory_record_links r_rev
                  WHERE r_rev.entity_id = r.entity_id
                    AND r_rev.is_reversal = TRUE
                    AND r_rev.reversal_of_link_id = r.link_id
              )
            ORDER BY r.event_id ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, "$fyPrefix%")
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val key = rs.getObject("event_id").toString() to rs.getString("board_party_id")
                    out[key] = rs.getObject("board_event_id").toString() to rs.getObject("board_act_id").toString()
                }
            }
        }
        return out
    }

    private data class SignerMeta(
        val seatId: String,
        val personTokenId: String,
        val signerSawSha256: String,
        val modelSnapshotId: String,
    )

    private fun loadT3SignerMap(conn: Connection, entityId: String): Map<String, SignerMeta> {
        val out = linkedMapOf<String, SignerMeta>()
        val sql = """
            SELECT act_id, actor_ref_json::text AS actor_json, signer_saw_sha256, model_snapshot_id
            FROM audit_ro.v_t3_sealed_acts
            WHERE entity_id = ?
            ORDER BY t3_seq ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val actor = Sw01CanonicalHash.parseJsonStrictNoFloats(rs.getString("actor_json"), "t3.actor_ref_json")
                    out[rs.getObject("act_id").toString()] = SignerMeta(
                        seatId = actor.get("seat_id")?.asText() ?: "",
                        personTokenId = actor.get("person_token_id")?.asText() ?: "",
                        signerSawSha256 = rs.getString("signer_saw_sha256") ?: "",
                        modelSnapshotId = rs.getString("model_snapshot_id") ?: "NONE",
                    )
                }
            }
        }
        return out
    }

    private fun loadLayer2RulesSnapshot(
        conn: Connection,
        entityId: String,
        statutoryLegs: List<GlLegRow>,
    ): List<Map<String, Any?>> {
        val invocCountByCalc = linkedMapOf<String, Int>()
        val outputSumByCalc = linkedMapOf<String, Long>()
        val seenEventsByCalc = linkedMapOf<String, MutableSet<String>>()
        for (l in statutoryLegs) {
            val provRaw = l.contextProvenanceJson ?: continue
            val prov = Sw01CanonicalHash.parseJsonStrictNoFloats(provRaw, "event.context_provenance_json")
            val calcNode = prov.get("calc_id") ?: continue
            if (calcNode.isNull) continue
            val calcId = Sw01CanonicalHash.requireTextualString(calcNode, "context_provenance_json.calc_id")
            val evSet = seenEventsByCalc.getOrPut(calcId) { linkedSetOf() }
            if (evSet.add(l.eventId)) {
                invocCountByCalc[calcId] = (invocCountByCalc[calcId] ?: 0) + 1
                val outNode = prov.get("output_minor")
                if (outNode != null && !outNode.isNull) {
                    val expectedOut = Sw01CanonicalHash.requireIntegralLong(outNode, "context_provenance_json.output_minor")
                    outputSumByCalc[calcId] = Math.addExact(outputSumByCalc[calcId] ?: 0L, expectedOut)
                }
            }
        }

        val out = mutableListOf<Map<String, Any?>>()
        val sql = """
            SELECT row_id, pack_id, pack_semver, manifest_sha256, ir_ast_json::text AS ir_json,
                   status, valid_from_seq, valid_to_seq
            FROM audit_ro.v_t1_entity_pack_pins
            WHERE entity_id = ? AND pack_id LIKE ?
            ORDER BY pack_id ASC, pack_semver ASC, valid_from_seq ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, "cust.$entityId.%")
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val packId = rs.getString("pack_id")
                    val packSemver = rs.getString("pack_semver")
                    val irNode = rs.getString("ir_json")?.let { Sw01CanonicalHash.parseJsonStrictNoFloats(it, "pack_pin.ir_ast_json") }
                    @Suppress("UNCHECKED_CAST")
                    val irMap = (Sw01CanonicalHash.jsonNodeToPlainValue(irNode) as? Map<String, Any?>) ?: emptyMap()
                    val calcId = irMap["calc_id"]?.toString() ?: "$packId.v$packSemver"
                    val formulaSource = irMap["formula_source"]?.toString() ?: ""
                    out.add(
                        linkedMapOf(
                            "row_id" to rs.getObject("row_id").toString(),
                            "calc_id" to calcId,
                            "pack_id" to packId,
                            "pack_semver" to packSemver,
                            "pin_status" to rs.getString("status"),
                            "manifest_sha256" to rs.getString("manifest_sha256"),
                            "effective_from_on" to irMap["effective_from_on"],
                            "effective_to_on" to irMap["effective_to_on"],
                            "formula_spec" to irMap["formula_spec"],
                            "formula_source" to formulaSource,
                            "formula_sha256" to CanonicalJson.sha256Tagged(CanonicalJson.normalizeNfc(formulaSource)),
                            "calc_source_plain_ko" to irMap["calc_source_plain_ko"],
                            "cfo_5d_approval_act_id" to irMap["cfo_5d_approval_act_id"],
                            "valid_from_seq" to rs.getLong("valid_from_seq"),
                            "valid_to_seq" to (rs.getObject("valid_to_seq") as? Number)?.toLong(),
                            "fy_invocation_count" to (invocCountByCalc[calcId] ?: 0),
                            "fy_total_output_minor" to (outputSumByCalc[calcId] ?: 0L),
                            "replay_12m_drift_krw" to (irMap["replay_12m_drift_krw"] ?: 0L),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun extractPayloadString(payloadJson: String, key: String): String {
        val node = Sw01CanonicalHash.parseJsonStrictNoFloats(payloadJson, "event.payload_json")
        return node.get(key)?.asText() ?: ""
    }

    private fun inferAccountClass(acct: String): String = when {
        acct.length == 4 && acct.startsWith("20") && acct.all { it.isDigit() } && acct.toInt() % 2 == 1 -> "CONTRA_ASSET"
        acct.startsWith("1") || (acct.length == 4 && acct.startsWith("20")) -> "ASSET"
        acct.startsWith("2") -> "LIABILITY"
        acct.startsWith("3") -> "EQUITY"
        acct.startsWith("4") || acct.startsWith("512") || acct.startsWith("71") -> "REVENUE"
        acct.startsWith("5") -> "COGS"
        else -> "EXPENSE"
    }

    private fun csvRow(vararg fields: String): String = fields.joinToString(",") { raw ->
        val s = CanonicalJson.normalizeNfc(raw)
        if (s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r')) {
            "\"${s.replace("\"", "\"\"")}\""
        } else {
            s
        }
    }

    private fun utf8NfcBytes(text: String): ByteArray =
        CanonicalJson.normalizeNfc(text).toByteArray(StandardCharsets.UTF_8)
}
