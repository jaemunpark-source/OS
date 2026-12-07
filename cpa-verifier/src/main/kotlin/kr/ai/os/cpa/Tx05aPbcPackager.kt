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
    )

    private val BASE_INVENTORY_ACCOUNTS = setOf("1140", "1150", "1160")
    private val BASE_COGS_ACCOUNTS = setOf("5010", "5020")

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

    fun assertAuditorReadOnlyConnection(conn: Connection, expectedRole: String = "l0_auditor_readonly") {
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

    fun generatePackage(
        auditorConn: Connection,
        entityId: EntityId,
        fiscalYear: Int,
        outputDir: Path,
    ): PbcTieOutReport {
        assertAuditorReadOnlyConnection(auditorConn)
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
            val endNet = (acc.openDr - acc.openCr) + (acc.perDr - acc.perCr)
            val endDr = if (endNet > 0L) endNet else 0L
            val endCr = if (endNet < 0L) -endNet else 0L
            sumOpenDr += acc.openDr
            sumOpenCr += acc.openCr
            sumPerDr += acc.perDr
            sumPerCr += acc.perCr
            sumEndDr += endDr
            sumEndCr += endCr
            sumEndNet += endNet
            if (meta.accountClass == "ASSET" || meta.accountClass == "CONTRA_ASSET") {
                closingAssetsKrw += endNet
            }
            tbVsGlDrift += kotlin.math.abs(endNet - (glEndingByAccount[acct] ?: 0L))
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
        val tbNetDrift = kotlin.math.abs(sumOpenDr - sumOpenCr) +
            kotlin.math.abs(sumPerDr - sumPerCr) +
            kotlin.math.abs(sumEndDr - sumEndCr) +
            kotlin.math.abs(sumEndNet)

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

            fun total(): Long = b0to30 + b31to60 + b61to90 + bOver90
        }
        val arAging = sortedMapOf<String, AgingBucket>()
        val apAging = sortedMapOf<String, AgingBucket>()
        for (l in statutoryLegs) {
            if (l.accountOrBinId != "1080" && l.accountOrBinId != "2510") continue
            val pid = l.partyId
                ?: throw CpaVerifierError("ERR_MISSING_SUBLEDGER_PARTY", "Subledger leg ${l.legId} on ${l.accountOrBinId} missing party_id")
            val ageDays = ChronoUnit.DAYS.between(l.occurredOn, asOfDate)
            if (l.accountOrBinId == "1080") {
                if (l.functionalAmount > 0L) {
                    val settled = allocBySettledLeg[l.legId] ?: 0L
                    val open = l.functionalAmount - settled
                    if (open != 0L) {
                        val b = arAging.getOrPut(pid) { AgingBucket() }
                        b.addToBucket(ageDays, open)
                        if (open > 0L) b.openInvoiceCount++
                    }
                } else if (l.functionalAmount < 0L) {
                    val grossCredit = -l.functionalAmount
                    val applied = allocBySettlingLeg[l.legId] ?: 0L
                    val unappliedCredit = grossCredit - applied
                    if (unappliedCredit != 0L) {
                        val b = arAging.getOrPut(pid) { AgingBucket() }
                        b.addToBucket(ageDays, -unappliedCredit)
                    }
                }
            } else {
                if (l.functionalAmount < 0L) {
                    val gross = -l.functionalAmount
                    val settled = allocBySettledLeg[l.legId] ?: 0L
                    val open = gross - settled
                    if (open != 0L) {
                        val b = apAging.getOrPut(pid) { AgingBucket() }
                        b.addToBucket(ageDays, open)
                        if (open > 0L) b.openInvoiceCount++
                    }
                } else if (l.functionalAmount > 0L) {
                    val grossDebit = l.functionalAmount
                    val applied = allocBySettlingLeg[l.legId] ?: 0L
                    val unappliedDebit = grossDebit - applied
                    if (unappliedDebit != 0L) {
                        val b = apAging.getOrPut(pid) { AgingBucket() }
                        b.addToBucket(ageDays, -unappliedDebit)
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
        for ((pid, b) in arAging) {
            val cp = counterparties[pid]
            val tot = b.total()
            sumArOpen += tot
            agingCsv.appendLine(
                csvRow("1080", "AR", pid, cp?.canonicalName ?: pid, b.b0to30.toString(), b.b31to60.toString(), b.b61to90.toString(), b.bOver90.toString(), tot.toString(), "TRUE"),
            )
            if (tot != 0L) {
                confSeq++
                sumArConf += tot
                confCsv.appendLine(
                    csvRow("CONF-AR-${String.format("%03d", confSeq)}", "AR", "1080", pid, cp?.canonicalName ?: pid, cp?.bizRegNo ?: "", asOfDate.toString(), tot.toString(), b.openInvoiceCount.toString(), "TRUE"),
                )
            }
        }
        for ((pid, b) in apAging) {
            val cp = counterparties[pid]
            val tot = b.total()
            sumApOpen += tot
            agingCsv.appendLine(
                csvRow("2510", "AP", pid, cp?.canonicalName ?: pid, b.b0to30.toString(), b.b31to60.toString(), b.b61to90.toString(), b.bOver90.toString(), tot.toString(), "TRUE"),
            )
            if (tot != 0L) {
                confSeq++
                sumApConf += tot
                confCsv.appendLine(
                    csvRow("CONF-AP-${String.format("%03d", confSeq)}", "AP", "2510", pid, cp?.canonicalName ?: pid, cp?.bizRegNo ?: "", asOfDate.toString(), tot.toString(), b.openInvoiceCount.toString(), "TRUE"),
                )
            }
        }
        val arGl = glEndingByAccount["1080"] ?: 0L
        val apGl = -(glEndingByAccount["2510"] ?: 0L)
        val arAgingVsGlDrift = kotlin.math.abs(sumArOpen - arGl)
        val apAgingVsGlDrift = kotlin.math.abs(sumApOpen - apGl)
        val confVsAgingDrift = kotlin.math.abs(sumArConf - sumArOpen) + kotlin.math.abs(sumApConf - sumApOpen)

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
                val gross = evLegs.filter { it.functionalAmount > 0L }.sumOf { it.functionalAmount }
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
                val debitTotal = evLegs.filter { it.functionalAmount > 0L }.sumOf { it.functionalAmount }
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
            fun endQty(): Long = openQty + purchQty + bomProdQty - bomConsQty - soldQty - shrinkQty
            fun endKrw(): Long = openKrw + purchKrw + bomConvKrw - cogsKrw - shrinkKrw
            fun avgUnitCostKrw(): Long {
                val denom = openQty + purchQty + bomProdQty
                if (denom <= 0L) return 0L
                val num = openKrw + purchKrw + if (bomConvKrw > 0L) bomConvKrw else 0L
                return BigInteger.valueOf(num).divide(BigInteger.valueOf(denom)).longValueExact()
            }
        }
        val invRoll = sortedMapOf<String, InvSkuRoll>()
        for (itemId in items.keys.sorted()) invRoll[itemId] = InvSkuRoll()
        for (pl in physicalLegs) {
            if (pl.accountOrBinId.startsWith("WH_")) {
                val r = invRoll.getOrPut(pl.itemId) { InvSkuRoll() }
                when (pl.recordType) {
                    "inv.opening_balance_rp06a" -> if (pl.txnAmount > 0L) r.openQty += pl.txnAmount
                    "inv.purchase_receipt" -> if (pl.txnAmount > 0L) r.purchQty += pl.txnAmount
                    "inv.bom_conversion" -> {
                        if (pl.txnAmount < 0L) r.bomConsQty += -pl.txnAmount else r.bomProdQty += pl.txnAmount
                    }
                    "inv.sales_shipment" -> if (pl.txnAmount < 0L) r.soldQty += -pl.txnAmount
                    "inv.stock_count_shrinkage" -> if (pl.txnAmount < 0L) r.shrinkQty += -pl.txnAmount
                }
            }
        }
        val inventoryAccounts = BASE_INVENTORY_ACCOUNTS + items.values.map { it.inventoryAccount }
        val cogsAccounts = BASE_COGS_ACCOUNTS + items.values.map { it.cogsAccount }
        val itemsByInvAccount = items.values.groupBy { it.inventoryAccount }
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
                    "gl.opening_balance_rp06a" -> r.openKrw += sl.functionalAmount
                    "ap.inventory_purchase" -> r.purchKrw += sl.functionalAmount
                    "inv.bom_cost_transfer" -> r.bomConvKrw += sl.functionalAmount
                    "tx03a.monthly_cogs_close" -> r.cogsKrw += -sl.functionalAmount
                    "inv.stock_count_shrinkage" -> r.shrinkKrw += -sl.functionalAmount
                    else -> {
                        if (sl.functionalAmount >= 0L) r.purchKrw += sl.functionalAmount else r.cogsKrw += -sl.functionalAmount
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
            totOpenQ += r.openQty
            totPurchQ += r.purchQty
            totBomConsQ += r.bomConsQty
            totBomProdQ += r.bomProdQty
            totSoldQ += r.soldQty
            totShrinkQ += r.shrinkQty
            totEndQ += eq
            totOpenK += r.openKrw
            totPurchK += r.purchKrw
            totBomConvK += r.bomConvKrw
            totCogsK += r.cogsKrw
            totShrinkK += r.shrinkKrw
            totEndK += ek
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
        val glInvEnding = inventoryAccounts.sumOf { glEndingByAccount[it] ?: 0L }
        val glCogsTotal = cogsAccounts.sumOf { glEndingByAccount[it] ?: 0L }
        val invEndingVsGlDrift = kotlin.math.abs(totEndK - glInvEnding)
        val cogsVsGlDrift = kotlin.math.abs((totCogsK + totShrinkK) - glCogsTotal)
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
            fun endCost(): Long = openCost + additions - disposals
            fun endAccum(): Long = openAccum + periodDepr - dispAccum
            fun nbv(): Long = endCost() - endAccum()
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
                    sl.recordType == "gl.opening_balance_rp06a" -> r.openCost += sl.functionalAmount
                    sl.functionalAmount > 0L -> r.additions += sl.functionalAmount
                    else -> r.disposals += -sl.functionalAmount
                }
            } else if (sl.accountOrBinId in accumToCost) {
                val costAcct = accumToCost.getValue(sl.accountOrBinId)
                val r = faRolls.getValue(costAcct)
                when {
                    sl.recordType == "gl.opening_balance_rp06a" -> r.openAccum += -sl.functionalAmount
                    sl.functionalAmount < 0L -> r.periodDepr += -sl.functionalAmount
                    else -> r.dispAccum += sl.functionalAmount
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
            faTotOpenC += r.openCost
            faTotAdd += r.additions
            faTotDisp += r.disposals
            faTotEndC += ec
            faTotOpenA += r.openAccum
            faTotDepr += r.periodDepr
            faTotDispA += r.dispAccum
            faTotEndA += ea
            faTotNbv += nbv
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
        val glFaCost = faCostToAccum.keys.sumOf { glEndingByAccount[it] ?: 0L }
        val glFaAccum = faCostToAccum.values.sumOf { -(glEndingByAccount[it] ?: 0L) }
        val glFaDeprExp = glEndingByAccount["8180"] ?: 0L
        val faCostDrift = kotlin.math.abs(faTotEndC - glFaCost)
        val faAccumDrift = kotlin.math.abs(faTotEndA - glFaAccum)
        val faDeprExpDrift = kotlin.math.abs(faTotDepr - glFaDeprExp)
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
            SELECT settled_leg_id, COALESCE(SUM(allocated_functional_amount), 0) AS total_alloc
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
            SELECT settling_leg_id, COALESCE(SUM(allocated_functional_amount), 0) AS total_alloc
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
                    outputSumByCalc[calcId] = (outputSumByCalc[calcId] ?: 0L) + expectedOut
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
        acct.startsWith("1") || acct.startsWith("20") -> "ASSET"
        acct.startsWith("2") -> "LIABILITY"
        acct.startsWith("3") -> "EQUITY"
        acct.startsWith("4") -> "REVENUE"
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
