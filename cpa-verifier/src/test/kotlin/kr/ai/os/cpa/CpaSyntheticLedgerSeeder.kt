package kr.ai.os.cpa

import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PiiVault
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.SparseMerkleTree256
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.sql.Connection
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class SeededAuditFixture(
    val entityId: EntityId,
    val fiscalYear: Int,
    val cfoPostCloseActId: UUID,
    val cfoPostCloseEventId: UUID,
    val activeLegalHoldId: UUID,
    val releasedLegalHoldId: UUID,
    val shreddedFieldKeyToken: String,
    val shreddedBlobKeyToken: String,
    val erasedPersonPiiToken: String,
    val hrBlobKeyTokens: List<String>,
    val hrFieldKeyToken: String,
    val hrEventIds: List<UUID>,
    val statutoryEventCount: Int,
    val statutoryLegCount: Int,
    val physicalLegCount: Int,
)

/**
 * Deterministic 12-month synthetic K-GAAP unlisted enterprise ledger seeder ((주)한빛정밀유통, <₩500B assets).
 * Uses deterministic UUIDs, timestamps, and synthetic AES-GCM keys/IVs so independent DB resets yield
 * byte-identical PBC and SW01 bundles (zero real customer rows).
 */
class CpaSyntheticLedgerSeeder(
    private val conn: Connection,
    private val entityId: EntityId = EntityId("ENT_HANBIT_2025"),
    private val fiscalYear: Int = 2025,
) {
    private val eid = entityId.value
    private var t3Seq = 0L
    private var recSeq = 0L
    private var prevT3Hash = Sw01CanonicalHash.GENESIS_HASH
    private var clockEpochSec = Instant.parse("2025-01-01T00:00:00Z").epochSecond

    private var hrT3Seq = 0L
    private var hrRecSeq = 0L
    private var hrPrevT3Hash = Sw01CanonicalHash.GENESIS_HASH

    private val staffActor = ActorRef(ActorKind.HUMAN, "human:hanbit_staff", "SEAT_FIN_STAFF", "pers_staff_01", "pkey_staff_01")
    private val mgrActor = ActorRef(ActorKind.HUMAN, "human:hanbit_mgr", "SEAT_FIN_MGR", "pers_mgr_01", "pkey_mgr_01")
    private val cfoActor = ActorRef(ActorKind.HUMAN, "human:hanbit_cfo", "SEAT_CFO", "pers_cfo_01", "pkey_cfo_01", hw2faVerified = true)
    private val boardActor = ActorRef(ActorKind.HUMAN, "human:hanbit_board_chair", "SEAT_BOARD", "pers_board_01", "pkey_board_01", hw2faVerified = true)
    private val notaryActor = ActorRef(ActorKind.SYSTEM_NOTARY, "system:notary")

    private val activeStatutoryKeyDigests = linkedMapOf<String, String>()
    private val activeStatutoryKeyTokens = linkedSetOf<String>()

    private fun detUuid(tag: String): UUID =
        UUID.nameUUIDFromBytes("$eid:$fiscalYear:$tag".toByteArray(StandardCharsets.UTF_8))

    private fun nextTs(advanceSeconds: Long = 60L): Instant {
        clockEpochSec += advanceSeconds
        return Instant.ofEpochSecond(clockEpochSec)
    }

    private fun detAesKey(tag: String): ByteArray =
        CanonicalJson.sha256Bytes("SYNTH_AES_KEY:$eid:$tag".toByteArray(StandardCharsets.UTF_8))

    private fun detEncryptAesGcm(keyBytes: ByteArray, plaintext: String, aadCtx: String, nonceTag: String): ByteArray {
        val nonce = CanonicalJson.sha256Bytes("SYNTH_NONCE:$eid:$nonceTag".toByteArray(StandardCharsets.UTF_8)).copyOfRange(0, 12)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aadCtx.toByteArray(StandardCharsets.UTF_8))
        val ct = cipher.doFinal(CanonicalJson.normalizeNfc(plaintext).toByteArray(StandardCharsets.UTF_8))
        return nonce + ct
    }

    private data class LegSpec(
        val bookId: String = "STATUTORY",
        val compartmentId: String = "FINANCE",
        val resourceClass: String = "CURRENCY",
        val itemId: String = "",
        val lotId: String = "",
        val accountOrBinId: String,
        val stockStatus: String = "N_A",
        val unitCode: String = "KRW",
        val unitScale: Int = 0,
        val txnAmount: Long,
        val functionalAmount: Long = txnAmount,
        val partyId: String? = null,
        val orderOrProjectId: String? = null,
        val allowNegativeBin: Boolean = false,
        val isCashLeg: Boolean = false,
    )

    private data class EvidSpec(
        val tag: String,
        val compartmentId: String = "FINANCE",
        val sourceChannel: SourceChannel,
        val storageUri: String,
        val retentionClass: String = "BOOK_10Y",
        val piiRefs: List<String> = emptyList(),
        val securityFenceTags: List<String> = emptyList(),
    )

    private data class LotEdgeSpec(
        val tag: String,
        val consumedItemId: String,
        val consumedLotId: String,
        val producedItemId: String,
        val producedLotId: String,
        val consumedQty: Long,
        val producedQty: Long,
    )

    private data class AllocSpec(
        val tag: String,
        val settlingLegPeriod: String,
        val settlingLegId: UUID,
        val settledLegPeriod: String,
        val settledLegId: UUID,
        val amountKrw: Long,
        val isCashSettlement: Boolean = true,
    )

    private data class LinkSpec(
        val tag: String,
        val fromRecordType: String,
        val fromRecordId: UUID,
        val toRecordType: String,
        val toRecordId: UUID,
        val linkKind: String,
        val compartmentId: String = "FINANCE",
    )

    private data class CommitResult(
        val actId: UUID,
        val eventId: UUID,
        val recordedSeq: Long,
        val legIds: List<UUID>,
        val evidenceIds: List<UUID>,
        val fieldKeyTokens: Map<String, String>,
        val blobKeyTokens: List<String>,
    )

    fun seedAll(): SeededAuditFixture {
        conn.autoCommit = false
        try {
            initChainHeads()
            seedLegalEntityAndSeats()
            seedCounterpartiesAndItems()

            // RP06A Opening Balances (2025-01-01)
            val openArLegs = linkedMapOf<String, Pair<String, UUID>>()
            val openApLegs = linkedMapOf<String, Pair<String, UUID>>()
            seedOpeningBalances(openArLegs, openApLegs)

            // White-Box Layer-2 Custom Rules (v1 archived H1 + v2 active H2 + volume bonus)
            val (l2RebateV1, l2RebateV2, l2VolBonus) = seedLayer2Rules()

            // Board Resolutions (상법 §398) for Related Parties
            val boardResCustRp = seedBoardResolution("CUST_RP_01", "BOARD-2025-01", LocalDate.of(fiscalYear, 1, 10))
            val boardResVendRp = seedBoardResolution("VEND_RP_02", "BOARD-2025-02", LocalDate.of(fiscalYear, 1, 12))

            // Track TX-03a running inventory qty & cost for exact periodic weighted-average COGS
            val qtyBySku = linkedMapOf("SKU_MERCH_A" to 14_000L, "SKU_RAW_B" to 12_000L, "SKU_FIN_C" to 6_000L)
            val costBySku = linkedMapOf("SKU_MERCH_A" to 1_400_000_000L, "SKU_RAW_B" to 600_000_000L, "SKU_FIN_C" to 900_000_000L)

            var lastDepreciationEventId: UUID? = null
            var retainedMemoEventId: UUID? = null
            var shredMemoEventId: UUID? = null
            var shredMemoKeyToken = ""
            var shredBlobKeyToken = ""
            var statEventCount = 0
            var statLegCount = 0
            var physLegCount = 0

            // Settle opening AR/AP in January
            for ((custId, perAndLeg) in openArLegs) {
                val (per, legId) = perAndLeg
                val settleAmt = 550_000_000L
                val r = commitFullEvent(
                    tag = "settle_open_ar_$custId",
                    occurredOn = LocalDate.of(fiscalYear, 1, 20),
                    period = "$fiscalYear-01",
                    recordType = "ar.cash_receipt",
                    actor = staffActor,
                    payload = mapOf("ref" to "OPEN-AR-$custId", "channel" to "BANK_FEED"),
                    legs = listOf(
                        LegSpec(accountOrBinId = "1030", txnAmount = settleAmt, partyId = custId, orderOrProjectId = "OPEN-AR-$custId", isCashLeg = true),
                        LegSpec(accountOrBinId = "1080", txnAmount = -settleAmt, partyId = custId, orderOrProjectId = "OPEN-AR-$custId"),
                    ),
                    evidence = listOf(
                        EvidSpec("ev_open_ar_$custId", sourceChannel = SourceChannel.BANK_FEED, storageUri = "s3://hanbit-worm/$fiscalYear/01/bank_open_ar_$custId.json"),
                    ),
                    allocBuilder = { legIds ->
                        listOf(AllocSpec("alloc_open_ar_$custId", "$fiscalYear-01", legIds[1], per, legId, settleAmt))
                    },
                )
                statEventCount++
                statLegCount += r.legIds.size
            }
            for ((vendId, perAndLeg) in openApLegs) {
                val (per, legId) = perAndLeg
                val settleAmt = 600_000_000L
                val r = commitFullEvent(
                    tag = "settle_open_ap_$vendId",
                    occurredOn = LocalDate.of(fiscalYear, 1, 22),
                    period = "$fiscalYear-01",
                    recordType = "ap.cash_payment",
                    actor = staffActor,
                    payload = mapOf("ref" to "OPEN-AP-$vendId", "channel" to "BANK_FEED"),
                    legs = listOf(
                        LegSpec(accountOrBinId = "2510", txnAmount = settleAmt, partyId = vendId, orderOrProjectId = "OPEN-AP-$vendId"),
                        LegSpec(accountOrBinId = "1030", txnAmount = -settleAmt, partyId = vendId, orderOrProjectId = "OPEN-AP-$vendId", isCashLeg = true),
                    ),
                    evidence = listOf(
                        EvidSpec("ev_open_ap_$vendId", sourceChannel = SourceChannel.BANK_FEED, storageUri = "s3://hanbit-worm/$fiscalYear/01/bank_open_ap_$vendId.json"),
                    ),
                    allocBuilder = { legIds ->
                        listOf(AllocSpec("alloc_open_ap_$vendId", "$fiscalYear-01", legIds[0], per, legId, settleAmt))
                    },
                )
                statEventCount++
                statLegCount += r.legIds.size
            }

            // 12 Monthly Operating Cycles
            for (m in 1..12) {
                val period = String.format("%04d-%02d", fiscalYear, m)
                val vendMerch = String.format("VEND_%02d", ((m - 1) % 8) + 1)
                val vendRaw = if (m % 3 == 0) "VEND_RP_02" else String.format("VEND_%02d", ((m + 2) % 8) + 1)
                val custMerch = String.format("CUST_%02d", ((m - 1) % 10) + 1)
                val custFin = if (m % 4 == 0) "CUST_RP_01" else String.format("CUST_%02d", ((m + 3) % 10) + 1)

                // 1. Merchandise purchase (SKU_MERCH_A: 2,500 EA @ ₩102,000 = ₩255,000,000 + 10% VAT)
                val purchMerchQty = 2_500L
                val purchMerchNet = 255_000_000L
                val purchMerchVat = 25_500_000L
                val purchMerchGross = purchMerchNet + purchMerchVat
                val merchApRes = commitFullEvent(
                    tag = "ap_merch_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 5),
                    period = period,
                    recordType = "ap.inventory_purchase",
                    actor = staffActor,
                    payload = mapOf("item_id" to "SKU_MERCH_A", "po_no" to "PO-M-$period"),
                    freeTextSlots = if (m == 2 || m == 6) mapOf("memo" to "정기 상품 입고 검수 완료 ($period)") else emptyMap(),
                    legs = listOf(
                        LegSpec(accountOrBinId = "1140", txnAmount = purchMerchNet, partyId = vendMerch, orderOrProjectId = "PO-M-$period"),
                        LegSpec(accountOrBinId = "1350", txnAmount = purchMerchVat, partyId = vendMerch, orderOrProjectId = "PO-M-$period"),
                        LegSpec(accountOrBinId = "2510", txnAmount = -purchMerchGross, partyId = vendMerch, orderOrProjectId = "PO-M-$period"),
                    ),
                    evidence = listOf(
                        EvidSpec("ev_ap_merch_$period", sourceChannel = SourceChannel.TAX_FEED, storageUri = "s3://hanbit-worm/$period/etax_ap_merch.xml"),
                    ),
                )
                if (m == 2) {
                    shredMemoEventId = merchApRes.eventId
                    shredMemoKeyToken = merchApRes.fieldKeyTokens.getValue("memo")
                    shredBlobKeyToken = merchApRes.blobKeyTokens.first()
                }
                if (m == 6) {
                    retainedMemoEventId = merchApRes.eventId
                }
                commitFullEvent(
                    tag = "inv_rcpt_merch_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 5),
                    period = period,
                    bookId = "PHYSICAL",
                    recordType = "inv.purchase_receipt",
                    actor = staffActor,
                    payload = mapOf("item_id" to "SKU_MERCH_A", "po_no" to "PO-M-$period"),
                    legs = listOf(
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_MERCH_A", lotId = "LOT-M-$period", accountOrBinId = "WH_MAIN", stockStatus = "AVAILABLE", unitCode = "EA", txnAmount = purchMerchQty, functionalAmount = 0L),
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_MERCH_A", lotId = "LOT-M-$period", accountOrBinId = "EXT_SUPPLIER_IN", stockStatus = "N_A", unitCode = "EA", txnAmount = -purchMerchQty, functionalAmount = 0L, allowNegativeBin = true),
                    ),
                )
                qtyBySku["SKU_MERCH_A"] = qtyBySku.getValue("SKU_MERCH_A") + purchMerchQty
                costBySku["SKU_MERCH_A"] = costBySku.getValue("SKU_MERCH_A") + purchMerchNet

                // 2. Raw material purchase (SKU_RAW_B: 2,000 EA @ ₩51,000 = ₩102,000,000 + 10% VAT; related party on Q-end months)
                val purchRawQty = 2_000L
                val purchRawNet = 102_000_000L
                val purchRawVat = 10_200_000L
                val purchRawGross = purchRawNet + purchRawVat
                val rawApRes = commitFullEvent(
                    tag = "ap_raw_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 8),
                    period = period,
                    recordType = "ap.inventory_purchase",
                    actor = staffActor,
                    payload = mapOf("item_id" to "SKU_RAW_B", "po_no" to "PO-R-$period"),
                    legs = listOf(
                        LegSpec(accountOrBinId = "1150", txnAmount = purchRawNet, partyId = vendRaw, orderOrProjectId = "PO-R-$period"),
                        LegSpec(accountOrBinId = "1350", txnAmount = purchRawVat, partyId = vendRaw, orderOrProjectId = "PO-R-$period"),
                        LegSpec(accountOrBinId = "2510", txnAmount = -purchRawGross, partyId = vendRaw, orderOrProjectId = "PO-R-$period"),
                    ),
                    evidence = listOf(
                        EvidSpec("ev_ap_raw_$period", sourceChannel = SourceChannel.TAX_FEED, storageUri = "s3://hanbit-worm/$period/etax_ap_raw.xml"),
                    ),
                    linkBuilder = { evId ->
                        if (vendRaw == "VEND_RP_02") {
                            listOf(LinkSpec("lnk_s398_ap_$period", "ap.inventory_purchase", evId, "lg.board_resolution_s398", boardResVendRp, "BOARD_RESOLUTION_S398"))
                        } else {
                            emptyList()
                        }
                    },
                )
                commitFullEvent(
                    tag = "inv_rcpt_raw_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 8),
                    period = period,
                    bookId = "PHYSICAL",
                    recordType = "inv.purchase_receipt",
                    actor = staffActor,
                    payload = mapOf("item_id" to "SKU_RAW_B", "po_no" to "PO-R-$period"),
                    legs = listOf(
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_RAW_B", lotId = "LOT-R-$period", accountOrBinId = "WH_MAIN", stockStatus = "AVAILABLE", unitCode = "EA", txnAmount = purchRawQty, functionalAmount = 0L),
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_RAW_B", lotId = "LOT-R-$period", accountOrBinId = "EXT_SUPPLIER_IN", stockStatus = "N_A", unitCode = "EA", txnAmount = -purchRawQty, functionalAmount = 0L, allowNegativeBin = true),
                    ),
                )
                qtyBySku["SKU_RAW_B"] = qtyBySku.getValue("SKU_RAW_B") + purchRawQty
                costBySku["SKU_RAW_B"] = costBySku.getValue("SKU_RAW_B") + purchRawNet

                // 3. Single-level BOM conversion (consume 1,800 EA SKU_RAW_B -> produce 900 EA SKU_FIN_C)
                val bomConsQty = 1_800L
                val bomProdQty = 900L
                val rawAvgCost = BigInteger.valueOf(costBySku.getValue("SKU_RAW_B"))
                    .multiply(BigInteger.valueOf(bomConsQty))
                    .divide(BigInteger.valueOf(qtyBySku.getValue("SKU_RAW_B")))
                    .longValueExact()
                commitFullEvent(
                    tag = "inv_bom_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 12),
                    period = period,
                    bookId = "PHYSICAL",
                    recordType = "inv.bom_conversion",
                    actor = staffActor,
                    payload = mapOf("consumed_item_id" to "SKU_RAW_B", "produced_item_id" to "SKU_FIN_C"),
                    legs = listOf(
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_RAW_B", lotId = "LOT-R-$period", accountOrBinId = "WH_MAIN", stockStatus = "CONSUMED", unitCode = "EA", txnAmount = -bomConsQty, functionalAmount = 0L),
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_RAW_B", lotId = "LOT-R-$period", accountOrBinId = "BOM_WIP_CLEARING", stockStatus = "N_A", unitCode = "EA", txnAmount = bomConsQty, functionalAmount = 0L, allowNegativeBin = true),
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_FIN_C", lotId = "LOT-F-$period", accountOrBinId = "WH_MAIN", stockStatus = "AVAILABLE", unitCode = "EA", txnAmount = bomProdQty, functionalAmount = 0L),
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_FIN_C", lotId = "LOT-F-$period", accountOrBinId = "BOM_WIP_CLEARING", stockStatus = "N_A", unitCode = "EA", txnAmount = -bomProdQty, functionalAmount = 0L, allowNegativeBin = true),
                    ),
                    lotEdges = listOf(
                        LotEdgeSpec("bom_edge_$period", "SKU_RAW_B", "LOT-R-$period", "SKU_FIN_C", "LOT-F-$period", bomConsQty, bomProdQty),
                    ),
                )
                commitFullEvent(
                    tag = "inv_bom_cost_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 12),
                    period = period,
                    recordType = "inv.bom_cost_transfer",
                    actor = staffActor,
                    payload = mapOf("bom_ref" to "BOM-$period"),
                    legs = listOf(
                        LegSpec(accountOrBinId = "1160", txnAmount = rawAvgCost, orderOrProjectId = "BOM-$period"),
                        LegSpec(accountOrBinId = "1150", txnAmount = -rawAvgCost, orderOrProjectId = "BOM-$period"),
                    ),
                )
                qtyBySku["SKU_RAW_B"] = qtyBySku.getValue("SKU_RAW_B") - bomConsQty
                costBySku["SKU_RAW_B"] = costBySku.getValue("SKU_RAW_B") - rawAvgCost
                qtyBySku["SKU_FIN_C"] = qtyBySku.getValue("SKU_FIN_C") + bomProdQty
                costBySku["SKU_FIN_C"] = costBySku.getValue("SKU_FIN_C") + rawAvgCost

                // 4. Sales invoices (Merchandise 2,200 EA @ ₩150,000 + Finished Goods 800 EA @ ₩240,000, + 10% VAT)
                val soldMerchQty = 2_200L
                val salesMerchNet = 330_000_000L
                val salesMerchVat = 33_000_000L
                val salesMerchGross = salesMerchNet + salesMerchVat
                val merchArRes = commitFullEvent(
                    tag = "ar_merch_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 15),
                    period = period,
                    recordType = "ar.sales_invoice",
                    actor = staffActor,
                    payload = mapOf("item_id" to "SKU_MERCH_A", "so_no" to "SO-M-$period"),
                    legs = listOf(
                        LegSpec(accountOrBinId = "1080", txnAmount = salesMerchGross, partyId = custMerch, orderOrProjectId = "SO-M-$period"),
                        LegSpec(accountOrBinId = "4010", txnAmount = -salesMerchNet, partyId = custMerch, orderOrProjectId = "SO-M-$period"),
                        LegSpec(accountOrBinId = "2550", txnAmount = -salesMerchVat, partyId = custMerch, orderOrProjectId = "SO-M-$period"),
                    ),
                    evidence = listOf(
                        EvidSpec("ev_ar_merch_$period", sourceChannel = SourceChannel.ESIGN_BILATERAL, storageUri = "s3://hanbit-worm/$period/esign_so_merch.pdf"),
                    ),
                )
                commitFullEvent(
                    tag = "inv_ship_merch_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 15),
                    period = period,
                    bookId = "PHYSICAL",
                    recordType = "inv.sales_shipment",
                    actor = staffActor,
                    payload = mapOf("item_id" to "SKU_MERCH_A", "so_no" to "SO-M-$period"),
                    legs = listOf(
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_MERCH_A", lotId = "LOT-M-$period", accountOrBinId = "WH_MAIN", stockStatus = "CONSUMED", unitCode = "EA", txnAmount = -soldMerchQty, functionalAmount = 0L),
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_MERCH_A", lotId = "LOT-M-$period", accountOrBinId = "EXT_CUSTOMER_OUT", stockStatus = "N_A", unitCode = "EA", txnAmount = soldMerchQty, functionalAmount = 0L, allowNegativeBin = true),
                    ),
                )

                val soldFinQty = 800L
                val salesFinNet = 192_000_000L
                val salesFinVat = 19_200_000L
                val salesFinGross = salesFinNet + salesFinVat
                val finArRes = commitFullEvent(
                    tag = "ar_fin_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 18),
                    period = period,
                    recordType = "ar.sales_invoice",
                    actor = staffActor,
                    payload = mapOf("item_id" to "SKU_FIN_C", "so_no" to "SO-F-$period"),
                    legs = listOf(
                        LegSpec(accountOrBinId = "1080", txnAmount = salesFinGross, partyId = custFin, orderOrProjectId = "SO-F-$period"),
                        LegSpec(accountOrBinId = "4020", txnAmount = -salesFinNet, partyId = custFin, orderOrProjectId = "SO-F-$period"),
                        LegSpec(accountOrBinId = "2550", txnAmount = -salesFinVat, partyId = custFin, orderOrProjectId = "SO-F-$period"),
                    ),
                    evidence = listOf(
                        EvidSpec("ev_ar_fin_$period", sourceChannel = SourceChannel.TAX_FEED, storageUri = "s3://hanbit-worm/$period/etax_ar_fin.xml"),
                    ),
                    linkBuilder = { evId ->
                        if (custFin == "CUST_RP_01") {
                            listOf(LinkSpec("lnk_s398_ar_$period", "ar.sales_invoice", evId, "lg.board_resolution_s398", boardResCustRp, "BOARD_RESOLUTION_S398"))
                        } else {
                            emptyList()
                        }
                    },
                )
                commitFullEvent(
                    tag = "inv_ship_fin_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 18),
                    period = period,
                    bookId = "PHYSICAL",
                    recordType = "inv.sales_shipment",
                    actor = staffActor,
                    payload = mapOf("item_id" to "SKU_FIN_C", "so_no" to "SO-F-$period"),
                    legs = listOf(
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_FIN_C", lotId = "LOT-F-$period", accountOrBinId = "WH_MAIN", stockStatus = "CONSUMED", unitCode = "EA", txnAmount = -soldFinQty, functionalAmount = 0L),
                        LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_FIN_C", lotId = "LOT-F-$period", accountOrBinId = "EXT_CUSTOMER_OUT", stockStatus = "N_A", unitCode = "EA", txnAmount = soldFinQty, functionalAmount = 0L, allowNegativeBin = true),
                    ),
                )

                // 5. Partial / full AR & AP settlements (leave months 9..12 partially open across all 4 aging buckets)
                if (m <= 8) {
                    commitFullEvent(
                        tag = "cash_ar_merch_$period",
                        occurredOn = LocalDate.of(fiscalYear, m, 25),
                        period = period,
                        recordType = "ar.cash_receipt",
                        actor = staffActor,
                        payload = mapOf("so_no" to "SO-M-$period"),
                        legs = listOf(
                            LegSpec(accountOrBinId = "1030", txnAmount = salesMerchGross, partyId = custMerch, orderOrProjectId = "SO-M-$period", isCashLeg = true),
                            LegSpec(accountOrBinId = "1080", txnAmount = -salesMerchGross, partyId = custMerch, orderOrProjectId = "SO-M-$period"),
                        ),
                        evidence = listOf(
                            EvidSpec("ev_bank_ar_m_$period", sourceChannel = SourceChannel.BANK_FEED, storageUri = "s3://hanbit-worm/$period/bank_ar_m.json"),
                        ),
                        allocBuilder = { lIds ->
                            listOf(AllocSpec("alloc_ar_m_$period", period, lIds[1], period, merchArRes.legIds[0], salesMerchGross))
                        },
                    )
                    commitFullEvent(
                        tag = "cash_ap_merch_$period",
                        occurredOn = LocalDate.of(fiscalYear, m, 26),
                        period = period,
                        recordType = "ap.cash_payment",
                        actor = staffActor,
                        payload = mapOf("po_no" to "PO-M-$period"),
                        legs = listOf(
                            LegSpec(accountOrBinId = "2510", txnAmount = purchMerchGross, partyId = vendMerch, orderOrProjectId = "PO-M-$period"),
                            LegSpec(accountOrBinId = "1030", txnAmount = -purchMerchGross, partyId = vendMerch, orderOrProjectId = "PO-M-$period", isCashLeg = true),
                        ),
                        evidence = listOf(
                            EvidSpec("ev_bank_ap_m_$period", sourceChannel = SourceChannel.BANK_FEED, storageUri = "s3://hanbit-worm/$period/bank_ap_m.json"),
                        ),
                        allocBuilder = { lIds ->
                            listOf(AllocSpec("alloc_ap_m_$period", period, lIds[0], period, merchApRes.legIds[2], purchMerchGross))
                        },
                    )
                }
                if (m <= 9) {
                    val finPay = if (m == 9) salesFinGross / 2L else salesFinGross
                    commitFullEvent(
                        tag = "cash_ar_fin_$period",
                        occurredOn = LocalDate.of(fiscalYear, m, 27),
                        period = period,
                        recordType = "ar.cash_receipt",
                        actor = staffActor,
                        payload = mapOf("so_no" to "SO-F-$period"),
                        legs = listOf(
                            LegSpec(accountOrBinId = "1030", txnAmount = finPay, partyId = custFin, orderOrProjectId = "SO-F-$period", isCashLeg = true),
                            LegSpec(accountOrBinId = "1080", txnAmount = -finPay, partyId = custFin, orderOrProjectId = "SO-F-$period"),
                        ),
                        allocBuilder = { lIds ->
                            listOf(AllocSpec("alloc_ar_f_$period", period, lIds[1], period, finArRes.legIds[0], finPay))
                        },
                        linkBuilder = { evId ->
                            if (custFin == "CUST_RP_01") {
                                listOf(LinkSpec("lnk_s398_cash_ar_$period", "ar.cash_receipt", evId, "lg.board_resolution_s398", boardResCustRp, "BOARD_RESOLUTION_S398"))
                            } else {
                                emptyList()
                            }
                        },
                    )
                    val rawPay = if (m == 9) purchRawGross / 2L else purchRawGross
                    commitFullEvent(
                        tag = "cash_ap_raw_$period",
                        occurredOn = LocalDate.of(fiscalYear, m, 27),
                        period = period,
                        recordType = "ap.cash_payment",
                        actor = staffActor,
                        payload = mapOf("po_no" to "PO-R-$period"),
                        legs = listOf(
                            LegSpec(accountOrBinId = "2510", txnAmount = rawPay, partyId = vendRaw, orderOrProjectId = "PO-R-$period"),
                            LegSpec(accountOrBinId = "1030", txnAmount = -rawPay, partyId = vendRaw, orderOrProjectId = "PO-R-$period", isCashLeg = true),
                        ),
                        allocBuilder = { lIds ->
                            listOf(AllocSpec("alloc_ap_r_$period", period, lIds[0], period, rawApRes.legIds[2], rawPay))
                        },
                        linkBuilder = { evId ->
                            if (vendRaw == "VEND_RP_02") {
                                listOf(LinkSpec("lnk_s398_cash_ap_$period", "ap.cash_payment", evId, "lg.board_resolution_s398", boardResVendRp, "BOARD_RESOLUTION_S398"))
                            } else {
                                emptyList()
                            }
                        },
                    )
                }

                // 6. Monthly TX-03a Periodic Weighted-Average COGS Close
                val cogsMerch = BigInteger.valueOf(costBySku.getValue("SKU_MERCH_A"))
                    .multiply(BigInteger.valueOf(soldMerchQty))
                    .divide(BigInteger.valueOf(qtyBySku.getValue("SKU_MERCH_A")))
                    .longValueExact()
                val cogsFin = BigInteger.valueOf(costBySku.getValue("SKU_FIN_C"))
                    .multiply(BigInteger.valueOf(soldFinQty))
                    .divide(BigInteger.valueOf(qtyBySku.getValue("SKU_FIN_C")))
                    .longValueExact()
                commitFullEvent(
                    tag = "tx03a_cogs_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 28),
                    period = period,
                    recordType = "tx03a.monthly_cogs_close",
                    actor = mgrActor,
                    payload = mapOf("valuation_method" to "PERIODIC_AVG", "period" to period),
                    legs = listOf(
                        LegSpec(accountOrBinId = "5010", txnAmount = cogsMerch, orderOrProjectId = "COGS-$period"),
                        LegSpec(accountOrBinId = "1140", txnAmount = -cogsMerch, orderOrProjectId = "COGS-$period"),
                        LegSpec(accountOrBinId = "5020", txnAmount = cogsFin, orderOrProjectId = "COGS-$period"),
                        LegSpec(accountOrBinId = "1160", txnAmount = -cogsFin, orderOrProjectId = "COGS-$period"),
                    ),
                )
                qtyBySku["SKU_MERCH_A"] = qtyBySku.getValue("SKU_MERCH_A") - soldMerchQty
                costBySku["SKU_MERCH_A"] = costBySku.getValue("SKU_MERCH_A") - cogsMerch
                qtyBySku["SKU_FIN_C"] = qtyBySku.getValue("SKU_FIN_C") - soldFinQty
                costBySku["SKU_FIN_C"] = costBySku.getValue("SKU_FIN_C") - cogsFin

                // 7. Monthly Fixed-Asset Depreciation (₩45,000,000: ₩20M building + ₩25M machinery)
                val deprRes = commitFullEvent(
                    tag = "fa_depr_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 28),
                    period = period,
                    recordType = "fa.monthly_depreciation",
                    actor = mgrActor,
                    payload = mapOf("period" to period, "schedule" to "STRAIGHT_LINE"),
                    legs = listOf(
                        LegSpec(accountOrBinId = "8180", txnAmount = 45_000_000L, orderOrProjectId = "DEPR-$period"),
                        LegSpec(accountOrBinId = "2021", txnAmount = -20_000_000L, orderOrProjectId = "DEPR-$period"),
                        LegSpec(accountOrBinId = "2041", txnAmount = -25_000_000L, orderOrProjectId = "DEPR-$period"),
                    ),
                )
                lastDepreciationEventId = deprRes.eventId

                // 8. Monthly Payroll Summary Import (₩120,000,000 via MANUAL_FORM)
                commitFullEvent(
                    tag = "payroll_$period",
                    occurredOn = LocalDate.of(fiscalYear, m, 28),
                    period = period,
                    recordType = "gl.payroll_summary_import",
                    actor = mgrActor,
                    payload = mapOf("period" to period, "source" to "OUTSOURCED_PAYROLL_SUMMARY"),
                    legs = listOf(
                        LegSpec(accountOrBinId = "8010", txnAmount = 120_000_000L, partyId = "VEND_PAYROLL", orderOrProjectId = "PAY-$period"),
                        LegSpec(accountOrBinId = "1030", txnAmount = -120_000_000L, partyId = "VEND_PAYROLL", orderOrProjectId = "PAY-$period", isCashLeg = true),
                    ),
                    evidence = listOf(
                        EvidSpec("ev_payroll_$period", sourceChannel = SourceChannel.MANUAL_FORM, storageUri = "s3://hanbit-worm/$period/payroll_summary.csv"),
                    ),
                )

                // Q2 Machinery Addition
                if (m == 6) {
                    commitFullEvent(
                        tag = "fa_add_machinery_2025_06",
                        occurredOn = LocalDate.of(fiscalYear, 6, 15),
                        period = period,
                        recordType = "fa.asset_acquisition",
                        actor = cfoActor,
                        actKind = "SIGN:SINGLE_ITEM",
                        signatureScope = "SINGLE_ITEM",
                        authorityBasis = "CFO_5D_SIGNED",
                        signerSawText = "유형자산 기계장치 신규 취득 승인 ₩400,000,000 (2025-06-15)",
                        proposerActor = mgrActor,
                        payload = mapOf("asset_class" to "2040", "capex_id" to "CAPEX-2025-01"),
                        legs = listOf(
                            LegSpec(accountOrBinId = "2040", txnAmount = 400_000_000L, orderOrProjectId = "CAPEX-2025-01"),
                            LegSpec(accountOrBinId = "1030", txnAmount = -400_000_000L, orderOrProjectId = "CAPEX-2025-01", isCashLeg = true),
                        ),
                    )
                }

                // Quarterly Layer-2 Custom Math Invocations (v1 in Q1/Q2, v2 in Q3/Q4, plus volume bonus in Q4)
                if (m in setOf(3, 6, 9, 12)) {
                    val rule = if (m <= 6) l2RebateV1 else l2RebateV2
                    val baseSales = 220_000_000L
                    val inputs = mapOf("base_sales_minor" to baseSales)
                    val outKrw = Sw01CanonicalHash.evaluateLayer2Formula(rule.formulaSpec, inputs)
                    commitFullEvent(
                        tag = "l2_rebate_q${m / 3}",
                        occurredOn = LocalDate.of(fiscalYear, m, 28),
                        period = period,
                        packId = rule.packId,
                        packSemver = rule.packSemver,
                        recordType = "cust.dealer_rebate_accrual",
                        actor = mgrActor,
                        contextProvenance = mapOf(
                            "calc_id" to rule.calcId,
                            "calc_sha256" to rule.formulaSha256,
                            "inputs" to inputs,
                            "output_minor" to outKrw,
                        ),
                        payload = mapOf("quarter" to "Q${m / 3}", "party_id" to "CUST_01"),
                        legs = listOf(
                            LegSpec(accountOrBinId = "4090", txnAmount = outKrw, partyId = "CUST_01", orderOrProjectId = "REB-Q${m / 3}"),
                            LegSpec(accountOrBinId = "2590", txnAmount = -outKrw, partyId = "CUST_01", orderOrProjectId = "REB-Q${m / 3}"),
                        ),
                    )
                }
                if (m == 12) {
                    val volInputs = mapOf("qty_minor" to 1_200L)
                    val volOut = Sw01CanonicalHash.evaluateLayer2Formula(l2VolBonus.formulaSpec, volInputs)
                    commitFullEvent(
                        tag = "l2_vol_bonus_fy",
                        occurredOn = LocalDate.of(fiscalYear, 12, 29),
                        period = period,
                        packId = l2VolBonus.packId,
                        packSemver = l2VolBonus.packSemver,
                        recordType = "cust.volume_bonus_custom_calc",
                        actor = mgrActor,
                        contextProvenance = mapOf(
                            "calc_id" to l2VolBonus.calcId,
                            "calc_sha256" to l2VolBonus.formulaSha256,
                            "inputs" to volInputs,
                            "output_minor" to volOut,
                        ),
                        payload = mapOf("party_id" to "CUST_02"),
                        legs = listOf(
                            LegSpec(accountOrBinId = "4090", txnAmount = volOut, partyId = "CUST_02", orderOrProjectId = "VB-2025"),
                            LegSpec(accountOrBinId = "2590", txnAmount = -volOut, partyId = "CUST_02", orderOrProjectId = "VB-2025"),
                        ),
                    )

                    // Year-end stock-count shrinkage (50 EA SKU_MERCH_A)
                    val shrinkQty = 50L
                    val shrinkKrw = BigInteger.valueOf(costBySku.getValue("SKU_MERCH_A"))
                        .multiply(BigInteger.valueOf(shrinkQty))
                        .divide(BigInteger.valueOf(qtyBySku.getValue("SKU_MERCH_A")))
                        .longValueExact()
                    commitFullEvent(
                        tag = "inv_shrink_phys_2025_12",
                        occurredOn = LocalDate.of(fiscalYear, 12, 30),
                        period = period,
                        bookId = "PHYSICAL",
                        recordType = "inv.stock_count_shrinkage",
                        actor = mgrActor,
                        payload = mapOf("item_id" to "SKU_MERCH_A", "count_ref" to "CNT-2025-12"),
                        legs = listOf(
                            LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_MERCH_A", lotId = "LOT-M-2025-12", accountOrBinId = "WH_MAIN", stockStatus = "SCRAPPED", unitCode = "EA", txnAmount = -shrinkQty, functionalAmount = 0L),
                            LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_MERCH_A", lotId = "LOT-M-2025-12", accountOrBinId = "SHRINK_CLEARING", stockStatus = "N_A", unitCode = "EA", txnAmount = shrinkQty, functionalAmount = 0L, allowNegativeBin = true),
                        ),
                    )
                    commitFullEvent(
                        tag = "inv_shrink_fin_2025_12",
                        occurredOn = LocalDate.of(fiscalYear, 12, 30),
                        period = period,
                        recordType = "inv.stock_count_shrinkage",
                        actor = mgrActor,
                        payload = mapOf("item_id" to "SKU_MERCH_A", "count_ref" to "CNT-2025-12"),
                        legs = listOf(
                            LegSpec(accountOrBinId = "5010", txnAmount = shrinkKrw, orderOrProjectId = "CNT-2025-12"),
                            LegSpec(accountOrBinId = "1140", txnAmount = -shrinkKrw, orderOrProjectId = "CNT-2025-12"),
                        ),
                    )
                    qtyBySku["SKU_MERCH_A"] = qtyBySku.getValue("SKU_MERCH_A") - shrinkQty
                    costBySku["SKU_MERCH_A"] = costBySku.getValue("SKU_MERCH_A") - shrinkKrw
                }

                if (m == 12) {
                    // Bounded Batch Approval (SIGN:BATCH_ROOT + SIGN:BATCH_ITEM_COMMIT) on 2025-12-20 before period close
                    seedBoundedBatchExample()
                }

                // Close period (months 1..11 FILED_LOCKED; month 12 CLOSED_CORRECTION_WINDOW)
                val targetState = if (m <= 11) "FILED_LOCKED" else "CLOSED_CORRECTION_WINDOW"
                val closedSeq = recSeq
                recordPeriodTransition("STATUTORY", period, LocalDate.of(fiscalYear, m, 1), LocalDate.of(fiscalYear, m, 28), targetState, closedSeq)
                recordPeriodTransition("PHYSICAL", period, LocalDate.of(fiscalYear, m, 1), LocalDate.of(fiscalYear, m, 28), targetState, closedSeq)
            }

            // Post-Close Adjustment in 2025-12-ADJ1 (K-GAAS 240 + CFO WYSIWYS + PDF_UPLOAD evidence)
            val adjRes = commitFullEvent(
                tag = "post_close_adj_2025_12_adj1",
                occurredOn = LocalDate.of(fiscalYear, 12, 31),
                period = "$fiscalYear-12-ADJ1",
                recordType = "gl.post_close_adjustment",
                interventionTag = "CLOSED_PERIOD_CORRECTION",
                targetRef = lastDepreciationEventId,
                actor = cfoActor,
                actKind = "SIGN:SINGLE_ITEM",
                signatureScope = "SINGLE_ITEM",
                authorityBasis = "CFO_5D_SIGNED",
                signerSawText = "2025년 결산 마감 후 감사조정분개 승인: 지급수수료 미지급계상 ₩15,000,000 (CFO 2FA 확인)",
                proposerActor = mgrActor,
                modelOrigin = "AWS_BEDROCK_AP_NORTHEAST_2",
                modelSnapshotId = "anthropic.claude-sonnet-5-v1:0",
                payload = mapOf("adj_code" to "ADJ-2025-01", "reason" to "AUDIT_FEE_ACCRUAL"),
                legs = listOf(
                    LegSpec(accountOrBinId = "8310", txnAmount = 15_000_000L, orderOrProjectId = "ADJ-2025-01"),
                    LegSpec(accountOrBinId = "2590", txnAmount = -15_000_000L, orderOrProjectId = "ADJ-2025-01"),
                ),
                evidence = listOf(
                    EvidSpec("ev_adj_2025", sourceChannel = SourceChannel.PDF_UPLOAD, storageUri = "s3://hanbit-worm/$fiscalYear-12-ADJ1/audit_accrual_memo.pdf"),
                ),
            )
            recordPeriodTransition("STATUTORY", "$fiscalYear-12-ADJ1", LocalDate.of(fiscalYear, 12, 31), LocalDate.of(fiscalYear, 12, 31), "FILED_LOCKED", recSeq)

            // HR Class-0 PII Isolation Canaries (isolated chain hr_class0_pii; MUST NEVER leak to l0_auditor_readonly)
            val (hrEventIds, hrBlobKeys, hrFieldKey) = seedHrClass0Canaries()

            // PII Governance: Person PII + Legal Holds + FIELD_KEY/BLOB_KEY/PERSON_PII Erasures w/ SparseMerkleTree256
            val retainedPiiTok = "pii_hanbit_retained_01"
            val erasedPiiTok = "pii_hanbit_erased_02"
            insertPersonPii(retainedPiiTok, "VENDOR_CONTACT", "김영수", "810203-1000011", "010-2222-3333")
            insertPersonPii(erasedPiiTok, "FORMER_CONTACT", "박민준", "850405-1000022", "010-4444-5555")

            val activeHoldId = setLegalHold("hold_active_tax_audit", "EVENT", retainedMemoEventId!!.toString(), "NTS_TAX_AUDIT_2025")
            val releasedHoldId = setLegalHold("hold_released_memo", "EVENT", shredMemoEventId!!.toString(), "TEMP_REVIEW_HOLD")
            releaseLegalHold(releasedHoldId, "EVENT", shredMemoEventId.toString(), "TEMP_REVIEW_HOLD")

            shredStatutoryFieldKey(shredMemoEventId, "memo", shredMemoKeyToken, "PIPA_21_RETENTION_EXPIRED")
            shredStatutoryBlobKey(shredBlobKeyToken, "PIPA_21_RETENTION_EXPIRED")
            eraseStatutoryPersonPii(erasedPiiTok, "PIPA_21_SUBJECT_REQUEST")

            // Lock-Free Read-Access Log + 2 Hourly Merkle + SparseMerkleTree256 Seals
            seedReadAccessAndHourlySeals(retainedPiiTok)

            // Final T3 Statutory Active-Key SparseMerkleTree256 Seal (binds wrapped_field_keys.json 100%)
            sealStatutoryActiveKeySmt()

            // Count totals directly from DB for fixture summary
            conn.prepareStatement("SELECT COUNT(*) FROM public.event WHERE entity_id = ? AND chain_id = 'default'").use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs -> rs.next(); statEventCount = rs.getInt(1) }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ? AND book_id = 'STATUTORY' AND resource_class = 'CURRENCY'").use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs -> rs.next(); statLegCount = rs.getInt(1) }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ? AND book_id = 'PHYSICAL' AND resource_class = 'INVENTORY_LOT'").use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs -> rs.next(); physLegCount = rs.getInt(1) }
            }

            conn.commit()
            return SeededAuditFixture(
                entityId = entityId,
                fiscalYear = fiscalYear,
                cfoPostCloseActId = adjRes.actId,
                cfoPostCloseEventId = adjRes.eventId,
                activeLegalHoldId = activeHoldId,
                releasedLegalHoldId = releasedHoldId,
                shreddedFieldKeyToken = shredMemoKeyToken,
                shreddedBlobKeyToken = shredBlobKeyToken,
                erasedPersonPiiToken = erasedPiiTok,
                hrBlobKeyTokens = hrBlobKeys,
                hrFieldKeyToken = hrFieldKey,
                hrEventIds = hrEventIds,
                statutoryEventCount = statEventCount,
                statutoryLegCount = statLegCount,
                physicalLegCount = physLegCount,
            )
        } catch (e: Throwable) {
            runCatching { conn.rollback() }
            throw e
        }
    }

    private fun initChainHeads() {
        for (cid in listOf("default", "hr_class0_pii")) {
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
            ).use { ps ->
                ps.setString(1, eid)
                ps.setString(2, cid)
                ps.executeUpdate()
            }
        }
    }

    private fun seedLegalEntityAndSeats() {
        val leRowId = detUuid("t1_le")
        val leExtReg = mapOf("biz_reg_no" to "110-81-55001", "corp_reg_no" to "110111-0055001")
        val leAttrs = mapOf("company_name_ko" to "(주)한빛정밀유통", "listing_status" to "UNLISTED")
        val reqPacks = listOf("kr_statutory.v1")
        conn.prepareStatement(
            """
            INSERT INTO t1_legal_entity
              (row_id, entity_id, jurisdiction_code, functional_currency, functional_minor_unit_scale,
               external_reg_ids_json, iana_timezone, fiscal_year_end_mmdd, required_packs, attributes_json, valid_from_seq)
            VALUES (?,?, 'KR', 'KRW', 0, ?::jsonb, 'Asia/Seoul', '12-31', ARRAY['kr_statutory.v1'], ?::jsonb, 0)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, leRowId)
            ps.setString(2, eid)
            ps.setString(3, CanonicalJson.serialize(leExtReg))
            ps.setString(4, CanonicalJson.serialize(leAttrs))
            ps.executeUpdate()
        }
        commitFullEvent(
            tag = "sys_legal_entity",
            occurredOn = LocalDate.of(fiscalYear, 1, 1),
            period = "$fiscalYear-01",
            packId = "sys.core",
            recordType = "sys.legal_entity",
            compartmentId = "GOV",
            actor = cfoActor,
            authorityBasis = "STATUTORY_GOVERNANCE",
            payload = mapOf(
                "row_id" to leRowId.toString(),
                "entity_id" to eid,
                "jurisdiction_code" to "KR",
                "functional_currency" to "KRW",
                "functional_minor_unit_scale" to 0L,
                "external_reg_ids_json" to leExtReg,
                "iana_timezone" to "Asia/Seoul",
                "fiscal_year_end_mmdd" to "12-31",
                "required_packs" to reqPacks,
                "attributes_json" to leAttrs,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )

        val seatSpecs = listOf(
            Triple("SEAT_FIN_STAFF", "FIN_STAFF", "INDIVIDUAL_SEAT"),
            Triple("SEAT_FIN_MGR", "FIN_MGR", "INDIVIDUAL_SEAT"),
            Triple("SEAT_CFO", "CFO", "INDIVIDUAL_SEAT"),
            Triple("SEAT_BOARD", "BOARD_S398", "BODY_COMMITTEE"),
        )
        val seatComps = listOf("FINANCE", "GOV", "PRIVACY")
        for ((sid, code, kind) in seatSpecs) {
            val seatRowId = detUuid("seat_$sid")
            conn.prepareStatement(
                """
                INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq)
                VALUES (?,?,?,?,?,ARRAY['FINANCE','GOV','PRIVACY'],'ACTIVE',0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, seatRowId)
                ps.setString(2, sid)
                ps.setString(3, eid)
                ps.setString(4, code)
                ps.setString(5, kind)
                ps.executeUpdate()
            }
            commitFullEvent(
                tag = "sys_seat_$sid",
                occurredOn = LocalDate.of(fiscalYear, 1, 1),
                period = "$fiscalYear-01",
                packId = "sys.core",
                recordType = "sys.org_seat",
                compartmentId = "GOV",
                actor = cfoActor,
                authorityBasis = "STATUTORY_GOVERNANCE",
                payload = mapOf(
                    "row_id" to seatRowId.toString(),
                    "seat_id" to sid,
                    "seat_code" to code,
                    "seat_kind" to kind,
                    "compartment_ids" to seatComps,
                    "role_tags" to emptyList<String>(),
                    "status" to "ACTIVE",
                    "valid_from_seq" to 0L,
                    "valid_to_seq" to null,
                ),
            )
        }

        val holdingSpecs = listOf(
            Triple("SEAT_FIN_STAFF", "pers_staff_01", "pkey_staff_01"),
            Triple("SEAT_FIN_MGR", "pers_mgr_01", "pkey_mgr_01"),
            Triple("SEAT_CFO", "pers_cfo_01", "pkey_cfo_01"),
            Triple("SEAT_BOARD", "pers_board_01", "pkey_board_01"),
        )
        val holdEffIso = "2025-01-01T00:00:00Z"
        for ((sid, ptok, pkey) in holdingSpecs) {
            val holdRowId = detUuid("hold_$sid")
            val hid = "hold_$sid"
            conn.prepareStatement(
                """
                INSERT INTO t1_seat_holding
                  (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq)
                VALUES (?,?,?,?,?,?,'PRIMARY',?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, holdRowId)
                ps.setString(2, hid)
                ps.setString(3, eid)
                ps.setString(4, sid)
                ps.setString(5, ptok)
                ps.setString(6, pkey)
                ps.setTimestamp(7, Timestamp.from(Instant.parse(holdEffIso)))
                ps.executeUpdate()
            }
            commitFullEvent(
                tag = "sys_holding_$sid",
                occurredOn = LocalDate.of(fiscalYear, 1, 1),
                period = "$fiscalYear-01",
                packId = "sys.core",
                recordType = "sys.org_seat_holding",
                compartmentId = "GOV",
                actor = cfoActor,
                authorityBasis = "STATUTORY_GOVERNANCE",
                payload = mapOf(
                    "row_id" to holdRowId.toString(),
                    "holding_id" to hid,
                    "seat_id" to sid,
                    "person_token_id" to ptok,
                    "principal_key_id" to pkey,
                    "holding_type" to "PRIMARY",
                    "effective_from_utc" to holdEffIso,
                    "valid_to_utc" to null,
                    "valid_from_seq" to 0L,
                    "valid_to_seq" to null,
                ),
            )
        }
    }

    private fun seedCounterpartiesAndItems() {
        val cps = mutableListOf<Triple<String, String, Boolean>>()
        for (i in 1..10) cps.add(Triple(String.format("CUST_%02d", i), "거래처고객사$i(주)", false))
        cps.add(Triple("CUST_RP_01", "(주)한빛홀딩스", true))
        for (i in 1..8) cps.add(Triple(String.format("VEND_%02d", i), "매입공급사$i(주)", false))
        cps.add(Triple("VEND_RP_02", "(주)한빛부품", true))
        cps.add(Triple("VEND_PAYROLL", "외부노무급여정산", false))

        cps.forEachIndexed { idx, (pid, name, isRp) ->
            val cpRowId = detUuid("cp_$pid")
            val bankRef = "BANK-MASTER-$pid"
            val bizReg = String.format("120-81-%05d", idx + 1)
            val extReg = mapOf("biz_reg_no" to bizReg)
            val attr = mapOf(
                "is_related_party" to isRp,
                "relationship_kind" to if (isRp) "AFFILIATE_S398" else "THIRD_PARTY",
            )
            conn.prepareStatement(
                """
                INSERT INTO t1_counterparty
                  (row_id, party_id, entity_id, external_reg_ids_json, canonical_name, bank_master_ref, attributes_json, pii_contact_tokens, valid_from_seq)
                VALUES (?,?,?,?::jsonb,?,?,?::jsonb,ARRAY['pii_contact_hidden'],0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, cpRowId)
                ps.setString(2, pid)
                ps.setString(3, eid)
                ps.setString(4, CanonicalJson.serialize(extReg))
                ps.setString(5, CanonicalJson.normalizeNfc(name))
                ps.setString(6, bankRef)
                ps.setString(7, CanonicalJson.serialize(attr))
                ps.executeUpdate()
            }
            commitFullEvent(
                tag = "sys_cp_$pid",
                occurredOn = LocalDate.of(fiscalYear, 1, 1),
                period = "$fiscalYear-01",
                packId = "sys.core",
                recordType = "sys.counterparty",
                compartmentId = "GOV",
                actor = cfoActor,
                authorityBasis = "STATUTORY_GOVERNANCE",
                payload = mapOf(
                    "row_id" to cpRowId.toString(),
                    "party_id" to pid,
                    "external_reg_ids_json" to extReg,
                    "canonical_name" to CanonicalJson.normalizeNfc(name),
                    "alias_names" to emptyList<String>(),
                    "party_roles" to emptyList<String>(),
                    "bank_master_ref" to bankRef,
                    "attributes_json" to attr,
                    "valid_from_seq" to 0L,
                    "valid_to_seq" to null,
                ),
            )
        }

        val itemSpecs = listOf(
            Triple("SKU_MERCH_A", "HB-MERCH-001", "1140" to "5010"),
            Triple("SKU_RAW_B", "HB-RAW-002", "1150" to "5020"),
            Triple("SKU_FIN_C", "HB-FIN-003", "1160" to "5020"),
        )
        for ((iid, sku, accts) in itemSpecs) {
            val itemRowId = detUuid("item_$iid")
            val attr = mapOf(
                "inventory_account" to accts.first,
                "cogs_account" to accts.second,
                "valuation_method" to "PERIODIC_AVG",
            )
            conn.prepareStatement(
                """
                INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq)
                VALUES (?,?,?,?,'EA',0,?::jsonb,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, itemRowId)
                ps.setString(2, iid)
                ps.setString(3, eid)
                ps.setString(4, sku)
                ps.setString(5, CanonicalJson.serialize(attr))
                ps.executeUpdate()
            }
            commitFullEvent(
                tag = "sys_item_$iid",
                occurredOn = LocalDate.of(fiscalYear, 1, 1),
                period = "$fiscalYear-01",
                packId = "sys.core",
                recordType = "sys.item",
                compartmentId = "GOV",
                actor = cfoActor,
                authorityBasis = "STATUTORY_GOVERNANCE",
                payload = mapOf(
                    "row_id" to itemRowId.toString(),
                    "item_id" to iid,
                    "sku_code" to sku,
                    "unit_of_measure" to "EA",
                    "unit_scale" to 0L,
                    "attributes_json" to attr,
                    "valid_from_seq" to 0L,
                    "valid_to_seq" to null,
                ),
            )
        }
    }

    private fun seedOpeningBalances(
        openArLegs: MutableMap<String, Pair<String, UUID>>,
        openApLegs: MutableMap<String, Pair<String, UUID>>,
    ) {
        val finLegs = listOf(
            LegSpec(accountOrBinId = "1010", txnAmount = 500_000_000L, isCashLeg = true),
            LegSpec(accountOrBinId = "1030", txnAmount = 3_500_000_000L, isCashLeg = true),
            LegSpec(accountOrBinId = "1080", txnAmount = 550_000_000L, partyId = "CUST_01", orderOrProjectId = "OB-AR-01"),
            LegSpec(accountOrBinId = "1080", txnAmount = 550_000_000L, partyId = "CUST_02", orderOrProjectId = "OB-AR-02"),
            LegSpec(accountOrBinId = "1080", txnAmount = 550_000_000L, partyId = "CUST_03", orderOrProjectId = "OB-AR-03"),
            LegSpec(accountOrBinId = "1080", txnAmount = 550_000_000L, partyId = "CUST_04", orderOrProjectId = "OB-AR-04"),
            LegSpec(accountOrBinId = "1081", txnAmount = -100_000_000L),
            LegSpec(accountOrBinId = "1140", txnAmount = 1_400_000_000L),
            LegSpec(accountOrBinId = "1150", txnAmount = 600_000_000L),
            LegSpec(accountOrBinId = "1160", txnAmount = 900_000_000L),
            LegSpec(accountOrBinId = "2020", txnAmount = 6_000_000_000L),
            LegSpec(accountOrBinId = "2021", txnAmount = -1_000_000_000L),
            LegSpec(accountOrBinId = "2040", txnAmount = 4_800_000_000L),
            LegSpec(accountOrBinId = "2041", txnAmount = -800_000_000L),
            LegSpec(accountOrBinId = "2510", txnAmount = -600_000_000L, partyId = "VEND_01", orderOrProjectId = "OB-AP-01"),
            LegSpec(accountOrBinId = "2510", txnAmount = -600_000_000L, partyId = "VEND_02", orderOrProjectId = "OB-AP-02"),
            LegSpec(accountOrBinId = "2510", txnAmount = -600_000_000L, partyId = "VEND_03", orderOrProjectId = "OB-AP-03"),
            LegSpec(accountOrBinId = "2910", txnAmount = -5_200_000_000L),
            LegSpec(accountOrBinId = "3110", txnAmount = -4_000_000_000L),
            LegSpec(accountOrBinId = "3750", txnAmount = -7_000_000_000L),
        )
        val finRes = commitFullEvent(
            tag = "rp06a_fin_ob",
            occurredOn = LocalDate.of(fiscalYear, 1, 1),
            period = "$fiscalYear-01",
            recordType = "gl.opening_balance_rp06a",
            actor = cfoActor,
            actKind = "SIGN:SINGLE_ITEM",
            signatureScope = "SINGLE_ITEM",
            authorityBasis = "CFO_5D_SIGNED",
            signerSawText = "RP06A 개시잔액 브리지 확정 승인 (2025-01-01, 자산총계 ₩18,000,000,000)",
            proposerActor = mgrActor,
            payload = mapOf("bridge" to "RP06A", "fiscal_year" to fiscalYear),
            legs = finLegs,
            evidence = listOf(
                EvidSpec("ev_rp06a_ob", sourceChannel = SourceChannel.ERP_REPLAY, storageUri = "s3://hanbit-worm/$fiscalYear-01/rp06a_opening_tb.csv"),
            ),
        )
        openArLegs["CUST_01"] = "$fiscalYear-01" to finRes.legIds[2]
        openArLegs["CUST_02"] = "$fiscalYear-01" to finRes.legIds[3]
        openArLegs["CUST_03"] = "$fiscalYear-01" to finRes.legIds[4]
        openArLegs["CUST_04"] = "$fiscalYear-01" to finRes.legIds[5]
        openApLegs["VEND_01"] = "$fiscalYear-01" to finRes.legIds[14]
        openApLegs["VEND_02"] = "$fiscalYear-01" to finRes.legIds[15]
        openApLegs["VEND_03"] = "$fiscalYear-01" to finRes.legIds[16]

        commitFullEvent(
            tag = "rp06a_phys_ob",
            occurredOn = LocalDate.of(fiscalYear, 1, 1),
            period = "$fiscalYear-01",
            bookId = "PHYSICAL",
            recordType = "inv.opening_balance_rp06a",
            actor = cfoActor,
            payload = mapOf("bridge" to "RP06A_PHYSICAL", "fiscal_year" to fiscalYear),
            legs = listOf(
                LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_MERCH_A", lotId = "OB-M", accountOrBinId = "WH_MAIN", stockStatus = "AVAILABLE", unitCode = "EA", txnAmount = 14_000L, functionalAmount = 0L),
                LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_MERCH_A", lotId = "OB-M", accountOrBinId = "OB_CLEARING", stockStatus = "N_A", unitCode = "EA", txnAmount = -14_000L, functionalAmount = 0L, allowNegativeBin = true),
                LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_RAW_B", lotId = "OB-R", accountOrBinId = "WH_MAIN", stockStatus = "AVAILABLE", unitCode = "EA", txnAmount = 12_000L, functionalAmount = 0L),
                LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_RAW_B", lotId = "OB-R", accountOrBinId = "OB_CLEARING", stockStatus = "N_A", unitCode = "EA", txnAmount = -12_000L, functionalAmount = 0L, allowNegativeBin = true),
                LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_FIN_C", lotId = "OB-F", accountOrBinId = "WH_MAIN", stockStatus = "AVAILABLE", unitCode = "EA", txnAmount = 6_000L, functionalAmount = 0L),
                LegSpec(bookId = "PHYSICAL", resourceClass = "INVENTORY_LOT", itemId = "SKU_FIN_C", lotId = "OB-F", accountOrBinId = "OB_CLEARING", stockStatus = "N_A", unitCode = "EA", txnAmount = -6_000L, functionalAmount = 0L, allowNegativeBin = true),
            ),
        )
    }

    private data class SeededL2Rule(
        val calcId: String,
        val packId: String,
        val packSemver: String,
        val formulaSpec: Map<String, Any?>,
        val formulaSha256: String,
    )

    private fun seedLayer2Rules(): Triple<SeededL2Rule, SeededL2Rule, SeededL2Rule> {
        fun registerRule(
            tag: String,
            packId: String,
            semver: String,
            status: String,
            effFrom: String,
            effTo: String,
            formulaSpec: Map<String, Any?>,
            formulaSource: String,
            plainKo: String,
            validFromSeq: Long,
            validToSeq: Long?,
        ): SeededL2Rule {
            val calcId = "$packId.v$semver"
            val pinRowId = detUuid("pack_pin_$tag")
            val formulaSha = CanonicalJson.sha256Tagged(CanonicalJson.normalizeNfc(formulaSource))
            val manifestSha = Sw01CanonicalHash.computeLayer2ManifestSha256(calcId, formulaSha, formulaSpec, plainKo)
            val approvalRes = commitFullEvent(
                tag = "sys_pack_pin_$tag",
                occurredOn = LocalDate.parse(effFrom),
                period = "$fiscalYear-01",
                packId = "sys.core",
                recordType = "sys.pack_pin",
                compartmentId = "GOV",
                actor = cfoActor,
                actKind = "SIGN:SINGLE_ITEM",
                signatureScope = "SINGLE_ITEM",
                authorityBasis = "CFO_5D_SIGNED",
                signerSawText = "Layer-2 맞춤수식 승인: $calcId ($status, $effFrom~$effTo)",
                proposerActor = mgrActor,
                payload = mapOf(
                    "row_id" to pinRowId.toString(),
                    "pack_id" to packId,
                    "pack_semver" to semver,
                    "status" to status,
                    "manifest_sha256_hex" to manifestSha.substringAfter(":"),
                    "formula_sha256_hex" to formulaSha.substringAfter(":"),
                    "effective_from_on" to effFrom,
                    "effective_to_on" to effTo,
                    "valid_from_seq" to validFromSeq,
                    "valid_to_seq" to validToSeq,
                    "replay_12m_drift_krw" to 0L,
                ),
            )
            val irAst = mapOf(
                "calc_id" to calcId,
                "effective_from_on" to effFrom,
                "effective_to_on" to effTo,
                "formula_spec" to formulaSpec,
                "formula_source" to formulaSource,
                "formula_sha256" to formulaSha,
                "calc_source_plain_ko" to plainKo,
                "cfo_5d_approval_act_id" to approvalRes.actId.toString(),
                "replay_12m_drift_krw" to 0L,
            )
            conn.prepareStatement(
                """
                INSERT INTO t1_entity_pack_pin
                  (row_id, entity_id, pack_id, pack_semver, manifest_sha256, ir_ast_json, status, valid_from_seq, valid_to_seq)
                VALUES (?,?,?,?,?,?::jsonb,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, pinRowId)
                ps.setString(2, eid)
                ps.setString(3, packId)
                ps.setString(4, semver)
                ps.setString(5, manifestSha)
                ps.setString(6, CanonicalJson.serialize(irAst))
                ps.setString(7, status)
                ps.setLong(8, validFromSeq)
                if (validToSeq != null) ps.setLong(9, validToSeq) else ps.setNull(9, java.sql.Types.BIGINT)
                ps.executeUpdate()
            }
            return SeededL2Rule(calcId, packId, semver, formulaSpec, formulaSha)
        }

        val v1Spec = mapOf(
            "formula_type" to "TIERED_BPS_REBATE",
            "tiers" to listOf(
                mapOf("min_inclusive_minor" to 0L, "rate_bps" to 100L),
                mapOf("min_inclusive_minor" to 100_000_000L, "rate_bps" to 200L),
            ),
        )
        val v2Spec = mapOf(
            "formula_type" to "TIERED_BPS_REBATE",
            "tiers" to listOf(
                mapOf("min_inclusive_minor" to 0L, "rate_bps" to 150L),
                mapOf("min_inclusive_minor" to 100_000_000L, "rate_bps" to 250L),
                mapOf("min_inclusive_minor" to 200_000_000L, "rate_bps" to 350L),
            ),
        )
        val volSpec = mapOf(
            "formula_type" to "VOLUME_BONUS_FIXED_PER_UNIT",
            "threshold_qty" to 500L,
            "bonus_per_unit_minor" to 2_000L,
        )
        val r1 = registerRule(
            "rebate_v1", "cust.$eid.dealer_rebate", "1.0.0", "ARCHIVED",
            "$fiscalYear-01-01", "$fiscalYear-06-30", v1Spec,
            "floor(base_sales_minor * tier_bps(0->100, 100000000->200) / 10000)",
            "상반기 대리점 분기 판매장려금: 1억 미만 1.0%, 1억 이상 2.0% 정수 원화 절사",
            1L, 100L,
        )
        val r2 = registerRule(
            "rebate_v2", "cust.$eid.dealer_rebate", "2.0.0", "ACTIVE",
            "$fiscalYear-07-01", "$fiscalYear-12-31", v2Spec,
            "floor(base_sales_minor * tier_bps(0->150, 100000000->250, 200000000->350) / 10000)",
            "하반기 대리점 분기 판매장려금: 1억 미만 1.5%, 1억 이상 2.5%, 2억 이상 3.5% 정수 원화 절사",
            101L, null,
        )
        val r3 = registerRule(
            "vol_bonus_v1", "cust.$eid.volume_bonus", "1.0.0", "ACTIVE",
            "$fiscalYear-01-01", "$fiscalYear-12-31", volSpec,
            "if (qty_minor >= 500) qty_minor * 2000 else 0",
            "연간 물량 달성 보너스: 500개 이상 출고 시 개당 2,000원 정액 지급",
            1L, null,
        )
        return Triple(r1, r2, r3)
    }

    private fun seedBoardResolution(partyId: String, resolutionNo: String, date: LocalDate): UUID {
        val recId = detUuid("board_s398_$partyId")
        commitFullEvent(
            tag = "board_s398_$partyId",
            occurredOn = date,
            period = "$fiscalYear-01",
            packId = "kr_statutory.v1",
            recordType = "lg.board_resolution_s398",
            recordIdOverride = recId,
            compartmentId = "GOV",
            actor = boardActor,
            actKind = "SIGN:BOARD_S398",
            signatureScope = "SINGLE_ITEM",
            authorityBasis = "BOARD_RESOLUTION_S398",
            signerSawText = "상법 제398조 특수관계자($partyId) 연간 거래 사전 이사회 결의 승인 ($resolutionNo)",
            proposerActor = cfoActor,
            payload = mapOf("party_id" to partyId, "resolution_no" to resolutionNo, "statute" to "COMM_ACT_398"),
        )
        return recId
    }

    private fun seedBoundedBatchExample() {
        val batchActId = detUuid("batch_root_2025_12")
        val batchDoc = CanonicalJson.serialize(
            mapOf(
                "schema" to "SignerSawBatchDoc_V1",
                "entity_id" to eid,
                "item_count" to 1,
                "approved_exposure_sum" to 1_000_000L,
            ),
        )
        val batchSha = CanonicalJson.sha256Tagged(batchDoc)
        insertHardenedT3Act(
            chainId = "default",
            actId = batchActId,
            bundleId = detUuid("bundle_batch_root"),
            bundleSha256 = batchSha,
            actKind = "SIGN:BATCH_ROOT",
            outcome = "BATCH_SEALED",
            uiLaneLabel = "5C",
            committedIds = listOf(detUuid("ev_batch_child_01").toString()),
            signatureScope = "BOUNDED_BATCH",
            authorityBasis = "B3A_AUTHORITY_MATRIX",
            signerSawText = batchDoc,
            signerSawSha256 = batchSha,
            parentBatchActId = null,
            actMetadata = mapOf("item_count" to 1, "proposer_person_token_id" to staffActor.personTokenId, "proposer_principal_key_id" to staffActor.principalKeyId),
            actor = mgrActor,
            modelOrigin = "NONE",
            modelSnapshotId = "NONE",
            networkState = "ROOM1_ZERO_EGRESS",
            actPayloadSha256 = batchSha,
            b1RowHashes = emptyList(),
            bumpRecordedSeq = false,
        )
        commitFullEvent(
            tag = "batch_child_01",
            occurredOn = LocalDate.of(fiscalYear, 12, 20),
            period = "$fiscalYear-12",
            recordType = "gl.minor_fee_expense",
            actor = mgrActor,
            actKind = "SIGN:BATCH_ITEM_COMMIT",
            uiLaneLabel = "5C",
            signatureScope = "BOUNDED_BATCH",
            authorityBasis = "B3A_AUTHORITY_MATRIX",
            signerSawText = null,
            signerSawSha256Override = batchSha,
            parentBatchActId = batchActId,
            proposerActor = staffActor,
            payload = mapOf("batch_ref" to "BATCH-2025-12-01"),
            legs = listOf(
                LegSpec(accountOrBinId = "8310", txnAmount = 1_000_000L, orderOrProjectId = "BATCH-01"),
                LegSpec(accountOrBinId = "1030", txnAmount = -1_000_000L, orderOrProjectId = "BATCH-01", isCashLeg = true),
            ),
        )
    }

    private fun recordPeriodTransition(
        bookId: String,
        periodId: String,
        startOn: LocalDate,
        endOn: LocalDate,
        state: String,
        closedAtSeq: Long?,
    ) {
        val periodRowId = detUuid("period_row_${bookId}_$periodId")
        val plannedSeq = recSeq + 1L
        val evRes = commitFullEvent(
            tag = "sys_period_${bookId}_$periodId",
            occurredOn = endOn,
            period = periodId,
            bookId = bookId,
            packId = "sys.core",
            recordType = "sys.period_transition",
            compartmentId = "GOV",
            actor = cfoActor,
            authorityBasis = "STATUTORY_GOVERNANCE",
            payload = mapOf(
                "row_id" to periodRowId.toString(),
                "book_id" to bookId,
                "period_id" to periodId,
                "start_on" to startOn.toString(),
                "end_on" to endOn.toString(),
                "state" to state,
                "closed_at_seq" to closedAtSeq,
                "valid_from_seq" to plannedSeq,
                "valid_to_seq" to null,
            ),
        )
        conn.prepareStatement(
            """
            INSERT INTO period
              (row_id, entity_id, book_id, period_id, start_on, end_on, state, closed_at_seq, valid_from_seq)
            VALUES (?,?,?,?,?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, periodRowId)
            ps.setString(2, eid)
            ps.setString(3, bookId)
            ps.setString(4, periodId)
            ps.setObject(5, startOn)
            ps.setObject(6, endOn)
            ps.setString(7, state)
            if (closedAtSeq != null) ps.setLong(8, closedAtSeq) else ps.setNull(8, java.sql.Types.BIGINT)
            ps.setLong(9, evRes.recordedSeq)
            ps.executeUpdate()
        }
    }

    private fun seedHrClass0Canaries(): Triple<List<UUID>, List<String>, String> {
        val hrEvIds = mutableListOf<UUID>()
        val hrBlobKeys = mutableListOf<String>()
        var hrFieldKey = ""
        for (i in 1..4) {
            val res = commitFullEvent(
                tag = "hr_canary_$i",
                chainId = "hr_class0_pii",
                occurredOn = LocalDate.of(fiscalYear, i, 15),
                period = String.format("%04d-%02d", fiscalYear, i),
                packId = "hr.class0.v1",
                recordType = "hr.employee_confidential",
                compartmentId = "HR_CLASS0_PII",
                securityFenceTags = listOf("CLASS0_HR_PII"),
                actor = cfoActor,
                payload = mapOf("hr_ref" to "HR-CANARY-$i"),
                freeTextSlots = if (i == 1) mapOf("hr_note" to "임직원 인사평가 기밀 메모 (외부감사인 열람 차단 대상)") else emptyMap(),
                evidence = listOf(
                    EvidSpec(
                        tag = "hr_blob_$i",
                        compartmentId = "HR_CLASS0_PII",
                        sourceChannel = SourceChannel.MANUAL_FORM,
                        storageUri = "s3://hanbit-hr-vault/hr_doc_$i.pdf",
                        securityFenceTags = listOf("CLASS0_HR_PII"),
                    ),
                ),
            )
            hrEvIds.add(res.eventId)
            hrBlobKeys.add(res.blobKeyTokens.first())
            if (i == 1) hrFieldKey = res.fieldKeyTokens.getValue("hr_note")
        }
        return Triple(hrEvIds, hrBlobKeys, hrFieldKey)
    }

    private fun insertPersonPii(tok: String, kind: String, name: String, rrn: String, phone: String) {
        conn.prepareStatement(
            """
            INSERT INTO pii_vault.person_pii (pii_token_id, entity_id, subject_kind, full_name, gov_id_number, phone, created_at_utc)
            VALUES (?,?,?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, tok)
            ps.setString(2, eid)
            ps.setString(3, kind)
            ps.setString(4, CanonicalJson.normalizeNfc(name))
            ps.setString(5, rrn)
            ps.setString(6, phone)
            ps.setTimestamp(7, Timestamp.from(Instant.parse("2025-01-01T01:00:00Z")))
            ps.executeUpdate()
        }
    }

    private fun setLegalHold(tag: String, targetKind: String, targetId: String, reasonCode: String): UUID {
        val holdId = detUuid(tag)
        val ts = nextTs()
        conn.prepareStatement(
            """
            INSERT INTO pii_vault.legal_hold (hold_id, entity_id, target_kind, target_id, reason_code, active, created_at_utc)
            VALUES (?,?,?,?,?,TRUE,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, holdId)
            ps.setString(2, eid)
            ps.setString(3, targetKind)
            ps.setString(4, targetId)
            ps.setString(5, reasonCode)
            ps.setTimestamp(6, Timestamp.from(ts))
            ps.executeUpdate()
        }
        commitFullEvent(
            tag = "sys_lh_set_$tag",
            occurredOn = LocalDate.of(fiscalYear, 12, 31),
            period = "$fiscalYear-12",
            packId = "sys.core",
            recordType = "sys.legal_hold_set",
            compartmentId = "PRIVACY",
            actor = cfoActor,
            authorityBasis = "STATUTORY_GOVERNANCE",
            payload = mapOf(
                "hold_id" to holdId.toString(),
                "target_kind" to targetKind,
                "target_id" to targetId,
                "reason_code" to reasonCode,
                "active" to true,
                "created_at_utc" to ts.toString(),
            ),
        )
        return holdId
    }

    private fun releaseLegalHold(holdId: UUID, targetKind: String, targetId: String, reasonCode: String) {
        conn.prepareStatement("UPDATE pii_vault.legal_hold SET active = FALSE WHERE hold_id = ?").use { ps ->
            ps.setObject(1, holdId)
            ps.executeUpdate()
        }
        commitFullEvent(
            tag = "sys_lh_rel_$holdId",
            occurredOn = LocalDate.of(fiscalYear, 12, 31),
            period = "$fiscalYear-12",
            packId = "sys.core",
            recordType = "sys.legal_hold_release",
            compartmentId = "PRIVACY",
            actor = cfoActor,
            authorityBasis = "STATUTORY_GOVERNANCE",
            payload = mapOf(
                "hold_id" to holdId.toString(),
                "target_kind" to targetKind,
                "target_id" to targetId,
                "reason_code" to reasonCode,
                "active" to false,
            ),
        )
    }

    private fun queryAllEntityDekTokens(): List<String> {
        val out = mutableListOf<String>()
        conn.prepareStatement("SELECT key_token_id FROM pii_vault.dek WHERE entity_id = ? ORDER BY key_token_id ASC").use { ps ->
            ps.setString(1, eid)
            ps.executeQuery().use { rs -> while (rs.next()) out.add(rs.getString(1)) }
        }
        return out
    }

    private fun shredStatutoryFieldKey(targetEventId: UUID, slotName: String, keyToken: String, legalBasis: String) {
        conn.prepareStatement("DELETE FROM pii_vault.dek WHERE entity_id = ? AND key_kind = 'FIELD_KEY' AND key_token_id = ?").use { ps ->
            ps.setString(1, eid)
            ps.setString(2, keyToken)
            ps.executeUpdate()
        }
        activeStatutoryKeyTokens.remove(keyToken)
        activeStatutoryKeyDigests.remove(keyToken)

        val smt = SparseMerkleTree256(queryAllEntityDekTokens())
        val proof = smt.proveNonInclusion(keyToken)
        val certId = detUuid("cert_fk_$keyToken")
        val deletedAt = nextTs()
        val res = commitFullEvent(
            tag = "sys_shred_fk_$keyToken",
            occurredOn = LocalDate.of(fiscalYear, 12, 31),
            period = "$fiscalYear-12",
            packId = "sys.core",
            recordType = "sys.field_redaction",
            targetRef = targetEventId,
            compartmentId = "PRIVACY",
            actor = cfoActor,
            actKind = "SIGN:FIELD_REDACTION",
            signatureScope = "SINGLE_ITEM",
            authorityBasis = "STATUTORY_ERASURE",
            signerSawText = "PIPA 제21조 보유기간 만료 메모 암호화키 파기 승인 ($keyToken)",
            proposerActor = mgrActor,
            actMetadataExtra = mapOf(
                "cert_id" to certId.toString(),
                "target_kind" to "FIELD_KEY",
                "target_event_id" to targetEventId.toString(),
                "token_id" to keyToken,
                "deleted_at_utc" to deletedAt.toString(),
                "legal_basis" to legalBasis,
                "deleted_by_actor" to cfoActor.actorId,
                "key_state_smt_root_sha256" to smt.rootSha256,
            ),
            payload = mapOf(
                "cert_id" to certId.toString(),
                "target_kind" to "FIELD_KEY",
                "target_event_id" to targetEventId.toString(),
                "slot_name" to slotName,
                "token_id" to keyToken,
                "legal_basis" to legalBasis,
            ),
        )
        insertDeletionCert(certId, "FIELD_KEY", keyToken, deletedAt, legalBasis, cfoActor.actorId, CanonicalJson.serialize(proof.toCanonicalMap()), res.actId)
        updateEntityKeySmtRoot(smt.rootSha256)
    }

    private fun shredStatutoryBlobKey(keyToken: String, legalBasis: String) {
        conn.prepareStatement("DELETE FROM pii_vault.dek WHERE entity_id = ? AND key_kind = 'BLOB_KEY' AND key_token_id = ?").use { ps ->
            ps.setString(1, eid)
            ps.setString(2, keyToken)
            ps.executeUpdate()
        }
        activeStatutoryKeyTokens.remove(keyToken)
        activeStatutoryKeyDigests.remove(keyToken)

        val smt = SparseMerkleTree256(queryAllEntityDekTokens())
        val proof = smt.proveNonInclusion(keyToken)
        val certId = detUuid("cert_bk_$keyToken")
        val deletedAt = nextTs()
        val res = commitFullEvent(
            tag = "sys_shred_bk_$keyToken",
            occurredOn = LocalDate.of(fiscalYear, 12, 31),
            period = "$fiscalYear-12",
            packId = "sys.core",
            recordType = "sys.blob_key_shred",
            compartmentId = "PRIVACY",
            actor = cfoActor,
            actKind = "SIGN:BLOB_KEY_SHRED",
            signatureScope = "SINGLE_ITEM",
            authorityBasis = "STATUTORY_ERASURE",
            signerSawText = "PIPA 제21조 증빙 블롭 암호화키 파기 승인 ($keyToken)",
            proposerActor = mgrActor,
            actMetadataExtra = mapOf(
                "cert_id" to certId.toString(),
                "target_kind" to "BLOB_KEY",
                "token_id" to keyToken,
                "deleted_at_utc" to deletedAt.toString(),
                "legal_basis" to legalBasis,
                "deleted_by_actor" to cfoActor.actorId,
                "key_state_smt_root_sha256" to smt.rootSha256,
            ),
            payload = mapOf(
                "cert_id" to certId.toString(),
                "target_kind" to "BLOB_KEY",
                "token_id" to keyToken,
                "legal_basis" to legalBasis,
            ),
        )
        insertDeletionCert(certId, "BLOB_KEY", keyToken, deletedAt, legalBasis, cfoActor.actorId, CanonicalJson.serialize(proof.toCanonicalMap()), res.actId)
        updateEntityKeySmtRoot(smt.rootSha256)
    }

    private fun eraseStatutoryPersonPii(piiToken: String, legalBasis: String) {
        conn.prepareStatement("DELETE FROM pii_vault.person_pii WHERE entity_id = ? AND pii_token_id = ?").use { ps ->
            ps.setString(1, eid)
            ps.setString(2, piiToken)
            ps.executeUpdate()
        }
        val certId = detUuid("cert_pii_$piiToken")
        val deletedAt = nextTs()
        val res = commitFullEvent(
            tag = "sys_erase_pii_$piiToken",
            occurredOn = LocalDate.of(fiscalYear, 12, 31),
            period = "$fiscalYear-12",
            packId = "sys.core",
            recordType = "sys.person_pii_erasure",
            compartmentId = "PRIVACY",
            actor = cfoActor,
            actKind = "SIGN:PERSON_PII_ERASURE",
            signatureScope = "SINGLE_ITEM",
            authorityBasis = "STATUTORY_ERASURE",
            signerSawText = "PIPA 제21조 개인정보 파기 승인 ($piiToken)",
            proposerActor = mgrActor,
            actMetadataExtra = mapOf(
                "cert_id" to certId.toString(),
                "target_kind" to "PERSON_PII",
                "token_id" to piiToken,
                "deleted_at_utc" to deletedAt.toString(),
                "legal_basis" to legalBasis,
                "deleted_by_actor" to cfoActor.actorId,
                "subject_kind" to "FORMER_CONTACT",
            ),
            payload = mapOf(
                "cert_id" to certId.toString(),
                "target_kind" to "PERSON_PII",
                "token_id" to piiToken,
                "legal_basis" to legalBasis,
            ),
        )
        insertDeletionCert(certId, "PERSON_PII", piiToken, deletedAt, legalBasis, cfoActor.actorId, null, res.actId)
    }

    private fun insertDeletionCert(
        certId: UUID,
        targetKind: String,
        tokenId: String,
        deletedAt: Instant,
        legalBasis: String,
        deletedBy: String,
        smtProofJson: String?,
        authorityActId: UUID,
    ) {
        conn.prepareStatement(
            """
            INSERT INTO pii_vault.deletion_certificate
              (cert_id, entity_id, target_kind, token_id, deleted_at_utc, legal_basis, deleted_by_actor, smt_proof_json, authority_act_id)
            VALUES (?,?,?,?,?,?,?,?::jsonb,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, certId)
            ps.setString(2, eid)
            ps.setString(3, targetKind)
            ps.setString(4, tokenId)
            ps.setTimestamp(5, Timestamp.from(deletedAt))
            ps.setString(6, legalBasis)
            ps.setString(7, deletedBy)
            if (smtProofJson != null) ps.setString(8, smtProofJson) else ps.setNull(8, java.sql.Types.OTHER)
            ps.setObject(9, authorityActId)
            ps.executeUpdate()
        }
    }

    private fun updateEntityKeySmtRoot(rootSha: String) {
        conn.prepareStatement("UPDATE t3.entity_chain_head SET key_state_smt_root_sha256 = ? WHERE entity_id = ? AND chain_id = 'default'").use { ps ->
            ps.setString(1, rootSha)
            ps.setString(2, eid)
            ps.executeUpdate()
        }
    }

    private fun seedReadAccessAndHourlySeals(piiTok: String) {
        val buckets = listOf(
            "2025-12-31T08" to listOf("2025-12-31T08:05:00Z", "2025-12-31T08:20:00Z", "2025-12-31T08:45:00Z"),
            "2025-12-31T09" to listOf("2025-12-31T09:10:00Z", "2025-12-31T09:30:00Z", "2025-12-31T09:50:00Z"),
        )
        var prevBatchRoot = Sw01CanonicalHash.GENESIS_HASH
        for ((bucket, tsList) in buckets) {
            val leaves = mutableListOf<String>()
            val exportLeafDigests = mutableListOf<String>()
            tsList.forEachIndexed { idx, iso ->
                val logId = detUuid("ralog_${bucket}_$idx")
                val ts = Instant.parse(iso)
                val tsMicros = Sw01CanonicalHash.toEpochMicros(ts)
                val entrySha = PiiVault.computeReadLogEntryHash(
                    logId = logId.toString(),
                    entityId = eid,
                    sealedHourBucket = bucket,
                    actorId = cfoActor.actorId,
                    principalKeyId = cfoActor.principalKeyId,
                    targetKind = "PERSON_PII",
                    targetIds = listOf(piiTok),
                    piiVaultRefs = listOf(piiTok),
                    accessAction = "VIEW",
                    reasonCode = "STATUTORY_CLOSE_CHECK",
                    sessionOrIp = "room1_proxy",
                    accessedAtEpochMicros = tsMicros,
                )
                conn.prepareStatement(
                    """
                    INSERT INTO pii_vault.read_access_log
                      (log_id, entity_id, sealed_hour_bucket, actor_ref_json, principal_key_id, target_kind,
                       target_ids, pii_vault_refs, access_action, reason_code, session_or_ip, accessed_at_utc, entry_sha256)
                    VALUES (?,?,?,?::jsonb,?,?,?,?,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, logId)
                    ps.setString(2, eid)
                    ps.setString(3, bucket)
                    ps.setString(4, CanonicalJson.serialize(cfoActor.toCanonicalMap()))
                    ps.setString(5, cfoActor.principalKeyId)
                    ps.setString(6, "PERSON_PII")
                    ps.setArray(7, conn.createArrayOf("text", arrayOf(piiTok)))
                    ps.setArray(8, conn.createArrayOf("text", arrayOf(piiTok)))
                    ps.setString(9, "VIEW")
                    ps.setString(10, "STATUTORY_CLOSE_CHECK")
                    ps.setString(11, "room1_proxy")
                    ps.setTimestamp(12, Timestamp.from(ts))
                    ps.setString(13, entrySha)
                    ps.executeUpdate()
                }
                leaves.add(entrySha)
                exportLeafDigests.add(
                    Sw01CanonicalHash.computeReadAccessExportLeafDigest(
                        logId = logId.toString(),
                        entityId = eid,
                        sealedHourBucket = bucket,
                        accessedAtUtc = ts.toString(),
                        accessedAtEpochMicros = tsMicros,
                        entrySha256 = entrySha,
                    ),
                )
            }
            val merkleRoot = PiiVault.computeMerkleRoot(leaves)
            val smtRoot = SparseMerkleTree256(leaves).rootSha256
            val exportMerkleRoot = PiiVault.computeMerkleRoot(exportLeafDigests)
            val meta = mapOf(
                "hour_bucket" to bucket,
                "log_count" to leaves.size,
                "merkle_root_sha256" to merkleRoot,
                "smt_root_sha256" to smtRoot,
                "exported_leaves_merkle_root_sha256" to exportMerkleRoot,
                "prev_batch_merkle_root" to prevBatchRoot,
            )
            val metaSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(meta))
            insertHardenedT3Act(
                chainId = "default",
                actId = detUuid("t3_ralog_seal_$bucket"),
                bundleId = detUuid("bundle_ralog_seal_$bucket"),
                bundleSha256 = metaSha,
                actKind = "SYS:READ_ACCESS_MERKLE_SEAL",
                outcome = "SEALED",
                uiLaneLabel = "DIRECT",
                committedIds = emptyList(),
                signatureScope = null,
                authorityBasis = "SYSTEM_NOTARY",
                signerSawText = null,
                signerSawSha256 = null,
                parentBatchActId = null,
                actMetadata = meta,
                actor = notaryActor,
                modelOrigin = "NONE",
                modelSnapshotId = "NONE",
                networkState = "ROOM1_ZERO_EGRESS",
                actPayloadSha256 = metaSha,
                b1RowHashes = emptyList(),
                bumpRecordedSeq = false,
            )
            prevBatchRoot = merkleRoot
        }
    }

    private fun sealStatutoryActiveKeySmt() {
        val tokenSmt = SparseMerkleTree256(activeStatutoryKeyTokens)
        val manifestSmt = SparseMerkleTree256(activeStatutoryKeyDigests.values)
        val allEntityDekSmt = SparseMerkleTree256(queryAllEntityDekTokens())
        val meta = mapOf(
            "active_statutory_key_count" to activeStatutoryKeyTokens.size,
            "statutory_key_tokens_smt_root_sha256" to tokenSmt.rootSha256,
            "statutory_key_manifest_smt_root_sha256" to manifestSmt.rootSha256,
            "all_entity_dek_smt_root_sha256" to allEntityDekSmt.rootSha256,
        )
        val metaSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(meta))
        insertHardenedT3Act(
            chainId = "default",
            actId = detUuid("t3_statutory_key_smt_seal"),
            bundleId = detUuid("bundle_statutory_key_smt_seal"),
            bundleSha256 = metaSha,
            actKind = "SYS:STATUTORY_KEY_SMT_SEAL",
            outcome = "SEALED",
            uiLaneLabel = "DIRECT",
            committedIds = emptyList(),
            signatureScope = null,
            authorityBasis = "SYSTEM_NOTARY",
            signerSawText = null,
            signerSawSha256 = null,
            parentBatchActId = null,
            actMetadata = meta,
            actor = notaryActor,
            modelOrigin = "NONE",
            modelSnapshotId = "NONE",
            networkState = "ROOM1_ZERO_EGRESS",
            actPayloadSha256 = metaSha,
            b1RowHashes = emptyList(),
            bumpRecordedSeq = false,
        )
        updateEntityKeySmtRoot(allEntityDekSmt.rootSha256)
    }

    private fun commitFullEvent(
        tag: String,
        chainId: String = "default",
        occurredOn: LocalDate,
        period: String,
        bookId: String = "STATUTORY",
        packId: String = "kr_statutory.v1",
        packSemver: String = "1.0.0",
        recordType: String,
        recordIdOverride: UUID? = null,
        compartmentId: String = "FINANCE",
        securityFenceTags: List<String> = emptyList(),
        interventionTag: String = "STANDARD",
        targetRef: UUID? = null,
        actor: ActorRef,
        actKind: String = "COMMIT:$recordType",
        uiLaneLabel: String = "DIRECT",
        signatureScope: String? = null,
        authorityBasis: String = "DIRECT_COMMIT",
        signerSawText: String? = null,
        signerSawSha256Override: String? = null,
        parentBatchActId: UUID? = null,
        proposerActor: ActorRef? = null,
        modelOrigin: String = "NONE",
        modelSnapshotId: String = "NONE",
        contextProvenance: Map<String, Any?>? = null,
        actMetadataExtra: Map<String, Any?> = emptyMap(),
        payload: Map<String, Any?> = emptyMap(),
        freeTextSlots: Map<String, String> = emptyMap(),
        legs: List<LegSpec> = emptyList(),
        evidence: List<EvidSpec> = emptyList(),
        lotEdges: List<LotEdgeSpec> = emptyList(),
        allocBuilder: ((List<UUID>) -> List<AllocSpec>)? = null,
        linkBuilder: ((UUID) -> List<LinkSpec>)? = null,
    ): CommitResult {
        val isHrChain = chainId.lowercase().startsWith("hr_")
        val effNow = nextTs()
        val effMicros = Sw01CanonicalHash.toEpochMicros(effNow)
        val seq = if (isHrChain) ++hrRecSeq else ++recSeq
        val eventId = detUuid("ev_$tag")
        val recordId = recordIdOverride ?: detUuid("rec_$tag")
        val actId = detUuid("act_$tag")
        val bundleId = detUuid("bnd_$tag")

        // Deterministic AES-256-GCM sealed text envelopes + DEK registration
        val envMap = linkedMapOf<String, Map<String, Any?>>()
        val fieldKeyTokens = linkedMapOf<String, String>()
        for ((slot, plaintext) in freeTextSlots.toSortedMap()) {
            val keyTok = "fkey_${detUuid("fk_${tag}_$slot").toString().replace("-", "").take(16)}"
            val keyBytes = detAesKey("fk_${tag}_$slot")
            val keyB64 = Base64.getEncoder().encodeToString(keyBytes)
            val aadCtx = "$eid:$eventId:$slot"
            val ctBytes = detEncryptAesGcm(keyBytes, plaintext, aadCtx, "fk_${tag}_$slot")
            insertDekDeterministic(keyTok, "FIELD_KEY", eventId, slot, keyB64, effNow, isHr = isHrChain)
            fieldKeyTokens[slot] = keyTok
            envMap[slot] = linkedMapOf(
                "slot" to slot,
                "key_token_id" to keyTok,
                "alg" to "AES-256-GCM",
                "aad_ctx" to aadCtx,
                "ciphertext_b64" to Base64.getEncoder().encodeToString(ctBytes),
                "plaintext_sha256" to CanonicalJson.sha256Tagged(CanonicalJson.normalizeNfc(plaintext)),
                "ciphertext_sha256" to CanonicalJson.sha256Tagged(ctBytes),
                "pii_subject_tokens" to emptyList<String>(),
            )
        }

        val contentSha = Sw01CanonicalHash.computeEventContentSha256(5, recordType, recordId.toString(), 1, "POSTED", payload, envMap)
        val evZkBytes = CanonicalJson.computeEventZkLeaf(eid, eventId, seq, occurredOn, null, period, bookId, recordType, contentSha)
        val evZkHex = evZkBytes.joinToString("") { String.format("%02x", it) }

        val evidenceIds = evidence.map { detUuid("eobj_${it.tag}") }
        val blobKeyTokens = mutableListOf<String>()
        val eobjMaps = mutableListOf<Pair<EvidSpec, Map<String, Any?>>>()
        evidence.forEachIndexed { idx, es ->
            val eoid = evidenceIds[idx]
            val bkeyTok = "bkey_${detUuid("bk_${es.tag}").toString().replace("-", "").take(16)}"
            val bkeyB64 = Base64.getEncoder().encodeToString(detAesKey("bk_${es.tag}"))
            val isHrEvid = isHrChain || es.compartmentId in Sw01CanonicalHash.HR_EXCLUDED_COMPARTMENTS
            insertDekDeterministic(bkeyTok, "BLOB_KEY", eoid, null, bkeyB64, effNow, isHr = isHrEvid)
            blobKeyTokens.add(bkeyTok)
            val eMap = linkedMapOf<String, Any?>(
                "core_schema_version" to 5,
                "evidence_id" to eoid.toString(),
                "entity_id" to eid,
                "recorded_seq" to seq,
                "compartment_id" to es.compartmentId,
                "linked_event_id" to eventId.toString(),
                "source_channel" to es.sourceChannel.name,
                "plaintext_sha256" to CanonicalJson.sha256Tagged("PT:${es.tag}"),
                "ciphertext_sha256" to CanonicalJson.sha256Tagged("CT:${es.tag}"),
                "storage_uri" to es.storageUri,
                "object_handle_ref" to "obj_${es.tag}",
                "origin_taint" to es.sourceChannel.originTaint.name,
                "security_fence_tags" to es.securityFenceTags,
                "paper_original_retained" to true,
                "retention_class" to es.retentionClass,
                "encryption_key_token_id" to bkeyTok,
                "redacted_derivative_of_evidence_id" to null,
                "bank_settled_at_utc" to null,
                "attestation_json" to null,
                "authority_act_id" to actId.toString(),
            )
            eobjMaps.add(es to eMap)
        }

        val taintMap = linkedMapOf<String, Any?>(
            "origin" to (evidence.firstOrNull()?.sourceChannel?.originTaint?.name ?: OriginTaint.INTERNAL_TRUSTED.name),
            "verified" to true,
            "fence_tags" to securityFenceTags.sorted(),
            "overlay_ids" to emptyList<String>(),
            "crosswalk_state" to 1,
        )

        val evRowMap = linkedMapOf<String, Any?>(
            "core_schema_version" to 5,
            "event_id" to eventId.toString(),
            "entity_id" to eid,
            "chain_id" to chainId,
            "recorded_seq" to seq,
            "recorded_at_epoch_us" to effMicros,
            "occurred_on" to occurredOn.toString(),
            "governing_contract_signed_on" to null,
            "attributed_period" to period,
            "book_id" to bookId,
            "pack_id" to packId,
            "pack_semver" to packSemver,
            "payload_schema_version" to 1,
            "record_type" to recordType,
            "record_id" to recordId.toString(),
            "version_no" to 1,
            "status" to "POSTED",
            "authority_mode" to "NATIVE",
            "compartment_id" to compartmentId,
            "derived_wall_set" to emptyList<String>(),
            "security_fence_tags" to securityFenceTags,
            "parent_event_id" to null,
            "causal_root_event_id" to null,
            "causal_hop_depth" to 0,
            "target_ref" to targetRef?.toString(),
            "violation_flags" to emptyList<String>(),
            "declined_options_json" to emptyList<Any?>(),
            "outcome_watch_json" to null,
            "intervention_tag" to interventionTag,
            "context_provenance_json" to contextProvenance,
            "evidence_anchors_json" to emptyList<Any?>(),
            "payload_json" to payload,
            "text_envelopes_json" to envMap,
            "content_sha256" to contentSha,
            "zk_leaf_sha256_hex" to evZkHex,
            "actor_ref" to actor.toCanonicalMap(),
            "taint_envelope" to taintMap,
            "evidence_refs" to evidenceIds.map { it.toString() },
            "prior_authority_act_ids" to emptyList<String>(),
            "matched_mandate_ids" to emptyList<String>(),
            "extracted_facts_json" to emptyMap<String, Any?>(),
            "authority_act_id" to actId.toString(),
        )

        val legIds = legs.indices.map { detUuid("leg_${tag}_$it") }
        val legMapsAndZk = legs.mapIndexed { idx, l ->
            val lid = legIds[idx]
            val zkBytes = CanonicalJson.computeLegZkLeaf(
                eid, lid, eventId, seq, occurredOn, period, l.bookId, l.accountOrBinId,
                l.unitCode, l.unitScale.toShort(), l.txnAmount, l.functionalAmount, null,
            )
            val zkHex = zkBytes.joinToString("") { String.format("%02x", it) }
            val m = linkedMapOf<String, Any?>(
                "core_schema_version" to 5,
                "leg_id" to lid.toString(),
                "entity_id" to eid,
                "recorded_seq" to seq,
                "occurred_on" to occurredOn.toString(),
                "attributed_period" to period,
                "book_id" to l.bookId,
                "event_id" to eventId.toString(),
                "compartment_id" to l.compartmentId,
                "resource_class" to l.resourceClass,
                "item_id" to l.itemId,
                "lot_id" to l.lotId,
                "account_or_bin_id" to l.accountOrBinId,
                "stock_status" to l.stockStatus,
                "unit_code" to l.unitCode,
                "unit_scale" to l.unitScale,
                "functional_currency" to "KRW",
                "txn_amount" to l.txnAmount,
                "functional_amount" to l.functionalAmount,
                "party_id" to l.partyId,
                "order_or_project_id" to l.orderOrProjectId,
                "org_unit_id" to null,
                "cost_center_id" to null,
                "cross_entity_corr_id" to null,
                "counterparty_entity_id" to null,
                "allow_negative_bin" to l.allowNegativeBin,
                "is_external_custody" to false,
                "is_cash_leg" to l.isCashLeg,
                "anchor_ref_idx" to null,
                "zk_leaf_sha256_hex" to zkHex,
                "authority_act_id" to actId.toString(),
            )
            Triple(l, m, zkBytes)
        }

        val lotMaps = lotEdges.map { e ->
            val edgeId = detUuid("lot_${e.tag}")
            edgeId to linkedMapOf<String, Any?>(
                "core_schema_version" to 5,
                "edge_id" to edgeId.toString(),
                "entity_id" to eid,
                "recorded_seq" to seq,
                "occurred_on" to occurredOn.toString(),
                "attributed_period" to period,
                "event_id" to eventId.toString(),
                "source_entity_id" to null,
                "source_event_id" to null,
                "consumed_item_id" to e.consumedItemId,
                "consumed_lot_id" to e.consumedLotId,
                "consumed_unit_code" to "EA",
                "consumed_unit_scale" to 0,
                "produced_item_id" to e.producedItemId,
                "produced_lot_id" to e.producedLotId,
                "produced_unit_code" to "EA",
                "produced_unit_scale" to 0,
                "consumed_qty" to e.consumedQty,
                "produced_qty" to e.producedQty,
                "qty_ratio" to null,
                "is_reversal" to false,
                "reversal_of_edge_id" to null,
                "anchor_ref_idx" to null,
                "spec_or_recipe_event_id" to null,
                "import_declaration_ref" to null,
                "export_declaration_ref" to null,
            )
        }

        val allocSpecs = allocBuilder?.invoke(legIds) ?: emptyList()
        val allocMaps = allocSpecs.map { a ->
            val aid = detUuid("alloc_${a.tag}")
            Triple(a, aid, linkedMapOf<String, Any?>(
                "alloc_id" to aid.toString(),
                "entity_id" to eid,
                "recorded_seq" to seq,
                "occurred_on" to occurredOn.toString(),
                "attributed_period" to period,
                "event_id" to eventId.toString(),
                "settling_leg_period" to a.settlingLegPeriod,
                "settling_leg_id" to a.settlingLegId.toString(),
                "settled_leg_period" to a.settledLegPeriod,
                "settled_leg_id" to a.settledLegId.toString(),
                "unit_code" to "KRW",
                "unit_scale" to 0,
                "functional_currency" to "KRW",
                "allocated_txn_amount" to a.amountKrw,
                "allocated_functional_amount" to a.amountKrw,
                "realized_fx_gain_loss_minor" to 0L,
                "is_cash_settlement" to a.isCashSettlement,
                "is_reversal" to false,
                "authority_act_id" to actId.toString(),
            ))
        }

        val linkSpecs = linkBuilder?.invoke(eventId) ?: emptyList()
        val linkMaps = linkSpecs.map { lk ->
            val lid = detUuid("link_${lk.tag}")
            Triple(lk, lid, linkedMapOf<String, Any?>(
                "link_id" to lid.toString(),
                "entity_id" to eid,
                "recorded_seq" to seq,
                "occurred_on" to occurredOn.toString(),
                "attributed_period" to period,
                "event_id" to eventId.toString(),
                "from_record_type" to lk.fromRecordType,
                "from_record_id" to lk.fromRecordId.toString(),
                "to_record_type" to lk.toRecordType,
                "to_record_id" to lk.toRecordId.toString(),
                "link_kind" to lk.linkKind,
                "allocated_qty_minor" to null,
                "unit_code" to null,
                "unit_scale" to null,
                "is_reversal" to false,
                "reversal_of_link_id" to null,
                "compartment_id" to lk.compartmentId,
                "authority_act_id" to actId.toString(),
            ))
        }

        // Seal ALL 6 B1 tables into b1_row_hashes_json before single immutable INSERT into t3.sealed_act
        val b1RowHashes = mutableListOf<Map<String, Any>>()
        b1RowHashes.add(mapOf("table" to "event", "id" to eventId.toString(), "sha256" to Sw01CanonicalHash.computeEventRowHash(evRowMap)))
        for ((_, lm, _) in legMapsAndZk) {
            b1RowHashes.add(mapOf("table" to "ledger_leg", "id" to lm["leg_id"].toString(), "sha256" to Sw01CanonicalHash.computeLedgerLegRowHash(lm)))
        }
        for ((edgeId, gm) in lotMaps) {
            b1RowHashes.add(mapOf("table" to "lot_genealogy", "id" to edgeId.toString(), "sha256" to Sw01CanonicalHash.computeLotGenealogyRowHash(gm)))
        }
        for ((_, aid, am) in allocMaps) {
            b1RowHashes.add(mapOf("table" to "leg_settlement_alloc", "id" to aid.toString(), "sha256" to Sw01CanonicalHash.computeSettlementAllocRowHash(am)))
        }
        for ((_, lid, rlm) in linkMaps) {
            b1RowHashes.add(mapOf("table" to "record_link", "id" to lid.toString(), "sha256" to Sw01CanonicalHash.computeRecordLinkRowHash(rlm)))
        }
        for ((_, em) in eobjMaps) {
            b1RowHashes.add(mapOf("table" to "evidence_object", "id" to em["evidence_id"].toString(), "sha256" to Sw01CanonicalHash.computeEvidenceObjectRowHash(em)))
        }

        val actMeta = linkedMapOf<String, Any?>()
        actMeta.putAll(actMetadataExtra)
        if (proposerActor != null) {
            actMeta["proposer_person_token_id"] = proposerActor.personTokenId
            actMeta["proposer_principal_key_id"] = proposerActor.principalKeyId
        }
        val sawSha = signerSawSha256Override ?: signerSawText?.let { CanonicalJson.sha256Tagged(CanonicalJson.normalizeNfc(it)) }

        insertHardenedT3Act(
            chainId = chainId,
            actId = actId,
            bundleId = bundleId,
            bundleSha256 = contentSha,
            actKind = actKind,
            outcome = "COMMITTED",
            uiLaneLabel = uiLaneLabel,
            committedIds = listOf(eventId.toString()) + legIds.map { it.toString() },
            signatureScope = signatureScope,
            authorityBasis = authorityBasis,
            signerSawText = signerSawText,
            signerSawSha256 = sawSha,
            parentBatchActId = parentBatchActId,
            actMetadata = actMeta,
            actor = actor,
            modelOrigin = modelOrigin,
            modelSnapshotId = modelSnapshotId,
            networkState = "ROOM1_ZERO_EGRESS",
            actPayloadSha256 = contentSha,
            b1RowHashes = b1RowHashes,
            bumpRecordedSeq = true,
            forcedRecSeq = seq,
            forcedTs = effNow,
        )

        // Insert B1 rows across all 6 tables
        conn.prepareStatement(
            """
            INSERT INTO event (
                event_id, core_schema_version, entity_id, chain_id, recorded_seq, recorded_at,
                occurred_on, attributed_period, book_id, pack_id, pack_semver, payload_schema_version,
                record_type, record_id, version_no, status, authority_mode, compartment_id,
                security_fence_tags, target_ref, intervention_tag, context_provenance_json,
                payload_json, text_envelopes_json, content_sha256, zk_leaf_sha256,
                actor_ref, taint_envelope, evidence_refs, authority_act_id
            ) VALUES (
                ?,5,?,?,?,?,
                ?,?,?,?,?,1,
                ?,?,1,'POSTED','NATIVE',?,
                ?,?,?,?::jsonb,
                ?::jsonb,?::jsonb,?,?,
                ?::jsonb,?::jsonb,?,?
            )
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, eventId)
            ps.setString(2, eid)
            ps.setString(3, chainId)
            ps.setLong(4, seq)
            ps.setTimestamp(5, Timestamp.from(effNow))
            ps.setObject(6, occurredOn)
            ps.setString(7, period)
            ps.setString(8, bookId)
            ps.setString(9, packId)
            ps.setString(10, packSemver)
            ps.setString(11, recordType)
            ps.setObject(12, recordId)
            ps.setString(13, compartmentId)
            ps.setArray(14, conn.createArrayOf("text", securityFenceTags.toTypedArray()))
            if (targetRef != null) ps.setObject(15, targetRef) else ps.setNull(15, java.sql.Types.OTHER)
            ps.setString(16, interventionTag)
            if (contextProvenance != null) ps.setString(17, CanonicalJson.serialize(contextProvenance)) else ps.setNull(17, java.sql.Types.OTHER)
            ps.setString(18, CanonicalJson.serialize(payload))
            ps.setString(19, CanonicalJson.serialize(envMap))
            ps.setString(20, contentSha)
            ps.setBytes(21, evZkBytes)
            ps.setString(22, CanonicalJson.serialize(actor.toCanonicalMap()))
            ps.setString(23, CanonicalJson.serialize(taintMap))
            ps.setArray(24, conn.createArrayOf("uuid", evidenceIds.toTypedArray()))
            ps.setObject(25, actId)
            ps.executeUpdate()
        }

        if (legMapsAndZk.isNotEmpty()) {
            conn.prepareStatement(
                """
                INSERT INTO ledger_leg (
                    leg_id, core_schema_version, entity_id, recorded_seq, occurred_on, attributed_period,
                    book_id, event_id, compartment_id, resource_class, item_id, lot_id,
                    account_or_bin_id, stock_status, unit_code, unit_scale, functional_currency,
                    txn_amount, functional_amount, party_id, order_or_project_id,
                    allow_negative_bin, is_cash_leg, zk_leaf_sha256, authority_act_id
                ) VALUES (
                    ?,5,?,?,?,?,
                    ?,?,?,?,?,?,
                    ?,?,?,?,?,
                    ?,?,?,?,
                    ?,?,?,?
                )
                """.trimIndent(),
            ).use { ps ->
                legMapsAndZk.forEachIndexed { idx, (l, _, zkBytes) ->
                    ps.setObject(1, legIds[idx])
                    ps.setString(2, eid)
                    ps.setLong(3, seq)
                    ps.setObject(4, occurredOn)
                    ps.setString(5, period)
                    ps.setString(6, l.bookId)
                    ps.setObject(7, eventId)
                    ps.setString(8, l.compartmentId)
                    ps.setString(9, l.resourceClass)
                    ps.setString(10, l.itemId)
                    ps.setString(11, l.lotId)
                    ps.setString(12, l.accountOrBinId)
                    ps.setString(13, l.stockStatus)
                    ps.setString(14, l.unitCode)
                    ps.setShort(15, l.unitScale.toShort())
                    ps.setString(16, "KRW")
                    ps.setLong(17, l.txnAmount)
                    ps.setLong(18, l.functionalAmount)
                    ps.setString(19, l.partyId)
                    ps.setString(20, l.orderOrProjectId)
                    ps.setBoolean(21, l.allowNegativeBin)
                    ps.setBoolean(22, l.isCashLeg)
                    ps.setBytes(23, zkBytes)
                    ps.setObject(24, actId)
                    ps.addBatch()
                }
                ps.executeBatch()
            }
        }

        for ((edgeId, gm) in lotMaps) {
            conn.prepareStatement(
                """
                INSERT INTO lot_genealogy (
                    edge_id, core_schema_version, entity_id, recorded_seq, occurred_on, attributed_period,
                    event_id, consumed_item_id, consumed_lot_id, consumed_unit_code, consumed_unit_scale,
                    produced_item_id, produced_lot_id, produced_unit_code, produced_unit_scale,
                    consumed_qty, produced_qty
                ) VALUES (?,5,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, edgeId)
                ps.setString(2, eid)
                ps.setLong(3, seq)
                ps.setObject(4, occurredOn)
                ps.setString(5, period)
                ps.setObject(6, eventId)
                ps.setString(7, gm["consumed_item_id"].toString())
                ps.setString(8, gm["consumed_lot_id"].toString())
                ps.setString(9, "EA")
                ps.setShort(10, 0)
                ps.setString(11, gm["produced_item_id"].toString())
                ps.setString(12, gm["produced_lot_id"].toString())
                ps.setString(13, "EA")
                ps.setShort(14, 0)
                ps.setLong(15, gm["consumed_qty"] as Long)
                ps.setLong(16, gm["produced_qty"] as Long)
                ps.executeUpdate()
            }
        }

        for ((a, aid, _) in allocMaps) {
            conn.prepareStatement(
                """
                INSERT INTO leg_settlement_alloc (
                    alloc_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                    settling_leg_period, settling_leg_id, settled_leg_period, settled_leg_id,
                    unit_code, unit_scale, functional_currency, allocated_txn_amount,
                    allocated_functional_amount, is_cash_settlement, authority_act_id
                ) VALUES (?,?,?,?,?,?,?,?,?,?,'KRW',0,'KRW',?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, aid)
                ps.setString(2, eid)
                ps.setLong(3, seq)
                ps.setObject(4, occurredOn)
                ps.setString(5, period)
                ps.setObject(6, eventId)
                ps.setString(7, a.settlingLegPeriod)
                ps.setObject(8, a.settlingLegId)
                ps.setString(9, a.settledLegPeriod)
                ps.setObject(10, a.settledLegId)
                ps.setLong(11, a.amountKrw)
                ps.setLong(12, a.amountKrw)
                ps.setBoolean(13, a.isCashSettlement)
                ps.setObject(14, actId)
                ps.executeUpdate()
            }
        }

        for ((lk, lid, _) in linkMaps) {
            conn.prepareStatement(
                """
                INSERT INTO record_link (
                    link_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                    from_record_type, from_record_id, to_record_type, to_record_id, link_kind,
                    compartment_id, authority_act_id
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, lid)
                ps.setString(2, eid)
                ps.setLong(3, seq)
                ps.setObject(4, occurredOn)
                ps.setString(5, period)
                ps.setObject(6, eventId)
                ps.setString(7, lk.fromRecordType)
                ps.setObject(8, lk.fromRecordId)
                ps.setString(9, lk.toRecordType)
                ps.setObject(10, lk.toRecordId)
                ps.setString(11, lk.linkKind)
                ps.setString(12, lk.compartmentId)
                ps.setObject(13, actId)
                ps.executeUpdate()
            }
        }

        for ((es, em) in eobjMaps) {
            conn.prepareStatement(
                """
                INSERT INTO evidence_object (
                    evidence_id, core_schema_version, entity_id, recorded_seq, compartment_id,
                    linked_event_id, source_channel, plaintext_sha256, ciphertext_sha256,
                    storage_uri, object_handle_ref, origin_taint, security_fence_tags,
                    paper_original_retained, retention_class, encryption_key_token_id,
                    pii_vault_refs, authority_act_id
                ) VALUES (?,5,?,?,?,?,?,?,?,?,?,?,?,TRUE,?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.fromString(em["evidence_id"].toString()))
                ps.setString(2, eid)
                ps.setLong(3, seq)
                ps.setString(4, es.compartmentId)
                ps.setObject(5, eventId)
                ps.setString(6, es.sourceChannel.name)
                ps.setString(7, em["plaintext_sha256"].toString())
                ps.setString(8, em["ciphertext_sha256"].toString())
                ps.setString(9, es.storageUri)
                ps.setString(10, em["object_handle_ref"].toString())
                ps.setString(11, es.sourceChannel.originTaint.name)
                ps.setArray(12, conn.createArrayOf("text", es.securityFenceTags.toTypedArray()))
                ps.setString(13, es.retentionClass)
                ps.setString(14, em["encryption_key_token_id"].toString())
                ps.setArray(15, conn.createArrayOf("text", es.piiRefs.toTypedArray()))
                ps.setObject(16, actId)
                ps.executeUpdate()
            }
        }

        return CommitResult(actId, eventId, seq, legIds, evidenceIds, fieldKeyTokens, blobKeyTokens)
    }

    private fun insertDekDeterministic(
        keyTok: String,
        keyKind: String,
        targetId: UUID,
        slotName: String?,
        keyB64: String,
        createdAt: Instant,
        isHr: Boolean,
    ) {
        conn.prepareStatement(
            "INSERT INTO pii_vault.key_ownership (entity_id, key_token_id, key_kind, created_at_utc) VALUES (?,?,?,?)",
        ).use { ps ->
            ps.setString(1, eid)
            ps.setString(2, keyTok)
            ps.setString(3, keyKind)
            ps.setTimestamp(4, Timestamp.from(createdAt))
            ps.executeUpdate()
        }
        val kekId = "kms:seoul-ap-northeast-2-v1"
        val wrapAlg = "AES-256-GCM"
        val wrapEpoch = "epoch_wrap_1"
        val wrappedByEpoch = "wrapped:$keyB64"
        conn.prepareStatement(
            """
            INSERT INTO pii_vault.dek
              (key_token_id, entity_id, key_kind, target_id, slot_name, key_material_b64, kek_id, wrap_alg, backup_wrap_epoch_id, wrapped_by_epoch_key_b64, vault_state, created_at_utc)
            VALUES (?,?,?,?,?,?,?,?,?,?,'ACTIVE',?)
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, keyTok)
            ps.setString(2, eid)
            ps.setString(3, keyKind)
            ps.setObject(4, targetId)
            if (slotName != null) ps.setString(5, slotName) else ps.setNull(5, java.sql.Types.VARCHAR)
            ps.setString(6, keyB64)
            ps.setString(7, kekId)
            ps.setString(8, wrapAlg)
            ps.setString(9, wrapEpoch)
            ps.setString(10, wrappedByEpoch)
            ps.setTimestamp(11, Timestamp.from(createdAt))
            ps.executeUpdate()
        }
        if (!isHr) {
            val wrappedDigest = CanonicalJson.sha256Tagged("DEK_WRAP_V1:$wrappedByEpoch")
            val entryDigest = Sw01CanonicalHash.computeWrappedKeyEntryDigest(
                mapOf(
                    "key_token_id" to keyTok,
                    "entity_id" to eid,
                    "key_kind" to keyKind,
                    "target_id" to targetId.toString(),
                    "slot_name" to slotName,
                    "kek_id" to kekId,
                    "wrap_alg" to wrapAlg,
                    "backup_wrap_epoch_id" to wrapEpoch,
                    "wrapped_dek_digest_sha256" to wrappedDigest,
                    "vault_state" to "ACTIVE",
                    "created_at_utc" to createdAt.toString(),
                ),
            )
            activeStatutoryKeyTokens.add(keyTok)
            activeStatutoryKeyDigests[keyTok] = entryDigest
        }
    }

    private fun insertHardenedT3Act(
        chainId: String,
        actId: UUID,
        bundleId: UUID,
        bundleSha256: String,
        actKind: String,
        outcome: String,
        uiLaneLabel: String,
        committedIds: List<String>,
        signatureScope: String?,
        authorityBasis: String,
        signerSawText: String?,
        signerSawSha256: String?,
        parentBatchActId: UUID?,
        actMetadata: Map<String, Any?>,
        actor: ActorRef,
        modelOrigin: String,
        modelSnapshotId: String,
        networkState: String,
        actPayloadSha256: String,
        b1RowHashes: List<Map<String, Any>>,
        bumpRecordedSeq: Boolean,
        forcedRecSeq: Long? = null,
        forcedTs: Instant? = null,
    ) {
        val isHr = chainId.lowercase().startsWith("hr_")
        val nextSeq = if (isHr) ++hrT3Seq else ++t3Seq
        val prevHash = if (isHr) hrPrevT3Hash else prevT3Hash
        val effRecSeq = if (bumpRecordedSeq) (forcedRecSeq ?: if (isHr) hrRecSeq else recSeq) else null
        val ts = forcedTs ?: nextTs()
        val tsMicros = Sw01CanonicalHash.toEpochMicros(ts)
        val entrySha = Sw01CanonicalHash.computeT3EntrySha256(
            actId = actId.toString(),
            coreSchemaVersion = 5,
            entityId = eid,
            chainId = chainId,
            timelineEpoch = 1L,
            t3Seq = nextSeq,
            recordedSeq = effRecSeq,
            actKind = actKind,
            outcome = outcome,
            uiLaneLabel = uiLaneLabel,
            committedIds = committedIds,
            stagedProposalId = null,
            signatureScope = signatureScope,
            authorityBasis = authorityBasis,
            signerSawSha256 = signerSawSha256,
            highRiskAcks = emptyMap<String, Any?>(),
            parentBatchActId = parentBatchActId?.toString(),
            actMetadata = actMetadata,
            actorRef = actor.toCanonicalMap(),
            principalKeyId = actor.principalKeyId,
            modelOrigin = modelOrigin,
            modelSnapshotId = modelSnapshotId,
            promptTemplateSha256 = null,
            networkState = networkState,
            sigAlg = CpaVerifierModule.HARDENED_SIG_ALG,
            keyEpoch = 1,
            bundleId = bundleId.toString(),
            bundleSha256 = bundleSha256,
            actPayloadSha256 = actPayloadSha256,
            b1RowHashes = b1RowHashes,
            prevEntrySha256 = prevHash,
            recordedAtEpochMicros = tsMicros,
            shippedExternal = false,
        )
        conn.prepareStatement(
            """
            INSERT INTO t3.sealed_act (
                act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256,
                timeline_epoch, t3_seq, recorded_seq, act_kind, outcome,
                ui_lane_label, committed_ids, signature_scope, authority_basis,
                signer_saw_text, signer_saw_sha256, parent_batch_act_id, act_metadata_json,
                actor_ref_json, principal_key_id, model_origin, model_snapshot_id,
                network_state, sig_alg, key_epoch, act_payload_sha256, b1_row_hashes_json,
                prev_entry_sha256, entry_sha256, recorded_at_utc
            ) VALUES (
                ?,5,?,?,?,?,
                1,?,?,?,?,
                ?,?,?,?,
                ?,?,?,?::jsonb,
                ?::jsonb,?,?,?,
                ?,?,1,?,?::jsonb,
                ?,?,?
            )
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, actId)
            ps.setString(2, eid)
            ps.setString(3, chainId)
            ps.setObject(4, bundleId)
            ps.setString(5, bundleSha256)
            ps.setLong(6, nextSeq)
            if (effRecSeq != null) ps.setLong(7, effRecSeq) else ps.setNull(7, java.sql.Types.BIGINT)
            ps.setString(8, actKind)
            ps.setString(9, outcome)
            ps.setString(10, uiLaneLabel)
            ps.setArray(11, conn.createArrayOf("text", committedIds.toTypedArray()))
            ps.setString(12, signatureScope)
            ps.setString(13, authorityBasis)
            ps.setString(14, signerSawText)
            ps.setString(15, signerSawSha256)
            if (parentBatchActId != null) ps.setObject(16, parentBatchActId) else ps.setNull(16, java.sql.Types.OTHER)
            ps.setString(17, CanonicalJson.serialize(actMetadata))
            ps.setString(18, CanonicalJson.serialize(actor.toCanonicalMap()))
            ps.setString(19, actor.principalKeyId)
            ps.setString(20, modelOrigin)
            ps.setString(21, modelSnapshotId)
            ps.setString(22, networkState)
            ps.setString(23, CpaVerifierModule.HARDENED_SIG_ALG)
            ps.setString(24, actPayloadSha256)
            ps.setString(25, CanonicalJson.serialize(b1RowHashes))
            ps.setString(26, prevHash)
            ps.setString(27, entrySha)
            ps.setTimestamp(28, Timestamp.from(ts))
            ps.executeUpdate()
        }
        if (isHr) {
            hrPrevT3Hash = entrySha
        } else {
            prevT3Hash = entrySha
        }
        conn.prepareStatement(
            """
            UPDATE t3.entity_chain_head
            SET last_recorded_seq = GREATEST(last_recorded_seq, COALESCE(?, last_recorded_seq)),
                last_t3_seq = ?,
                last_recorded_at = ?,
                last_entry_sha256 = ?
            WHERE entity_id = ? AND chain_id = ?
            """.trimIndent(),
        ).use { ps ->
            if (effRecSeq != null) ps.setLong(1, effRecSeq) else ps.setNull(1, java.sql.Types.BIGINT)
            ps.setLong(2, nextSeq)
            ps.setTimestamp(3, Timestamp.from(ts))
            ps.setString(4, entrySha)
            ps.setString(5, eid)
            ps.setString(6, chainId)
            ps.executeUpdate()
        }
    }
}
