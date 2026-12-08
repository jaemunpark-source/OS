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
import java.util.ArrayDeque
import java.util.UUID

/**
 * TX-03a Phase-1 inventory valuation methods locked per fiscal year (법인세법 시행령 §74).
 */
enum class InventoryValuationMethod {
    PERIODIC_WEIGHTED_AVG,
    MOVING_AVG,
    FIFO,
}

enum class InventoryMovementKind {
    OPENING,
    RECEIPT,
    ISSUE,
}

data class InventoryMovementRow(
    val movementKind: InventoryMovementKind,
    val occurredOn: LocalDate,
    val sequenceNo: Long,
    val lotId: String,
    val qty: Long,
    val totalCostKrw: Long = 0L,
)

data class InventoryCloseCalculation(
    val method: InventoryValuationMethod,
    val openingQty: Long,
    val openingCostKrw: Long,
    val totalReceiptQty: Long,
    val totalReceiptCostKrw: Long,
    val totalIssuedQty: Long,
    val cogsKrw: Long,
    val bookEndingQty: Long,
    val bookEndingCostKrw: Long,
    val physicalCountedQty: Long,
    val stockCountVarianceQty: Long,
    val shrinkageLossKrw: Long,
    val surplusGainKrw: Long,
    val finalEndingQty: Long,
    val finalEndingCostKrw: Long,
)

data class PhysicalInventoryMovementRequest(
    val bundleId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val actor: ActorRef,
    val occurredOn: LocalDate,
    val attributedPeriod: PeriodId,
    val itemId: String,
    val lotId: String,
    val qty: Long,
    val unitCode: String = "EA",
    val unitScale: Short = 0,
    val totalCostKrw: Long = 0L,
    val warehouseBinId: String = KoreanAccounts.PHYSICAL_WAREHOUSE_MAIN,
    val bookIdOverride: String = "PHYSICAL",
    val allowOutOfOrderNegativeStock: Boolean = false,
    val compartmentId: String = "PLANT",
    val nowUtc: Instant = Instant.now(),
)

data class MonthEndCogsCloseResult(
    val calculation: InventoryCloseCalculation,
    val statutoryEventId: UUID?,
    val statutoryActId: UUID?,
    val physicalAdjustmentEventId: UUID?,
)

/**
 * Pure TX-03a batch inventory valuation calculator supporting 총평균법, 이동평균법, and FIFO
 * with exact integer-won cost conservation (₩0 drift) and intra-month late-GRN settling.
 */
object InventoryCostingCalculator {
    private data class FifoLayer(val lotId: String, var qty: Long, var costKrw: Long)

    fun computeMonthEndClose(
        method: InventoryValuationMethod,
        movements: List<InventoryMovementRow>,
        physicalCountedQty: Long,
    ): InventoryCloseCalculation {
        if (physicalCountedQty < 0L) {
            throw Layer0Error("ERR_INVALID_STOCK_COUNT", "Physical counted quantity cannot be negative: $physicalCountedQty")
        }
        val ordered = movements.sortedWith(
            compareBy<InventoryMovementRow>(
                { it.occurredOn },
                {
                    when (it.movementKind) {
                        InventoryMovementKind.OPENING -> 0
                        InventoryMovementKind.RECEIPT -> 1
                        InventoryMovementKind.ISSUE -> 2
                    }
                },
                { it.sequenceNo },
            ),
        )

        var openingQty = 0L
        var openingCost = 0L
        var receiptQty = 0L
        var receiptCost = 0L
        var issuedQty = 0L
        var lastKnownUnitCost = 0L

        for (m in ordered) {
            if (m.qty <= 0L) throw Layer0Error("ERR_INVALID_QTY", "Movement qty must be > 0, got ${m.qty}")
            if (m.totalCostKrw < 0L) {
                throw Layer0Error("ERR_INVALID_AMOUNT", "Movement totalCostKrw cannot be negative, got ${m.totalCostKrw}")
            }
            when (m.movementKind) {
                InventoryMovementKind.OPENING -> {
                    openingQty = Math.addExact(openingQty, m.qty)
                    openingCost = Math.addExact(openingCost, m.totalCostKrw)
                    if (m.totalCostKrw > 0L) lastKnownUnitCost = m.totalCostKrw / m.qty
                }
                InventoryMovementKind.RECEIPT -> {
                    receiptQty = Math.addExact(receiptQty, m.qty)
                    receiptCost = Math.addExact(receiptCost, m.totalCostKrw)
                    if (m.totalCostKrw > 0L) lastKnownUnitCost = m.totalCostKrw / m.qty
                }
                InventoryMovementKind.ISSUE -> {
                    issuedQty = Math.addExact(issuedQty, m.qty)
                }
            }
        }

        val availableQty = Math.addExact(openingQty, receiptQty)
        val availableCost = Math.addExact(openingCost, receiptCost)
        if (issuedQty > availableQty) {
            throw Layer0Error(
                "ERR_UNRESOLVED_NEGATIVE_STOCK_BEFORE_CLOSE",
                "Total issued qty ($issuedQty) exceeds available qty ($availableQty); clear provisional negative bin before TX-03a close",
            )
        }

        val fifoLayers = ArrayDeque<FifoLayer>()
        val cogsKrw: Long
        val bookEndingQty: Long
        val bookEndingCost: Long

        when (method) {
            InventoryValuationMethod.PERIODIC_WEIGHTED_AVG -> {
                cogsKrw = if (issuedQty == 0L) {
                    0L
                } else if (issuedQty == availableQty) {
                    availableCost
                } else {
                    ExactMath.mulDivTruncZero(availableCost, issuedQty, availableQty)
                }
                bookEndingQty = availableQty - issuedQty
                bookEndingCost = availableCost - cogsKrw
            }

            InventoryValuationMethod.MOVING_AVG -> {
                var runQty = 0L
                var runCost = 0L
                var deferredIssueQty = 0L
                var totalCogs = 0L
                for (m in ordered) {
                    when (m.movementKind) {
                        InventoryMovementKind.OPENING, InventoryMovementKind.RECEIPT -> {
                            runQty += m.qty
                            runCost += m.totalCostKrw
                            if (deferredIssueQty > 0L && runQty > 0L) {
                                val settleQty = minOf(deferredIssueQty, runQty)
                                val settleCost = if (settleQty == runQty) {
                                    runCost
                                } else {
                                    ExactMath.mulDivTruncZero(runCost, settleQty, runQty)
                                }
                                totalCogs += settleCost
                                runQty -= settleQty
                                runCost -= settleCost
                                deferredIssueQty -= settleQty
                            }
                        }
                        InventoryMovementKind.ISSUE -> {
                            val immediateQty = minOf(m.qty, runQty)
                            if (immediateQty > 0L) {
                                val issueCost = if (immediateQty == runQty) {
                                    runCost
                                } else {
                                    ExactMath.mulDivTruncZero(runCost, immediateQty, runQty)
                                }
                                totalCogs += issueCost
                                runQty -= immediateQty
                                runCost -= issueCost
                            }
                            deferredIssueQty += (m.qty - immediateQty)
                        }
                    }
                }
                require(deferredIssueQty == 0L)
                cogsKrw = totalCogs
                bookEndingQty = runQty
                bookEndingCost = runCost
            }

            InventoryValuationMethod.FIFO -> {
                var totalCogs = 0L
                var deferredIssueQty = 0L

                fun consumeFifo(qtyToConsume: Long): Long {
                    var rem = qtyToConsume
                    while (rem > 0L && fifoLayers.isNotEmpty()) {
                        val head = fifoLayers.peekFirst()!!
                        if (rem >= head.qty) {
                            totalCogs += head.costKrw
                            rem -= head.qty
                            fifoLayers.removeFirst()
                        } else {
                            val takeCost = ExactMath.mulDivTruncZero(head.costKrw, rem, head.qty)
                            totalCogs += takeCost
                            head.qty -= rem
                            head.costKrw -= takeCost
                            rem = 0L
                        }
                    }
                    return rem
                }

                for (m in ordered) {
                    when (m.movementKind) {
                        InventoryMovementKind.OPENING, InventoryMovementKind.RECEIPT -> {
                            fifoLayers.addLast(FifoLayer(m.lotId, m.qty, m.totalCostKrw))
                            if (deferredIssueQty > 0L) {
                                deferredIssueQty = consumeFifo(deferredIssueQty)
                            }
                        }
                        InventoryMovementKind.ISSUE -> {
                            deferredIssueQty += consumeFifo(m.qty)
                        }
                    }
                }
                require(deferredIssueQty == 0L)
                cogsKrw = totalCogs
                bookEndingQty = fifoLayers.sumOf { it.qty }
                bookEndingCost = fifoLayers.sumOf { it.costKrw }
            }
        }

        require(availableCost == cogsKrw + bookEndingCost) {
            "Internal inventory cost conservation failed: $availableCost != $cogsKrw + $bookEndingCost"
        }

        val varianceQty = physicalCountedQty - bookEndingQty
        var shrinkageLoss = 0L
        var surplusGain = 0L
        val finalEndingCost: Long

        if (varianceQty < 0L) {
            val shrinkQty = -varianceQty
            shrinkageLoss = when (method) {
                InventoryValuationMethod.FIFO -> {
                    var rem = shrinkQty
                    var cost = 0L
                    while (rem > 0L) {
                        val head = fifoLayers.peekFirst()!!
                        if (rem >= head.qty) {
                            cost += head.costKrw
                            rem -= head.qty
                            fifoLayers.removeFirst()
                        } else {
                            val takeCost = ExactMath.mulDivTruncZero(head.costKrw, rem, head.qty)
                            cost += takeCost
                            head.qty -= rem
                            head.costKrw -= takeCost
                            rem = 0L
                        }
                    }
                    cost
                }
                InventoryValuationMethod.PERIODIC_WEIGHTED_AVG, InventoryValuationMethod.MOVING_AVG -> {
                    if (shrinkQty == bookEndingQty) {
                        bookEndingCost
                    } else {
                        ExactMath.mulDivTruncZero(bookEndingCost, shrinkQty, bookEndingQty)
                    }
                }
            }
            finalEndingCost = bookEndingCost - shrinkageLoss
        } else if (varianceQty > 0L) {
            surplusGain = if (bookEndingQty > 0L) {
                ExactMath.mulDivTruncZero(bookEndingCost, varianceQty, bookEndingQty)
            } else {
                Math.multiplyExact(lastKnownUnitCost, varianceQty)
            }
            finalEndingCost = bookEndingCost + surplusGain
        } else {
            finalEndingCost = bookEndingCost
        }

        return InventoryCloseCalculation(
            method = method,
            openingQty = openingQty,
            openingCostKrw = openingCost,
            totalReceiptQty = receiptQty,
            totalReceiptCostKrw = receiptCost,
            totalIssuedQty = issuedQty,
            cogsKrw = cogsKrw,
            bookEndingQty = bookEndingQty,
            bookEndingCostKrw = bookEndingCost,
            physicalCountedQty = physicalCountedQty,
            stockCountVarianceQty = varianceQty,
            shrinkageLossKrw = shrinkageLoss,
            surplusGainKrw = surplusGain,
            finalEndingQty = physicalCountedQty,
            finalEndingCostKrw = finalEndingCost,
        )
    }
}

class InventoryCostingService(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate,
) {
    /**
     * Locks an entity's inventory valuation method for the entire fiscal year (법인세법 시행령 §74).
     * Requires a sealed human 5D act and hard-blocks mid-year method switches (`ERR_VALUATION_METHOD_LOCKED_FOR_FY`).
     */
    fun lockFiscalYearValuationMethod(
        entityId: EntityId,
        fiscalYear: Int,
        method: InventoryValuationMethod,
        cfoApprovalActId: UUID,
    ) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                Layer1PeriodLockGuard.assertCfo5dHumanAct(conn, entityId, cfoApprovalActId)
                val existing = lookupLockedMethodOrNull(conn, entityId, fiscalYear)
                if (existing != null) {
                    if (existing != method) {
                        throw Layer0Error(
                            "ERR_VALUATION_METHOD_LOCKED_FOR_FY",
                            "Entity '${entityId.value}' FY $fiscalYear is locked to $existing; mid-year switch to $method forbidden (Corp. Tax Decree Art. 74)",
                        )
                    }
                    conn.commit()
                    return
                }
                conn.prepareStatement(
                    """
                    INSERT INTO l1_acct.entity_fy_valuation_method
                        (entity_id, fiscal_year, valuation_method, cfo_approval_act_id)
                    VALUES (?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setShort(2, fiscalYear.toShort())
                    ps.setString(3, method.name)
                    ps.setObject(4, cfoApprovalActId)
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    fun getLockedMethod(conn: Connection, entityId: EntityId, fiscalYear: Int): InventoryValuationMethod =
        lookupLockedMethodOrNull(conn, entityId, fiscalYear)
            ?: throw Layer0Error(
                "ERR_POLICY_UNCONFIGURED",
                "Inventory valuation method not locked for entity '${entityId.value}' FY $fiscalYear",
            )

    private fun lookupLockedMethodOrNull(conn: Connection, entityId: EntityId, fiscalYear: Int): InventoryValuationMethod? {
        conn.prepareStatement(
            "SELECT valuation_method FROM l1_acct.entity_fy_valuation_method WHERE entity_id = ? AND fiscal_year = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setShort(2, fiscalYear.toShort())
            ps.executeQuery().use { rs ->
                return if (rs.next()) InventoryValuationMethod.valueOf(rs.getString(1)) else null
            }
        }
    }

    /**
     * Atomically records a physical receipt (`입고`) on `PHYSICAL` + cost layer in `l1_acct.inventory_cost_layer`,
     * and (when `postStatutoryPurchaseEntry = true`) the matching `STATUTORY` inventory/AP entry in ONE single
     * `WriteGate.submit` transaction so `PHYSICAL` and `STATUTORY` books can never diverge.
     */
    fun recordInventoryReceipt(
        req: PhysicalInventoryMovementRequest,
        counterpartyId: String? = null,
        isOpening: Boolean = false,
        postStatutoryPurchaseEntry: Boolean = true,
    ): Pair<UUID, UUID?> {
        if (req.bookIdOverride != "PHYSICAL") {
            throw Layer0Error(
                "ERR_INVENTORY_MUST_USE_PHYSICAL_BOOK",
                "Physical inventory movements MUST use book_id='PHYSICAL', got '${req.bookIdOverride}'",
            )
        }
        if (req.qty <= 0L || req.totalCostKrw <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Receipt qty (${req.qty}) and totalCostKrw (${req.totalCostKrw}) must be > 0")
        }

        val combinedLegs = buildList {
            add(
                LedgerLegInput(
                    bookId = "PHYSICAL",
                    compartmentId = req.compartmentId,
                    resourceClass = "INVENTORY_LOT",
                    itemId = req.itemId,
                    lotId = req.lotId,
                    accountOrBinId = KoreanAccounts.PHYSICAL_VENDOR_SUPPLY_BIN,
                    stockStatus = "AVAILABLE",
                    amount = MinorAmount(-req.qty, req.unitCode, req.unitScale),
                    functionalAmount = -req.qty,
                    allowNegativeBin = true,
                ),
            )
            add(
                LedgerLegInput(
                    bookId = "PHYSICAL",
                    compartmentId = req.compartmentId,
                    resourceClass = "INVENTORY_LOT",
                    itemId = req.itemId,
                    lotId = req.lotId,
                    accountOrBinId = req.warehouseBinId,
                    stockStatus = "AVAILABLE",
                    amount = MinorAmount(req.qty, req.unitCode, req.unitScale),
                    functionalAmount = req.qty,
                ),
            )
            if (postStatutoryPurchaseEntry) {
                val creditAccount = if (isOpening) "30100_OPENING_EQUITY_OFFSET" else KoreanAccounts.AP_TRADE
                add(
                    LedgerLegInput(
                        bookId = "STATUTORY",
                        compartmentId = "FINANCE",
                        accountOrBinId = KoreanAccounts.INVENTORY,
                        amount = MinorAmount(req.totalCostKrw, "KRW", 0),
                        partyId = counterpartyId,
                    ),
                )
                add(
                    LedgerLegInput(
                        bookId = "STATUTORY",
                        compartmentId = "FINANCE",
                        accountOrBinId = creditAccount,
                        amount = MinorAmount(-req.totalCostKrw, "KRW", 0),
                        partyId = counterpartyId,
                    ),
                )
            }
        }

        val bundle = SubmitBundle(
            bundleId = req.bundleId,
            entityId = req.entityId,
            actor = req.actor,
            packId = Layer1AccountingModule.PACK_ID_FINANCE,
            moduleId = Layer1AccountingModule.MOD_TX03A_COGS,
            recordType = if (isOpening) "inv.physical_opening" else "inv.physical_receipt",
            recordId = req.bundleId,
            occurredOn = req.occurredOn,
            attributedPeriod = req.attributedPeriod,
            bookId = "PHYSICAL",
            compartmentId = req.compartmentId,
            payload = mapOf(
                "item_id" to req.itemId,
                "lot_id" to req.lotId,
                "qty" to req.qty,
                "total_cost_krw" to req.totalCostKrw,
                "includes_statutory_entry" to postStatutoryPurchaseEntry,
            ),
            legs = combinedLegs,
            nowUtc = req.nowUtc,
        )

        val unitCost = req.totalCostKrw / req.qty
        val res = writeGate.submit(bundle) { conn, eventId ->
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, req.entityId, "PHYSICAL", req.attributedPeriod, req.actor)
            if (postStatutoryPurchaseEntry) {
                Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, req.entityId, "STATUTORY", req.attributedPeriod, req.actor)
            }
            val actId = lookupAuthorityActId(conn, req.entityId, req.attributedPeriod, eventId)
            insertCostLayer(
                conn = conn,
                entityId = req.entityId,
                period = req.attributedPeriod,
                fiscalYear = req.occurredOn.year,
                itemId = req.itemId,
                lotId = req.lotId,
                movementKind = if (isOpening) "OPENING" else "RECEIPT",
                occurredOn = req.occurredOn,
                qty = req.qty,
                unitCode = req.unitCode,
                unitScale = req.unitScale,
                unitCostKrw = unitCost,
                totalCostKrw = req.totalCostKrw,
                eventId = eventId,
                authorityActId = actId,
            )
        }

        val evId = res.eventId!!
        return evId to (if (postStatutoryPurchaseEntry) evId else null)
    }

    /**
     * Records a physical shipment (`출고`) on `book_id = 'PHYSICAL'` (no perpetual COGS during month).
     * Out-of-order negative stock routes strictly through `99100_INVENTORY_CLEARING_BIN` (`COMMIT_WITH_VIOLATION`).
     */
    fun recordInventoryShipment(req: PhysicalInventoryMovementRequest): UUID {
        if (req.bookIdOverride != "PHYSICAL") {
            throw Layer0Error(
                "ERR_INVENTORY_MUST_USE_PHYSICAL_BOOK",
                "Physical inventory shipment MUST use book_id='PHYSICAL', got '${req.bookIdOverride}'",
            )
        }
        if (req.qty <= 0L) {
            throw Layer0Error("ERR_INVALID_QTY", "Shipment qty must be > 0, got ${req.qty}")
        }

        val currentAvailable = writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                """
                SELECT COALESCE(SUM(txn_balance), 0)
                FROM public.balance_current
                WHERE entity_id = ? AND book_id = 'PHYSICAL' AND resource_class = 'INVENTORY_LOT'
                  AND item_id = ? AND lot_id = ? AND account_or_bin_id = ? AND stock_status = 'AVAILABLE'
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, req.entityId.value)
                ps.setString(2, req.itemId)
                ps.setString(3, req.lotId)
                ps.setString(4, req.warehouseBinId)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
        }

        val isNegativeOutOfOrder = currentAvailable < req.qty
        if (isNegativeOutOfOrder && !req.allowOutOfOrderNegativeStock) {
            throw Layer0Error(
                "ERR_NEGATIVE_BIN_FORBIDDEN",
                "Shipment qty ${req.qty} exceeds bin '${req.warehouseBinId}' balance $currentAvailable",
            )
        }

        val sourceBin = if (isNegativeOutOfOrder) KoreanAccounts.PHYSICAL_VIRTUAL_CLEARING_BIN else req.warehouseBinId
        val violationFlags = if (isNegativeOutOfOrder) listOf("OUT_OF_ORDER_NEGATIVE_STOCK") else emptyList()

        val physBundle = SubmitBundle(
            bundleId = req.bundleId,
            entityId = req.entityId,
            actor = req.actor,
            packId = Layer1AccountingModule.PACK_ID_FINANCE,
            moduleId = Layer1AccountingModule.MOD_TX03A_COGS,
            recordType = "inv.physical_shipment",
            recordId = req.bundleId,
            occurredOn = req.occurredOn,
            attributedPeriod = req.attributedPeriod,
            bookId = "PHYSICAL",
            compartmentId = req.compartmentId,
            status = if (isNegativeOutOfOrder) "COMMIT_WITH_VIOLATION" else "POSTED",
            violationFlags = violationFlags,
            payload = mapOf(
                "item_id" to req.itemId,
                "lot_id" to req.lotId,
                "qty" to req.qty,
                "provisional_negative_bin" to isNegativeOutOfOrder,
            ),
            legs = listOf(
                LedgerLegInput(
                    bookId = "PHYSICAL",
                    compartmentId = req.compartmentId,
                    resourceClass = "INVENTORY_LOT",
                    itemId = req.itemId,
                    lotId = req.lotId,
                    accountOrBinId = sourceBin,
                    stockStatus = "AVAILABLE",
                    amount = MinorAmount(-req.qty, req.unitCode, req.unitScale),
                    functionalAmount = -req.qty,
                    // PG18 checks INSERT tuple before ON CONFLICT DO UPDATE; stored WH_MAIN row keeps allow_negative_bin=FALSE.
                    allowNegativeBin = true,
                ),
                LedgerLegInput(
                    bookId = "PHYSICAL",
                    compartmentId = req.compartmentId,
                    resourceClass = "INVENTORY_LOT",
                    itemId = req.itemId,
                    lotId = req.lotId,
                    accountOrBinId = KoreanAccounts.PHYSICAL_CUSTOMER_SHIP_BIN,
                    stockStatus = "CONSUMED",
                    amount = MinorAmount(req.qty, req.unitCode, req.unitScale),
                    functionalAmount = req.qty,
                ),
            ),
            nowUtc = req.nowUtc,
        )

        val res = writeGate.submit(physBundle) { conn, eventId ->
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, req.entityId, "PHYSICAL", req.attributedPeriod, req.actor)
            if (!isNegativeOutOfOrder) {
                assertWarehouseBinNonNegative(conn, req.entityId, req.itemId, req.lotId, req.warehouseBinId)
            }
            val actId = lookupAuthorityActId(conn, req.entityId, req.attributedPeriod, eventId)
            insertCostLayer(
                conn = conn,
                entityId = req.entityId,
                period = req.attributedPeriod,
                fiscalYear = req.occurredOn.year,
                itemId = req.itemId,
                lotId = req.lotId,
                movementKind = "ISSUE",
                occurredOn = req.occurredOn,
                qty = req.qty,
                unitCode = req.unitCode,
                unitScale = req.unitScale,
                unitCostKrw = 0L,
                totalCostKrw = 0L,
                eventId = eventId,
                authorityActId = actId,
            )
        }
        return res.eventId!!
    }

    /**
     * Reclassifies received stock from `WH_MAIN` into `99100_INVENTORY_CLEARING_BIN` to settle
     * an out-of-order negative shipment prior to TX-03a close or TX-01 period lock.
     */
    fun clearProvisionalNegativeBin(
        entityId: EntityId,
        actor: ActorRef,
        itemId: String,
        lotId: String,
        qty: Long,
        occurredOn: LocalDate,
        attributedPeriod: PeriodId,
        warehouseBinId: String = KoreanAccounts.PHYSICAL_WAREHOUSE_MAIN,
        unitCode: String = "EA",
        unitScale: Short = 0,
        compartmentId: String = "PLANT",
        nowUtc: Instant = Instant.now(),
    ): UUID {
        if (qty <= 0L) throw Layer0Error("ERR_INVALID_QTY", "Clearing qty must be > 0, got $qty")
        val res = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_TX03A_COGS,
                recordType = "inv.clear_provisional_negative_bin",
                occurredOn = occurredOn,
                attributedPeriod = attributedPeriod,
                bookId = "PHYSICAL",
                compartmentId = compartmentId,
                payload = mapOf("item_id" to itemId, "lot_id" to lotId, "cleared_qty" to qty),
                legs = listOf(
                    LedgerLegInput(
                        bookId = "PHYSICAL",
                        compartmentId = compartmentId,
                        resourceClass = "INVENTORY_LOT",
                        itemId = itemId,
                        lotId = lotId,
                        accountOrBinId = warehouseBinId,
                        stockStatus = "AVAILABLE",
                        amount = MinorAmount(-qty, unitCode, unitScale),
                        functionalAmount = -qty,
                        allowNegativeBin = true,
                    ),
                    LedgerLegInput(
                        bookId = "PHYSICAL",
                        compartmentId = compartmentId,
                        resourceClass = "INVENTORY_LOT",
                        itemId = itemId,
                        lotId = lotId,
                        accountOrBinId = KoreanAccounts.PHYSICAL_VIRTUAL_CLEARING_BIN,
                        stockStatus = "AVAILABLE",
                        amount = MinorAmount(qty, unitCode, unitScale),
                        functionalAmount = qty,
                        allowNegativeBin = true,
                    ),
                ),
                nowUtc = nowUtc,
            ),
        ) { conn, _ ->
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, entityId, "PHYSICAL", attributedPeriod, actor, allowClosing = true)
            assertWarehouseBinNonNegative(conn, entityId, itemId, lotId, warehouseBinId)
        }
        return res.eventId!!
    }

    /**
     * TX-03a Month-End Batch COGS & Stock-Count Close.
     * Single atomic transaction committing `STATUTORY` COGS/variance legs + real-lot `PHYSICAL` stock-count
     * adjustments + `CLOSING_SNAPSHOT` (guarding against double-close and uncleared negative bins).
     */
    fun runMonthEndCogsAndStockCountClose(
        entityId: EntityId,
        actor: ActorRef,
        itemId: String,
        attributedPeriod: PeriodId,
        closingDate: LocalDate,
        physicalCountedQty: Long,
        requestedMethod: InventoryValuationMethod? = null,
        unitCode: String = "EA",
        unitScale: Short = 0,
        nowUtc: Instant = Instant.now(),
    ): MonthEndCogsCloseResult {
        val fiscalYear = closingDate.year
        val (lockedMethod, movements, positiveWhLots) = writerPool.connection.use { conn ->
            conn.autoCommit = true
            val locked = getLockedMethod(conn, entityId, fiscalYear)
            if (requestedMethod != null && requestedMethod != locked) {
                throw Layer0Error(
                    "ERR_VALUATION_METHOD_LOCKED_FOR_FY",
                    "Requested valuation method $requestedMethod conflicts with FY $fiscalYear locked method $locked",
                )
            }
            val list = mutableListOf<InventoryMovementRow>()
            conn.prepareStatement(
                """
                SELECT orig.movement_kind, orig.occurred_on, orig.lot_id, orig.qty_minor, orig.total_cost_krw
                FROM l1_acct.inventory_cost_layer orig
                WHERE orig.entity_id = ? AND orig.item_id = ? AND orig.attributed_period = ?
                  AND orig.movement_kind IN ('OPENING', 'RECEIPT', 'ISSUE')
                  AND orig.is_reversal = FALSE
                  AND NOT EXISTS (
                      SELECT 1
                      FROM l1_acct.inventory_cost_layer rev
                      WHERE rev.entity_id = orig.entity_id
                        AND rev.is_reversal = TRUE
                        AND rev.reversal_of_id = orig.layer_id
                  )
                ORDER BY orig.occurred_on ASC, orig.created_at_utc ASC, orig.layer_id ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, itemId)
                ps.setString(3, attributedPeriod.value)
                ps.executeQuery().use { rs ->
                    var seq = 0L
                    while (rs.next()) {
                        seq++
                        list.add(
                            InventoryMovementRow(
                                movementKind = InventoryMovementKind.valueOf(rs.getString("movement_kind")),
                                occurredOn = rs.getObject("occurred_on", LocalDate::class.java),
                                sequenceNo = seq,
                                lotId = rs.getString("lot_id"),
                                qty = rs.getLong("qty_minor"),
                                totalCostKrw = rs.getLong("total_cost_krw"),
                            ),
                        )
                    }
                }
            }
            val lots = mutableListOf<Pair<String, Long>>()
            conn.prepareStatement(
                """
                SELECT lot_id, txn_balance
                FROM public.balance_current
                WHERE entity_id = ? AND book_id = 'PHYSICAL' AND resource_class = 'INVENTORY_LOT'
                  AND item_id = ? AND account_or_bin_id = ? AND stock_status = 'AVAILABLE' AND txn_balance > 0
                ORDER BY lot_id ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, itemId)
                ps.setString(3, KoreanAccounts.PHYSICAL_WAREHOUSE_MAIN)
                ps.executeQuery().use { rs ->
                    while (rs.next()) lots.add(rs.getString(1) to rs.getLong(2))
                }
            }
            Triple(locked, list, lots)
        }

        val calc = InventoryCostingCalculator.computeMonthEndClose(
            method = lockedMethod,
            movements = movements,
            physicalCountedQty = physicalCountedQty,
        )

        val combinedLegs = mutableListOf<LedgerLegInput>()
        if (calc.cogsKrw > 0L) {
            combinedLegs.add(
                LedgerLegInput(
                    bookId = "STATUTORY",
                    compartmentId = "FINANCE",
                    accountOrBinId = KoreanAccounts.COGS,
                    amount = MinorAmount(calc.cogsKrw, "KRW", 0),
                ),
            )
            combinedLegs.add(
                LedgerLegInput(
                    bookId = "STATUTORY",
                    compartmentId = "FINANCE",
                    accountOrBinId = KoreanAccounts.INVENTORY,
                    amount = MinorAmount(-calc.cogsKrw, "KRW", 0),
                ),
            )
        }
        if (calc.shrinkageLossKrw > 0L) {
            combinedLegs.add(
                LedgerLegInput(
                    bookId = "STATUTORY",
                    compartmentId = "FINANCE",
                    accountOrBinId = KoreanAccounts.INVENTORY_SHRINKAGE_LOSS,
                    amount = MinorAmount(calc.shrinkageLossKrw, "KRW", 0),
                ),
            )
            combinedLegs.add(
                LedgerLegInput(
                    bookId = "STATUTORY",
                    compartmentId = "FINANCE",
                    accountOrBinId = KoreanAccounts.INVENTORY,
                    amount = MinorAmount(-calc.shrinkageLossKrw, "KRW", 0),
                ),
            )
        }
        if (calc.surplusGainKrw > 0L) {
            combinedLegs.add(
                LedgerLegInput(
                    bookId = "STATUTORY",
                    compartmentId = "FINANCE",
                    accountOrBinId = KoreanAccounts.INVENTORY,
                    amount = MinorAmount(calc.surplusGainKrw, "KRW", 0),
                ),
            )
            combinedLegs.add(
                LedgerLegInput(
                    bookId = "STATUTORY",
                    compartmentId = "FINANCE",
                    accountOrBinId = KoreanAccounts.INVENTORY_SURPLUS_GAIN,
                    amount = MinorAmount(-calc.surplusGainKrw, "KRW", 0),
                ),
            )
        }

        val deductedWhLots = mutableListOf<String>()
        if (calc.stockCountVarianceQty < 0L) {
            var remShrink = -calc.stockCountVarianceQty
            for ((lotId, availQty) in positiveWhLots) {
                if (remShrink <= 0L) break
                val take = minOf(remShrink, availQty)
                deductedWhLots.add(lotId)
                combinedLegs.add(
                    LedgerLegInput(
                        bookId = "PHYSICAL",
                        compartmentId = "PLANT",
                        resourceClass = "INVENTORY_LOT",
                        itemId = itemId,
                        lotId = lotId,
                        accountOrBinId = KoreanAccounts.PHYSICAL_WAREHOUSE_MAIN,
                        stockStatus = "AVAILABLE",
                        amount = MinorAmount(-take, unitCode, unitScale),
                        functionalAmount = -take,
                        allowNegativeBin = true,
                    ),
                )
                combinedLegs.add(
                    LedgerLegInput(
                        bookId = "PHYSICAL",
                        compartmentId = "PLANT",
                        resourceClass = "INVENTORY_LOT",
                        itemId = itemId,
                        lotId = lotId,
                        accountOrBinId = KoreanAccounts.PHYSICAL_STOCK_ADJ_BIN,
                        stockStatus = "SCRAPPED",
                        amount = MinorAmount(take, unitCode, unitScale),
                        functionalAmount = take,
                    ),
                )
                remShrink -= take
            }
            if (remShrink > 0L) {
                throw Layer0Error(
                    "ERR_UNRESOLVED_NEGATIVE_STOCK_BEFORE_CLOSE",
                    "Insufficient positive lot stock in WH_MAIN to deduct shrinkage for '$itemId' ($remShrink remaining)",
                )
            }
        } else if (calc.stockCountVarianceQty > 0L) {
            val surplusQty = calc.stockCountVarianceQty
            val surplusLot = "COUNT_SURPLUS_${attributedPeriod.value}"
            combinedLegs.add(
                LedgerLegInput(
                    bookId = "PHYSICAL",
                    compartmentId = "PLANT",
                    resourceClass = "INVENTORY_LOT",
                    itemId = itemId,
                    lotId = surplusLot,
                    accountOrBinId = KoreanAccounts.PHYSICAL_WAREHOUSE_MAIN,
                    stockStatus = "AVAILABLE",
                    amount = MinorAmount(surplusQty, unitCode, unitScale),
                    functionalAmount = surplusQty,
                ),
            )
            combinedLegs.add(
                LedgerLegInput(
                    bookId = "PHYSICAL",
                    compartmentId = "PLANT",
                    resourceClass = "INVENTORY_LOT",
                    itemId = itemId,
                    lotId = surplusLot,
                    accountOrBinId = KoreanAccounts.PHYSICAL_STOCK_ADJ_BIN,
                    stockStatus = "AVAILABLE",
                    amount = MinorAmount(-surplusQty, unitCode, unitScale),
                    functionalAmount = -surplusQty,
                    allowNegativeBin = true,
                ),
            )
        }

        val res = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_TX03A_COGS,
                recordType = "fin.tx03a_month_end_cogs_close",
                occurredOn = closingDate,
                attributedPeriod = attributedPeriod,
                bookId = "STATUTORY",
                compartmentId = "FINANCE",
                uiLaneLabel = "5C",
                payload = mapOf(
                    "item_id" to itemId,
                    "valuation_method" to calc.method.name,
                    "cogs_krw" to calc.cogsKrw,
                    "shrinkage_loss_krw" to calc.shrinkageLossKrw,
                    "surplus_gain_krw" to calc.surplusGainKrw,
                    "variance_qty" to calc.stockCountVarianceQty,
                    "final_ending_qty" to calc.finalEndingQty,
                    "final_ending_cost_krw" to calc.finalEndingCostKrw,
                ),
                legs = combinedLegs,
                nowUtc = nowUtc,
            ),
        ) { conn, eventId ->
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, entityId, "STATUTORY", attributedPeriod, actor, allowClosing = true)
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, entityId, "PHYSICAL", attributedPeriod, actor, allowClosing = true)

            val alreadyClosed = conn.prepareStatement(
                """
                SELECT 1
                FROM l1_acct.inventory_cost_layer orig
                WHERE orig.entity_id = ? AND orig.item_id = ? AND orig.attributed_period = ?
                  AND orig.movement_kind = 'CLOSING_SNAPSHOT'
                  AND orig.is_reversal = FALSE
                  AND NOT EXISTS (
                      SELECT 1
                      FROM l1_acct.inventory_cost_layer rev
                      WHERE rev.entity_id = orig.entity_id
                        AND rev.is_reversal = TRUE
                        AND rev.reversal_of_id = orig.layer_id
                  )
                LIMIT 1
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, itemId)
                ps.setString(3, attributedPeriod.value)
                ps.executeQuery().use { rs -> rs.next() }
            }
            if (alreadyClosed) {
                throw Layer0Error(
                    "ERR_TX03A_ALREADY_CLOSED_FOR_PERIOD",
                    "TX-03a close already executed for item '$itemId' in period '${attributedPeriod.value}'",
                )
            }

            val clearingNet = conn.prepareStatement(
                """
                SELECT COALESCE(SUM(txn_balance), 0)
                FROM public.balance_current
                WHERE entity_id = ? AND book_id = 'PHYSICAL' AND resource_class = 'INVENTORY_LOT'
                  AND item_id = ? AND account_or_bin_id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, itemId)
                ps.setString(3, KoreanAccounts.PHYSICAL_VIRTUAL_CLEARING_BIN)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            if (clearingNet != 0L) {
                throw Layer0Error(
                    "ERR_UNRESOLVED_NEGATIVE_STOCK_BEFORE_CLOSE",
                    "Item '$itemId' has unresolved balance $clearingNet in '${KoreanAccounts.PHYSICAL_VIRTUAL_CLEARING_BIN}'; clear before TX-03a close",
                )
            }

            for (lotId in deductedWhLots) {
                assertWarehouseBinNonNegative(conn, entityId, itemId, lotId, KoreanAccounts.PHYSICAL_WAREHOUSE_MAIN)
            }

            val actId = lookupAuthorityActId(conn, entityId, attributedPeriod, eventId)
            val unitEndCost = if (calc.finalEndingQty > 0L) calc.finalEndingCostKrw / calc.finalEndingQty else 0L
            insertCostLayer(
                conn = conn,
                entityId = entityId,
                period = attributedPeriod,
                fiscalYear = fiscalYear,
                itemId = itemId,
                lotId = "CLOSING_${attributedPeriod.value}",
                movementKind = "CLOSING_SNAPSHOT",
                occurredOn = closingDate,
                qty = calc.finalEndingQty,
                unitCode = unitCode,
                unitScale = unitScale,
                unitCostKrw = unitEndCost,
                totalCostKrw = calc.finalEndingCostKrw,
                eventId = eventId,
                authorityActId = actId,
            )
        }

        val evId = res.eventId!!
        return MonthEndCogsCloseResult(
            calculation = calc,
            statutoryEventId = evId,
            statutoryActId = res.t3ActId,
            physicalAdjustmentEventId = if (calc.stockCountVarianceQty != 0L) evId else null,
        )
    }

    private fun assertWarehouseBinNonNegative(
        conn: Connection,
        entityId: EntityId,
        itemId: String,
        lotId: String,
        warehouseBinId: String,
    ) {
        val postBal = conn.prepareStatement(
            """
            SELECT txn_balance, allow_negative_bin
            FROM public.balance_current
            WHERE entity_id = ? AND book_id = 'PHYSICAL' AND resource_class = 'INVENTORY_LOT'
              AND item_id = ? AND lot_id = ? AND account_or_bin_id = ? AND stock_status = 'AVAILABLE'
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, itemId)
            ps.setString(3, lotId)
            ps.setString(4, warehouseBinId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) -1L to false else rs.getLong(1) to rs.getBoolean(2)
            }
        }
        if (postBal.first < 0L || postBal.second) {
            throw Layer0Error(
                "ERR_NEGATIVE_BIN_FORBIDDEN",
                "Warehouse bin '$warehouseBinId' for ($itemId, $lotId) fell below zero (${postBal.first})",
            )
        }
    }

    private fun insertCostLayer(
        conn: Connection,
        entityId: EntityId,
        period: PeriodId,
        fiscalYear: Int,
        itemId: String,
        lotId: String,
        movementKind: String,
        occurredOn: LocalDate,
        qty: Long,
        unitCode: String,
        unitScale: Short,
        unitCostKrw: Long,
        totalCostKrw: Long,
        eventId: UUID,
        authorityActId: UUID,
    ) {
        conn.prepareStatement(
            """
            INSERT INTO l1_acct.inventory_cost_layer
                (layer_id, entity_id, attributed_period, fiscal_year, item_id, lot_id, movement_kind,
                 occurred_on, qty_minor, unit_code, unit_scale, unit_cost_krw, total_cost_krw, event_id, authority_act_id)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, UUID.randomUUID())
            ps.setString(2, entityId.value)
            ps.setString(3, period.value)
            ps.setShort(4, fiscalYear.toShort())
            ps.setString(5, itemId)
            ps.setString(6, lotId)
            ps.setString(7, movementKind)
            ps.setObject(8, occurredOn)
            ps.setLong(9, qty)
            ps.setString(10, unitCode)
            ps.setShort(11, unitScale)
            ps.setLong(12, unitCostKrw)
            ps.setLong(13, totalCostKrw)
            ps.setObject(14, eventId)
            ps.setObject(15, authorityActId)
            ps.executeUpdate()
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
