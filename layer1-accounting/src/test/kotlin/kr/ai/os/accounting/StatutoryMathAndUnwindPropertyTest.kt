package kr.ai.os.accounting

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.ScaledDecimal
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.Test
import java.math.BigInteger
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.random.Random
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class StatutoryMathAndUnwindPropertyTest {
    @Test
    fun test01_seededWithholdingConservationTenWonTruncationMonotonicityAndCliffs() {
        val rng = Random(20261208L)
        val payDate = LocalDate.of(2026, 11, 15)

        val bizSmall = WithholdingCalculator.calculate(ContractorIncomeKind.BUSINESS_INCOME_3_3, 33_333L, payDate)
        assertTrue(bizSmall.smallAmountExempt)
        assertEquals(0L, bizSmall.totalWithholdingKrw)
        val bizTaxed = WithholdingCalculator.calculate(ContractorIncomeKind.BUSINESS_INCOME_3_3, 33_334L, payDate)
        assertFalse(bizTaxed.smallAmountExempt)
        assertEquals(1_000L, bizTaxed.nationalTaxKrw)
        assertEquals(100L, bizTaxed.localTaxKrw)

        val otherSmall = WithholdingCalculator.calculate(ContractorIncomeKind.OTHER_INCOME_8_8, 125_000L, payDate)
        assertTrue(otherSmall.smallAmountExempt)
        assertEquals(0L, otherSmall.totalWithholdingKrw)
        val otherTaxed = WithholdingCalculator.calculate(ContractorIncomeKind.OTHER_INCOME_8_8, 125_001L, payDate)
        assertFalse(otherTaxed.smallAmountExempt)
        assertTrue(otherTaxed.totalWithholdingKrw > 0L)

        for (kind in listOf(ContractorIncomeKind.BUSINESS_INCOME_3_3, ContractorIncomeKind.OTHER_INCOME_8_8)) {
            val samples = (0 until 500).map { rng.nextLong(1L, 500_000_000L) }.sorted()
            var prevWht = -1L
            for (gross in samples) {
                val res = WithholdingCalculator.calculate(kind, gross, payDate)
                val g = BigInteger.valueOf(gross)
                val (expectedNat, expectedLoc) = if (kind == ContractorIncomeKind.BUSINESS_INCOME_3_3) {
                    val rawNat = g.multiply(BigInteger.valueOf(300L)).divide(BigInteger.valueOf(10_000L)).longValueExact()
                    if (rawNat < 1_000L) 0L to 0L
                    else {
                        val nat = (rawNat / 10L) * 10L
                        val loc = ((nat / 10L) / 10L) * 10L
                        nat to loc
                    }
                } else {
                    val necExp = g.multiply(BigInteger.valueOf(6_000L)).divide(BigInteger.valueOf(10_000L)).longValueExact()
                    val base = gross - necExp
                    if (base <= 50_000L) 0L to 0L
                    else {
                        val rawNat = BigInteger.valueOf(base).multiply(BigInteger.valueOf(2_000L)).divide(BigInteger.valueOf(10_000L)).longValueExact()
                        val nat = (rawNat / 10L) * 10L
                        val loc = ((nat / 10L) / 10L) * 10L
                        nat to loc
                    }
                }
                assertEquals(expectedNat, res.nationalTaxKrw, "Independent WHT national oracle mismatch for $kind gross=$gross")
                assertEquals(expectedLoc, res.localTaxKrw, "Independent WHT local oracle mismatch for $kind gross=$gross")
                assertEquals(gross, res.netPayableKrw + res.totalWithholdingKrw, "WHT conservation failed for $kind gross=$gross")
                assertEquals(res.totalWithholdingKrw, res.nationalTaxKrw + res.localTaxKrw)
                assertEquals(0L, res.nationalTaxKrw % 10L)
                assertEquals(0L, res.localTaxKrw % 10L)
                assertTrue(res.totalWithholdingKrw in 0L until gross)
                assertTrue(res.totalWithholdingKrw >= prevWht, "WHT must be monotonic for $kind")
                prevWht = res.totalWithholdingKrw
            }
        }
    }

    @Test
    fun test02_seededFxSignParitySubCent5000UsdThresholdAndRealizedGainLossConservation() {
        val rng = Random(20261209L)
        val rateDate = LocalDate.of(2026, 11, 10)
        val usdRate = OfficialFxRate(rateDate, "USD", ScaledDecimal(140_000L, 2), basisUnit = 1)
        val jpyRate = OfficialFxRate(rateDate, "JPY", ScaledDecimal(92_500L, 2), basisUnit = 100)
        val eurRate = OfficialFxRate(rateDate, "EUR", ScaledDecimal(151_230L, 2), basisUnit = 1)

        assertFalse(FxCalculator.exceedsForeignExchangeActThresholdExact(MinorAmount(500_000L, "USD", 2), usdRate, usdRate))
        assertTrue(FxCalculator.exceedsForeignExchangeActThresholdExact(MinorAmount(500_001L, "USD", 2), usdRate, usdRate))

        // True sub-cent cross-currency test: EUR 462,872 cents @ 1512.30 / 1400.00 = $5,000.009468... (> $5,000.00)
        // vs EUR 462,871 cents @ 1512.30 / 1400.00 = $4,999.998666... (<= $5,000.00).
        assertFalse(FxCalculator.exceedsForeignExchangeActThresholdExact(MinorAmount(462_871L, "EUR", 2), eurRate, usdRate))
        assertTrue(FxCalculator.exceedsForeignExchangeActThresholdExact(MinorAmount(462_872L, "EUR", 2), eurRate, usdRate))

        fun refToKrwTruncZero(minor: Long, scale: Short, rate: OfficialFxRate): Long {
            val num = BigInteger.valueOf(minor).multiply(BigInteger.valueOf(rate.rate.v))
            val denom = BigInteger.TEN.pow(scale.toInt() + rate.rate.scale.toInt()).multiply(BigInteger.valueOf(rate.basisUnit.toLong()))
            return num.divide(denom).longValueExact()
        }

        val fxPairs = listOf(
            Triple("USD", 2.toShort(), usdRate),
            Triple("EUR", 2.toShort(), eurRate),
            Triple("JPY", 0.toShort(), jpyRate),
        )
        for (i in 0 until 500) {
            val (ccy, scale, rate) = fxPairs[rng.nextInt(fxPairs.size)]
            val minor = rng.nextLong(1L, 50_000_000L)
            val pos = FxCalculator.toKrw(MinorAmount(minor, ccy, scale), rate)
            val neg = FxCalculator.toKrw(MinorAmount(-minor, ccy, scale), rate)
            assertEquals(refToKrwTruncZero(minor, scale, rate), pos, "Independent FX BigInteger oracle mismatch #$i ($ccy basis=${rate.basisUnit})")
            assertEquals(-pos, neg, "FX sign-parity broken for $ccy minor=$minor")

            val settledRateVal = (rate.rate.v + rng.nextLong(-15_000L, 15_000L)).coerceAtLeast(10_000L)
            val settleRate = OfficialFxRate(rateDate.plusDays(1), ccy, ScaledDecimal(settledRateVal, 2), basisUnit = rate.basisUnit)
            val settledKrw = FxCalculator.toKrw(MinorAmount(minor, ccy, scale), settleRate)
            val arGainLoss = FxCalculator.computeRealizedFxGainLossKrw(MinorAmount(minor, ccy, scale), pos, settleRate, isAssetReceivable = true)
            val apGainLoss = FxCalculator.computeRealizedFxGainLossKrw(MinorAmount(minor, ccy, scale), pos, settleRate, isAssetReceivable = false)
            assertEquals(settledKrw - pos, arGainLoss, "AR realized FX conservation failed #$i")
            assertEquals(pos - settledKrw, apGainLoss, "AP realized FX conservation failed #$i")
            assertEquals(0L, arGainLoss + apGainLoss, "AR and AP realized FX gain/loss must be exact negatives")
        }
    }

    @Test
    fun test03_seededInventoryCogsConservationAcrossAllThreeStatutoryMethods() {
        val rng = Random(20261210L)
        val baseDate = LocalDate.of(2026, 11, 1)

        for (method in InventoryValuationMethod.entries) {
            for (trial in 0 until 200) {
                val movements = mutableListOf<InventoryMovementRow>()
                var availableQty = rng.nextLong(5L, 200L)
                val openUnitCost = rng.nextLong(500L, 50_000L)
                var seq = 1L
                movements.add(
                    InventoryMovementRow(
                        movementKind = InventoryMovementKind.OPENING,
                        occurredOn = baseDate,
                        sequenceNo = seq++,
                        lotId = "LOT_OPEN_$trial",
                        qty = availableQty,
                        totalCostKrw = availableQty * openUnitCost,
                    ),
                )
                val stepCount = rng.nextInt(3, 18)
                var currentDayOffset = 0L
                for (step in 1..stepCount) {
                    currentDayOffset = (currentDayOffset + rng.nextLong(0L, 3L)).coerceAtMost(28L)
                    val day = baseDate.plusDays(currentDayOffset)
                    if (availableQty == 0L || rng.nextBoolean()) {
                        val qty = rng.nextLong(1L, 150L)
                        val unitCost = rng.nextLong(500L, 80_000L)
                        val extraRounding = rng.nextLong(0L, 999L)
                        movements.add(
                            InventoryMovementRow(
                                movementKind = InventoryMovementKind.RECEIPT,
                                occurredOn = day,
                                sequenceNo = seq++,
                                lotId = "LOT_${trial}_$step",
                                qty = qty,
                                totalCostKrw = qty * unitCost + extraRounding,
                            ),
                        )
                        availableQty += qty
                    } else {
                        val qty = if (availableQty == 1L) 1L else rng.nextLong(1L, availableQty + 1L)
                        movements.add(
                            InventoryMovementRow(
                                movementKind = InventoryMovementKind.ISSUE,
                                occurredOn = day,
                                sequenceNo = seq++,
                                lotId = "ISSUE_${trial}_$step",
                                qty = qty,
                                totalCostKrw = 0L,
                            ),
                        )
                        availableQty -= qty
                    }
                }
                val countedQty = (availableQty + rng.nextLong(-3L, 4L)).coerceAtLeast(0L)
                val calc = InventoryCostingCalculator.computeMonthEndClose(method, movements, countedQty)

                val expOpeningQty = movements.filter { it.movementKind == InventoryMovementKind.OPENING }.sumOf { it.qty }
                val expOpeningCost = movements.filter { it.movementKind == InventoryMovementKind.OPENING }.sumOf { it.totalCostKrw }
                val expReceiptQty = movements.filter { it.movementKind == InventoryMovementKind.RECEIPT }.sumOf { it.qty }
                val expReceiptCost = movements.filter { it.movementKind == InventoryMovementKind.RECEIPT }.sumOf { it.totalCostKrw }
                val expIssuedQty = movements.filter { it.movementKind == InventoryMovementKind.ISSUE }.sumOf { it.qty }
                val expEndingQty = expOpeningQty + expReceiptQty - expIssuedQty

                assertEquals(expOpeningQty, calc.openingQty, "Opening qty mismatch ($method trial=$trial)")
                assertEquals(expOpeningCost, calc.openingCostKrw, "Opening cost mismatch ($method trial=$trial)")
                assertEquals(expReceiptQty, calc.totalReceiptQty, "Receipt qty mismatch ($method trial=$trial)")
                assertEquals(expReceiptCost, calc.totalReceiptCostKrw, "Receipt cost mismatch ($method trial=$trial)")
                assertEquals(expIssuedQty, calc.totalIssuedQty, "Issued qty mismatch ($method trial=$trial)")
                assertEquals(expEndingQty, calc.bookEndingQty, "Book ending qty mismatch ($method trial=$trial)")
                assertEquals(
                    expOpeningCost + expReceiptCost,
                    calc.cogsKrw + calc.bookEndingCostKrw,
                    "₩0 COGS+Ending conservation failed for $method trial=$trial",
                )
                assertEquals(
                    calc.bookEndingCostKrw - calc.shrinkageLossKrw + calc.surplusGainKrw,
                    calc.finalEndingCostKrw,
                    "Stock-count valuation conservation failed for $method trial=$trial",
                )
                assertTrue(calc.cogsKrw >= 0L && calc.bookEndingCostKrw >= 0L && calc.finalEndingCostKrw >= 0L)
                val totalAvailCost = expOpeningCost + expReceiptCost
                val totalAvailQty = expOpeningQty + expReceiptQty
                if (expIssuedQty > 0L && totalAvailCost > 0L) {
                    assertTrue(calc.cogsKrw > 0L, "Positive issue qty with positive cost must yield non-zero COGS ($method trial=$trial)")
                }
                if (expEndingQty == 0L) {
                    assertEquals(0L, calc.bookEndingCostKrw, "Zero ending qty must yield ₩0 ending cost ($method trial=$trial)")
                    assertEquals(totalAvailCost, calc.cogsKrw, "Full issue must allocate 100% of available cost to COGS ($method trial=$trial)")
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
                val (expectedCogs, expectedEndingCost) = when (method) {
                    InventoryValuationMethod.PERIODIC_WEIGHTED_AVG -> {
                        val cogs = if (expIssuedQty == 0L) {
                            0L
                        } else if (expIssuedQty == totalAvailQty) {
                            totalAvailCost
                        } else {
                            BigInteger.valueOf(totalAvailCost)
                                .multiply(BigInteger.valueOf(expIssuedQty))
                                .divide(BigInteger.valueOf(totalAvailQty))
                                .longValueExact()
                        }
                        cogs to (totalAvailCost - cogs)
                    }

                    InventoryValuationMethod.MOVING_AVG -> {
                        var runQty = BigInteger.ZERO
                        var runCost = BigInteger.ZERO
                        var cogs = BigInteger.ZERO
                        for (m in ordered) {
                            when (m.movementKind) {
                                InventoryMovementKind.OPENING, InventoryMovementKind.RECEIPT -> {
                                    runQty = runQty.add(BigInteger.valueOf(m.qty))
                                    runCost = runCost.add(BigInteger.valueOf(m.totalCostKrw))
                                }
                                InventoryMovementKind.ISSUE -> {
                                    val q = BigInteger.valueOf(m.qty)
                                    val issueCost = if (q == runQty) runCost else runCost.multiply(q).divide(runQty)
                                    cogs = cogs.add(issueCost)
                                    runQty = runQty.subtract(q)
                                    runCost = runCost.subtract(issueCost)
                                }
                            }
                        }
                        cogs.longValueExact() to runCost.longValueExact()
                    }

                    InventoryValuationMethod.FIFO -> {
                        val layers = ArrayDeque<Pair<BigInteger, BigInteger>>()
                        var cogs = BigInteger.ZERO
                        for (m in ordered) {
                            when (m.movementKind) {
                                InventoryMovementKind.OPENING, InventoryMovementKind.RECEIPT -> {
                                    layers.addLast(BigInteger.valueOf(m.qty) to BigInteger.valueOf(m.totalCostKrw))
                                }
                                InventoryMovementKind.ISSUE -> {
                                    var rem = BigInteger.valueOf(m.qty)
                                    while (rem > BigInteger.ZERO) {
                                        val (lq, lc) = layers.removeFirst()
                                        if (rem >= lq) {
                                            cogs = cogs.add(lc)
                                            rem = rem.subtract(lq)
                                        } else {
                                            val takeCost = lc.multiply(rem).divide(lq)
                                            cogs = cogs.add(takeCost)
                                            layers.addFirst(lq.subtract(rem) to lc.subtract(takeCost))
                                            rem = BigInteger.ZERO
                                        }
                                    }
                                }
                            }
                        }
                        val endCost = layers.fold(BigInteger.ZERO) { acc, (_, c) -> acc.add(c) }
                        cogs.longValueExact() to endCost.longValueExact()
                    }
                }
                assertEquals(
                    expectedCogs,
                    calc.cogsKrw,
                    "Independent BigInteger oracle COGS mismatch for $method trial=$trial",
                )
                assertEquals(
                    expectedEndingCost,
                    calc.bookEndingCostKrw,
                    "Independent BigInteger oracle ending cost mismatch for $method trial=$trial",
                )
            }
        }
    }

    @Test
    fun test04_seededLivePg18CascadeUnwindZeroWonConservationAndDoubleUnwindRefusal() {
        val baseCfg = PgConfig()
        val dbName = "os_prop_unwind_${UUID.randomUUID().toString().replace("-", "").take(16)}"
        var dbCreated = false
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        dbCreated = true
        val cfg = baseCfg.copy(database = dbName)
        var writerPool: HikariDataSource? = null
        try {
            val periodNov = PeriodId("2026-11")
            DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
            DatabasePool.preProvisionPeriods(cfg, listOf(periodNov, PeriodId("2026-12")))
            Layer1AccountingSchema.bootstrap(cfg, resetLayer1 = false)

            val pool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "prop-unwind-w", maxPoolSize = 4)
            writerPool = pool
            val writeGate = WriteGate(pool)
            val coreService = KoreanAccountingCoreService(pool, writeGate)
            val unwindEngine = CascadeUnwindEngine(pool, writeGate, coreService)
            val entity = EntityId("ENT_PROP_UNWIND")
            val cfo = ActorRef(ActorKind.HUMAN, "human:prop_cfo", "SEAT_CFO", "pers_prop_cfo", "pkey_prop_cfo", hw2faVerified = true)
            val finMgr = ActorRef(ActorKind.HUMAN, "human:prop_fin", "SEAT_FIN_MGR", "pers_prop_fin", "pkey_prop_fin")

            writeGate.withEntityChainTx(entity) { }
            pool.connection.use { conn ->
                conn.autoCommit = false
                conn.prepareStatement("INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.kr_statutory.v1','vendor.finance.v1'],0)").use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
                }
                for ((sid, code, tok, pk) in listOf(
                    listOf("SEAT_CFO", "CFO", cfo.personTokenId!!, cfo.principalKeyId!!),
                    listOf("SEAT_FIN_MGR", "FIN_MGR", finMgr.personTokenId!!, finMgr.principalKeyId!!),
                )) {
                    conn.prepareStatement("INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',ARRAY['FINANCE','PLANT'],'ACTIVE',0)").use { ps ->
                        ps.setObject(1, UUID.randomUUID()); ps.setString(2, sid); ps.setString(3, entity.value); ps.setString(4, code); ps.executeUpdate()
                    }
                    conn.prepareStatement("INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,?,?,?,0)").use { ps ->
                        ps.setObject(1, UUID.randomUUID()); ps.setString(2, "hold_$sid"); ps.setString(3, entity.value); ps.setString(4, sid); ps.setString(5, tok); ps.setString(6, pk); ps.executeUpdate()
                    }
                    conn.prepareStatement("INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)").use { ps ->
                        ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.setString(3, tok); ps.setString(4, pk); ps.setString(5, "hw_$tok"); ps.executeUpdate()
                    }
                    conn.prepareStatement("INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, currency_code, max_amount_minor, max_24h_amount_minor, valid_from_seq) VALUES (?,?,?,?,'fin.ap_voucher','KRW',50000000,500000000,0)").use { ps ->
                        ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.setString(3, sid); ps.setString(4, Layer1AccountingModule.PACK_ID_FINANCE); ps.executeUpdate()
                    }
                }
                for (mod in listOf(Layer1AccountingModule.MOD_TX01_GL_CLOSE, Layer1AccountingModule.MOD_FN01_AP)) {
                    conn.prepareStatement("INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,?,'vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)").use { ps ->
                        ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.setString(3, mod); ps.executeUpdate()
                    }
                }
                conn.commit()
            }

            val anchorAct = writeGate.submit(
                SubmitBundle(
                    entityId = entity,
                    actor = cfo,
                    packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                    moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                    recordType = "sys.d3_policy_bootstrap",
                    occurredOn = LocalDate.of(2026, 11, 1),
                    attributedPeriod = periodNov,
                    compartmentId = "FINANCE",
                    uiLaneLabel = "5D",
                    payload = mapOf("init" to "prop_unwind"),
                    nowUtc = Instant.parse("2026-11-01T00:00:00Z"),
                ),
            ).t3ActId
            pool.connection.use { conn ->
                conn.autoCommit = false
                Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.AP_PRICE_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100L), anchorAct, 1L)
                Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.AP_QTY_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100L), anchorAct, 1L)
                Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR, mapOf("amount_minor" to 50_000_000L), anchorAct, 1L, "KRW", 0)
                Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR, mapOf("amount_minor" to 500_000_000L), anchorAct, 1L, "KRW", 0)
                Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR, mapOf("amount_minor" to 1_000_000_000L), anchorAct, 1L, "KRW", 0)
                conn.commit()
            }

            val rng = Random(20261214L)
            var now = Instant.parse("2026-11-05T01:00:00Z")
            val posted = mutableListOf<Triple<UUID, Long, Boolean>>()
            var expectedRemainingPayable = 0L

            for (i in 1..15) {
                val supply = rng.nextLong(100_000L, 5_000_000L)
                val ap = coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = entity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 11, 5),
                        attributedPeriod = periodNov,
                        counterpartyId = "V_PROP_${i % 4}",
                        contractId = "CTR_PROP_$i",
                        supplyAmountKrw = supply,
                        expenseAccountId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE,
                        threeWayMatch = ThreeWayMatchInput(supply, 1L, 1L, supply, 1L),
                        nowUtc = now,
                    ),
                )
                now = now.plusSeconds(10)
                val willUnwind = (i % 2 == 1)
                posted.add(Triple(ap.eventId, ap.totalPayableKrw, willUnwind))
                if (!willUnwind) expectedRemainingPayable += ap.totalPayableKrw
            }

            for ((eventId, _, willUnwind) in posted) {
                if (!willUnwind) continue
                unwindEngine.executePreVatCascadeUnwind(
                    entityId = entity,
                    rootEventId = eventId,
                    rootEventPeriod = periodNov,
                    actor = cfo,
                    unwindPeriod = periodNov,
                    unwindReasonCode = "PROP_UNWIND_CONSERVATION",
                    nowUtc = now,
                )
                now = now.plusSeconds(10)
                val dupErr = assertFailsWith<Layer0Error>("Double unwind of $eventId must fail closed") {
                    unwindEngine.executePreVatCascadeUnwind(
                        entityId = entity,
                        rootEventId = eventId,
                        rootEventPeriod = periodNov,
                        actor = cfo,
                        unwindPeriod = periodNov,
                        unwindReasonCode = "PROP_DOUBLE_UNWIND",
                        nowUtc = now,
                    )
                }
                assertEquals("ERR_EVENT_ALREADY_UNWOUND", dupErr.code)
                now = now.plusSeconds(10)
            }

            pool.connection.use { conn ->
                val tbSum = conn.prepareStatement(
                    "SELECT COALESCE(SUM(functional_amount), 0) FROM public.ledger_leg WHERE entity_id = ? AND resource_class = 'CURRENCY'",
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                assertEquals(0L, tbSum, "Total statutory trial balance across posted + unwound vouchers must equal ₩0")

                val netApBalance = conn.prepareStatement(
                    "SELECT COALESCE(SUM(functional_amount), 0) FROM public.ledger_leg WHERE entity_id = ? AND account_or_bin_id = ?",
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.setString(2, KoreanAccounts.AP_TRADE)
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                assertEquals(-expectedRemainingPayable, netApBalance, "Net AP liability must equal exact sum of non-unwound vouchers")

                val netSpendLog = conn.prepareStatement(
                    "SELECT COALESCE(SUM(amount_minor), 0) FROM l1_acct.counterparty_contract_spend_log WHERE entity_id = ?",
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                assertEquals(expectedRemainingPayable, netSpendLog, "Net spend side-table after r2d unwind must equal exact non-unwound payables")
            }
        } finally {
            writerPool?.close()
            if (dbCreated) {
                try {
                    DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                        conn.autoCommit = true
                        conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                    }
                } catch (ex: SQLException) {
                    System.err.println("Property unwind teardown warning for $dbName: ${ex.message}")
                }
            }
        }
    }
}
