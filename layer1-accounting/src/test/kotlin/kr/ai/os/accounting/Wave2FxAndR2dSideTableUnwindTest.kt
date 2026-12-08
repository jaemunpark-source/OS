package kr.ai.os.accounting

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PiiVault
import kr.ai.os.core.ScaledDecimal
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Wave-2 Lane 4 Live PG18 Verification for Deliverable 6:
 * 1. Commercial-safe 4-source FX stack (`ECOS_731Y001`, `KOREAEXIM_3068846_AP01`, `UNIPASS_15101230_TRIF`,
 *    `IBK_15047817`), explicit `'SMBS'` rejection in Kotlin & SQL, strict UNI-PASS customs-only wall,
 *    and end-to-end `settleForeignReceivableOrPayable` calling `FxCalculator.computeRealizedFxGainLossKrw` (`B1`).
 * 2. Additive forward-only SQL migration (`SQLSTATE 23514` fix) upgrading legacy unsigned CHECK constraints
 *    and `fx_regulatory_report_pack` columns in place without table drops or historical mutations.
 * 3. `CascadeUnwindEngine` (`r2d`) immutable contra-reversals across ALL 3 Layer-1 side tables
 *    (`inventory_cost_layer`, `contractor_withholding_ledger`, `counterparty_contract_spend_log`),
 *    preserving `fn_forbid_mutation()` triggers, `₩0` net tie-outs, `v_withholding_monthly_summary`,
 *    and anti-join unreversed rolling 24h/30d spend guard (blocking aged-out unwind splitting bypasses).
 */
class Wave2FxAndR2dSideTableUnwindTest {
    private lateinit var adminSeedCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var coreService: KoreanAccountingCoreService
    private lateinit var fxService: FxAccountingService
    private lateinit var invService: InventoryCostingService
    private lateinit var whtService: WithholdingService
    private lateinit var unwindEngine: CascadeUnwindEngine

    private val entity = EntityId("ENT_W2_L1")
    private val periodNov = PeriodId("2026-11")
    private val baseNow: Instant = Instant.parse("2026-11-15T06:00:00Z")

    private val cfo = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:cfo_w2_l1",
        seatId = "SEAT_CFO",
        personTokenId = "pers_cfo_w2_l1",
        principalKeyId = "pkey_cfo_w2_l1",
        hw2faVerified = true,
    )
    private val finMgr = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:fin_w2_l1",
        seatId = "SEAT_FIN_MGR",
        personTokenId = "pers_fin_w2_l1",
        principalKeyId = "pkey_fin_w2_l1",
        hw2faVerified = true,
    )

    private lateinit var cfoAnchorActId: UUID

    @BeforeClass
    fun setUp() {
        adminSeedCfg = PgConfig()
        dbName = "os_w2_l1_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { it.execute("CREATE DATABASE $dbName") }
        }
        testCfg = adminSeedCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(testCfg, resetSchemas = true)
        DatabasePool.preProvisionPeriods(testCfg, listOf(periodNov, PeriodId("2026-12")))
        Layer1AccountingSchema.bootstrap(testCfg, resetLayer1 = true)
        Layer1AccountingSchema.bootstrap(testCfg, resetLayer1 = false)

        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "w2-l1-writer", maxPoolSize = 8)
        writeGate = WriteGate(writerPool)
        coreService = KoreanAccountingCoreService(writerPool, writeGate)
        fxService = FxAccountingService(writerPool, writeGate)
        invService = InventoryCostingService(writerPool, writeGate)
        whtService = WithholdingService(writerPool, writeGate)
        unwindEngine = CascadeUnwindEngine(writerPool, writeGate, coreService)

        seedEntityAndAuthority()
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::adminSeedCfg.isInitialized) {
            runCatching {
                DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                }
            }
        }
    }

    private fun seedEntityAndAuthority() {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING").use {
                it.setString(1, entity.value)
                it.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.finance.v1','vendor.kr_statutory.v1'],0)",
            ).use {
                it.setObject(1, UUID.randomUUID())
                it.setString(2, entity.value)
                it.executeUpdate()
            }
            for ((seat, code, person, pkey, hwk) in listOf(
                listOf("SEAT_CFO", "CFO", cfo.personTokenId!!, cfo.principalKeyId!!, "hwk_cfo_w2_l1"),
                listOf("SEAT_FIN_MGR", "FIN_MGR", finMgr.personTokenId!!, finMgr.principalKeyId!!, "hwk_fin_w2_l1"),
            )) {
                conn.prepareStatement(
                    "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',ARRAY['FINANCE','PLANT','FIRM_PUBLIC'],'ACTIVE',0)",
                ).use {
                    it.setObject(1, UUID.randomUUID())
                    it.setString(2, seat)
                    it.setString(3, entity.value)
                    it.setString(4, code)
                    it.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use {
                    it.setObject(1, UUID.randomUUID())
                    it.setString(2, entity.value)
                    it.setString(3, person)
                    it.setString(4, pkey)
                    it.setString(5, hwk)
                    it.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY',TIMESTAMPTZ '2025-01-01 00:00:00+00',0)",
                ).use {
                    it.setObject(1, UUID.randomUUID())
                    it.setString(2, "hold_$seat")
                    it.setString(3, entity.value)
                    it.setString(4, seat)
                    it.setString(5, person)
                    it.setString(6, pkey)
                    it.executeUpdate()
                }
                for (rt in listOf("fin.ap_foreign_invoice", "fin.ap_invoice", "fin.ap_voucher", "fin.ap_contractor_withholding")) {
                    conn.prepareStatement(
                        """
                        INSERT INTO public.b3a_authority_matrix
                            (row_id, entity_id, seat_id, pack_id, record_type, currency_code,
                             max_amount_minor, max_24h_amount_minor, valid_from_seq)
                        VALUES (?,?,?,?,?,'KRW',?,?,0)
                        """.trimIndent(),
                    ).use {
                        it.setObject(1, UUID.randomUUID())
                        it.setString(2, entity.value)
                        it.setString(3, seat)
                        it.setString(4, Layer1AccountingModule.PACK_ID_FINANCE)
                        it.setString(5, rt)
                        it.setLong(6, 50_000_000L)
                        it.setLong(7, 50_000_000L)
                        it.executeUpdate()
                    }
                }
            }
            val modules = listOf(
                Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                Layer1AccountingModule.MOD_TX02_VAT,
                Layer1AccountingModule.MOD_TX03A_COGS,
                Layer1AccountingModule.MOD_FN01_AP,
                Layer1AccountingModule.MOD_FN04_PAYOUT,
                Layer1AccountingModule.MOD_FN05_AR_CASH,
                Layer1AccountingModule.MOD_SL03_AR_SALES,
                Layer1AccountingModule.MOD_CS040_FX,
                Layer1AccountingModule.MOD_CS051_WHT,
            )
            for (mod in modules) {
                conn.prepareStatement(
                    """
                    INSERT INTO public.entitlement_module
                        (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                         activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                    VALUES (?,?,?,'vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)
                    """.trimIndent(),
                ).use {
                    it.setObject(1, UUID.randomUUID())
                    it.setString(2, entity.value)
                    it.setString(3, mod)
                    it.executeUpdate()
                }
            }
            conn.commit()
        }

        cfoAnchorActId = writeGate.submit(
            SubmitBundle(
                entityId = entity,
                actor = cfo,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "fin.policy_anchor",
                occurredOn = LocalDate.of(2026, 11, 1),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                uiLaneLabel = "5D",
                payload = mapOf("anchor" to "wave2_l1"),
                nowUtc = baseNow,
            ),
        ).t3ActId

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            Layer1PolicyStore.configureEntityParam(
                conn, entity, CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR,
                mapOf("amount_minor" to 20_000_000L), cfoAnchorActId, validFromSeq = 1L, unitCode = "KRW", unitScale = 0,
            )
            Layer1PolicyStore.configureEntityParam(
                conn, entity, CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR,
                mapOf("amount_minor" to 25_000_000L), cfoAnchorActId, validFromSeq = 1L, unitCode = "KRW", unitScale = 0,
            )
            Layer1PolicyStore.configureEntityParam(
                conn, entity, CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR,
                mapOf("amount_minor" to 100_000_000L), cfoAnchorActId, validFromSeq = 1L, unitCode = "KRW", unitScale = 0,
            )
            conn.commit()
        }
    }

    @Test
    fun `test01 commercial-safe 4-source FX stack rejects SMBS, isolates UNI-PASS to customs, and settles realized FX end-to-end`() {
        // 1. Explicitly reject banned SMBS rate source in Kotlin AND at PostgreSQL CHECK level.
        assertEquals(
            "ERR_FX_RATE_SOURCE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                fxService.recordOfficialFxRate(
                    OfficialFxRate(LocalDate.of(2026, 11, 10), "USD", ScaledDecimal(138_500L, 2)),
                    rateSource = "SMBS",
                )
            }.code,
        )
        DriverManager.getConnection(testCfg.jdbcUrl(), testCfg.superUser, testCfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            val exSmbs = assertFailsWith<SQLException> {
                adminConn.createStatement().use {
                    it.execute(
                        """
                        INSERT INTO l1_acct.official_fx_rate
                            (rate_date, currency_code, rate_source, rate_purpose, rate_basis_unit, rate_v, rate_scale, is_month_end_closing)
                        VALUES ('2026-11-10', 'USD', 'SMBS', 'SPOT_ACCOUNTING', 1, 138500, 2, FALSE)
                        """.trimIndent(),
                    )
                }
            }
            assertEquals("23514", exSmbs.sqlState, "SQL CHECK must reject banned SMBS rate_source")
            adminConn.rollback()

            // SQL CHECK also forbids UNIPASS_15101230_TRIF from SPOT_ACCOUNTING or MONTH_END_CLOSING!
            val exUnipassSpot = assertFailsWith<SQLException> {
                adminConn.createStatement().use {
                    it.execute(
                        """
                        INSERT INTO l1_acct.official_fx_rate
                            (rate_date, currency_code, rate_source, rate_purpose, rate_basis_unit, rate_v, rate_scale, is_month_end_closing)
                        VALUES ('2026-11-10', 'USD', 'UNIPASS_15101230_TRIF', 'SPOT_ACCOUNTING', 1, 139000, 2, FALSE)
                        """.trimIndent(),
                    )
                }
            }
            assertEquals("23514", exUnipassSpot.sqlState, "SQL CHECK chk_unipass_customs_only must block UNI-PASS spot usage")
            adminConn.rollback()
        }

        // 2. Kotlin guard blocks UNIPASS_15101230_TRIF for spot/closing accounting.
        assertEquals(
            "ERR_FX_RATE_PURPOSE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                OfficialFxRate(
                    rateDate = LocalDate.of(2026, 11, 10),
                    currencyCode = "USD",
                    rate = ScaledDecimal(139_000L, 2),
                    rateSource = OfficialFxRateSource.UNIPASS_15101230_TRIF,
                    ratePurpose = FxRatePurpose.SPOT_ACCOUNTING,
                )
            }.code,
        )

        // 3. Persist ALL 4 commercial-safe sources and verify strict purpose separation.
        fxService.recordOfficialFxRate(
            OfficialFxRate(
                rateDate = LocalDate.of(2026, 11, 10),
                currencyCode = "USD",
                rate = ScaledDecimal(138_500L, 2),
                rateSource = OfficialFxRateSource.ECOS_731Y001,
            ),
        )
        fxService.recordOfficialFxRate(
            OfficialFxRate(
                rateDate = LocalDate.of(2026, 11, 12),
                currencyCode = "USD",
                rate = ScaledDecimal(140_500L, 2),
                rateSource = OfficialFxRateSource.KOREAEXIM_3068846_AP01,
            ),
        )
        fxService.recordOfficialFxRate(
            OfficialFxRate(
                rateDate = LocalDate.of(2026, 11, 10),
                currencyCode = "USD",
                rate = ScaledDecimal(139_200L, 2),
                rateSource = OfficialFxRateSource.UNIPASS_15101230_TRIF,
            ),
        )
        fxService.recordOfficialFxRate(
            OfficialFxRate(
                rateDate = LocalDate.of(2026, 11, 30),
                currencyCode = "USD",
                rate = ScaledDecimal(141_000L, 2),
                isMonthEndClosing = true,
                rateSource = OfficialFxRateSource.IBK_15047817,
            ),
        )
        // Only UNIPASS exists for CHF — spot lookup MUST fail closed instead of leaking weekly customs rate into accounting!
        fxService.recordOfficialFxRate(
            OfficialFxRate(
                rateDate = LocalDate.of(2026, 11, 10),
                currencyCode = "CHF",
                rate = ScaledDecimal(156_000L, 2),
                rateSource = OfficialFxRateSource.UNIPASS_15101230_TRIF,
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            assertEquals(
                "ERR_FX_RATE_NOT_FOUND",
                assertFailsWith<Layer0Error> {
                    fxService.lookupOfficialFxRate(conn, LocalDate.of(2026, 11, 10), "CHF")
                }.code,
            )
            assertEquals(
                "ERR_FX_RATE_PURPOSE_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    fxService.lookupOfficialFxRate(
                        conn, LocalDate.of(2026, 11, 10), "USD",
                        preferredSource = OfficialFxRateSource.UNIPASS_15101230_TRIF,
                    )
                }.code,
            )
            val closing = fxService.lookupOfficialFxRate(conn, LocalDate.of(2026, 11, 30), "USD", closingOnly = true)
            assertEquals(OfficialFxRateSource.IBK_15047817, closing.rateSource)
        }

        // 4. Weekly customs / import-VAT valuation uses UNIPASS_15101230_TRIF (/1220000/retrieveTrifFxrtInfo/getRetrieveTrifFxrtInfo).
        val customsVal = fxService.computeCustomsImportVatValuationKrw(
            customsDeclarationDate = LocalDate.of(2026, 11, 10),
            cifForeignAmount = MinorAmount(1_000_000L, "USD", 2), // $10,000.00 @ 1,392.00 = 13,920,000 KRW
            customsDutyKrw = 1_080_000L,
        )
        assertEquals(15_000_000L, customsVal.customsTaxableBaseKrw)
        assertEquals(1_500_000L, customsVal.importVatKrw)
        assertEquals(OfficialFxRateSource.UNIPASS_15101230_TRIF, customsVal.unipassRateUsed.rateSource)
        assertEquals("/1220000/retrieveTrifFxrtInfo/getRetrieveTrifFxrtInfo", customsVal.apiPathReference)

        // 5. End-to-end realized FX settlement (B1 gap):
        //    (a) Export AR $10,000 booked @ ECOS 1,385.00 = ₩13,850,000, settled @ KoreaExim 1,405.00 = ₩14,050,000 -> +₩200,000 외환차익!
        val expAr = fxService.postExportZeroRatedSale(
            ExportZeroRatedSaleRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "BUYER_US_REALIZED",
                foreignAmount = MinorAmount(1_000_000L, "USD", 2),
                zeroRateDocRef = "EXP-W2-001",
                nowUtc = baseNow,
            ),
        )
        assertEquals(13_850_000L, expAr.krwFunctionalAmount)
        assertEquals(OfficialFxRateSource.ECOS_731Y001, expAr.officialRateUsed.rateSource)

        val arSettlement = fxService.settleForeignReceivableOrPayable(
            ForeignSettlementRequest(
                entityId = entity,
                actor = finMgr,
                settlementDate = LocalDate.of(2026, 11, 12),
                attributedPeriod = periodNov,
                counterpartyId = "BUYER_US_REALIZED",
                settledForeignAmount = MinorAmount(1_000_000L, "USD", 2),
                originalBookKrw = expAr.krwFunctionalAmount,
                isAssetReceivable = true,
                preferredRateSource = OfficialFxRateSource.KOREAEXIM_3068846_AP01,
                nowUtc = baseNow.plusSeconds(120),
            ),
        )
        assertEquals(14_050_000L, arSettlement.settledKrw)
        assertEquals(200_000L, arSettlement.realizedFxGainLossKrw)
        assertEquals(OfficialFxRateSource.KOREAEXIM_3068846_AP01, arSettlement.settlementRateUsed.rateSource)

        //    (b) Foreign AP $4,000 booked @ ECOS 1,385.00 = ₩5,540,000, settled @ KoreaExim 1,405.00 = ₩5,620,000 -> -₩80,000 외환차손!
        val apInv = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "VENDOR_US_REALIZED",
                foreignAmount = MinorAmount(400_000L, "USD", 2),
                nowUtc = baseNow.plusSeconds(180),
            ),
        )
        val apSettlement = fxService.settleForeignReceivableOrPayable(
            ForeignSettlementRequest(
                entityId = entity,
                actor = finMgr,
                settlementDate = LocalDate.of(2026, 11, 12),
                attributedPeriod = periodNov,
                counterpartyId = "VENDOR_US_REALIZED",
                settledForeignAmount = MinorAmount(400_000L, "USD", 2),
                originalBookKrw = apInv.krwFunctionalAmount,
                isAssetReceivable = false,
                nowUtc = baseNow.plusSeconds(240),
            ),
        )
        assertEquals(5_620_000L, apSettlement.settledKrw)
        assertEquals(-80_000L, apSettlement.realizedFxGainLossKrw)

        // Verify AR_TRADE & AP_TRADE carrying KRW for both counterparties netted cleanly to ₩0 and realized gain/loss posted!
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            fun netFunc(acct: String, party: String): Long = conn.prepareStatement(
                "SELECT COALESCE(SUM(functional_amount), 0) FROM public.ledger_leg WHERE entity_id = ? AND account_or_bin_id = ? AND party_id = ?",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setString(2, acct)
                ps.setString(3, party)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            assertEquals(0L, netFunc(KoreanAccounts.AR_TRADE, "BUYER_US_REALIZED"), "Settled AR carrying KRW must net to ₩0")
            assertEquals(0L, netFunc(KoreanAccounts.AP_TRADE, "VENDOR_US_REALIZED"), "Settled AP carrying KRW must net to ₩0")
            assertEquals(-200_000L, netFunc(KoreanAccounts.FX_GAIN_REALIZED, "BUYER_US_REALIZED"))
            assertEquals(80_000L, netFunc(KoreanAccounts.FX_LOSS_REALIZED, "VENDOR_US_REALIZED"))
        }
    }

    @Test(dependsOnMethods = ["test01 commercial-safe 4-source FX stack rejects SMBS, isolates UNI-PASS to customs, and settles realized FX end-to-end"])
    fun `test02 r2d CascadeUnwindEngine emits immutable contra-reversals across all 3 Layer-1 side tables with zero drift and preserved triggers`() {
        // 1. Seed 1 inventory receipt (l1_acct.inventory_cost_layer), 1 contractor withholding (l1_acct.contractor_withholding_ledger),
        //    and 1 foreign AP invoice (l1_acct.counterparty_contract_spend_log) inside period 2026-11.
        invService.lockFiscalYearValuationMethod(entity, 2026, InventoryValuationMethod.FIFO, cfoAnchorActId)
        val (invEventId, _) = invService.recordInventoryReceipt(
            req = PhysicalInventoryMovementRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 14),
                attributedPeriod = periodNov,
                itemId = "SKU-W2-UNWIND",
                lotId = "LOT-W2-01",
                qty = 50L,
                totalCostKrw = 500_000L,
                nowUtc = baseNow.plusSeconds(300),
            ),
            counterpartyId = "SUPPLIER_INV_W2",
        )

        val piiTok = writerPool.connection.use { conn ->
            conn.autoCommit = true
            PiiVault.upsertPersonPii(conn, entity, "FREELANCE_CONTRACTOR", "박프리", govIdNumber = "900101-1000011", phone = "010-1234-5678")
        }
        val whtRes = whtService.postContractorWithholding(
            ContractorWithholdingPostRequest(
                entityId = entity,
                actor = finMgr,
                paymentDate = LocalDate.of(2026, 11, 14),
                attributedPeriod = periodNov,
                contractorPartyId = "FREELANCER_W2_UNWIND",
                piiSubjectToken = piiTok,
                incomeKind = ContractorIncomeKind.BUSINESS_INCOME_3_3,
                grossAmountKrw = 1_000_000L,
                nowUtc = baseNow.plusSeconds(360),
            ),
        )

        val spendContract = "CTR-W2-SPLIT-UNWIND"
        val apSpendRes = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "SUPPLIER_SPLIT_W2",
                contractId = spendContract,
                foreignAmount = MinorAmount(1_000_000L, "USD", 2), // $10,000 @ 1,385 = 13,850,000 KRW (> half of 25M 24h cap!)
                nowUtc = baseNow.plusSeconds(420),
            ),
        )
        assertEquals(13_850_000L, apSpendRes.krwFunctionalAmount)
        assertTrue(apSpendRes.triggeredForeignExchangeActAlert, "USD 10,000 invoice must generate >$5,000 FX regulatory pack")
        assertTrue(apSpendRes.unsignedExportPack != null)
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val prePackStatus = conn.prepareStatement(
                "SELECT status FROM l1_acct.fx_regulatory_report_pack WHERE entity_id = ? AND linked_event_id = ?",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setObject(2, apSpendRes.eventId)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
            assertEquals("UNSIGNED_EXPORT_READY", prePackStatus)
        }

        // 2. Unwind all 3 root events via CascadeUnwindEngine!
        val invUnwind = unwindEngine.executePreVatCascadeUnwind(
            entityId = entity,
            rootEventId = invEventId,
            rootEventPeriod = periodNov,
            actor = cfo,
            unwindPeriod = periodNov,
            unwindReasonCode = "RECEIPT_DATA_ENTRY_ERROR",
            nowUtc = baseNow.plusSeconds(500),
        )
        assertEquals(1, invUnwind.reversedInventoryLayerIds.size, "Must emit 1 immutable inventory contra-reversal row")

        val whtUnwind = unwindEngine.executePreVatCascadeUnwind(
            entityId = entity,
            rootEventId = whtRes.eventId,
            rootEventPeriod = periodNov,
            actor = cfo,
            unwindPeriod = periodNov,
            unwindReasonCode = "WHT_DUPLICATE_ENTRY",
            nowUtc = baseNow.plusSeconds(520),
        )
        assertEquals(1, whtUnwind.reversedWithholdingIds.size, "Must emit 1 immutable withholding contra-reversal row")

        val spendUnwind = unwindEngine.executePreVatCascadeUnwind(
            entityId = entity,
            rootEventId = apSpendRes.eventId,
            rootEventPeriod = periodNov,
            actor = cfo,
            unwindPeriod = periodNov,
            unwindReasonCode = "AP_DUPLICATE_INVOICE",
            nowUtc = baseNow.plusSeconds(540),
        )
        assertEquals(1, spendUnwind.reversedSpendLogIds.size, "Must emit 1 immutable spend-log contra-reversal row")

        // 3. Prove ₩0 / 0-qty net tie-outs across all 3 side tables AND v_withholding_monthly_summary!
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT COUNT(*), SUM(qty_minor), SUM(total_cost_krw) FROM l1_acct.inventory_cost_layer WHERE entity_id = ? AND item_id = 'SKU-W2-UNWIND'",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(2, rs.getInt(1), "Original + contra-reversal rows must both remain immutable")
                    assertEquals(0L, rs.getLong(2), "Inventory layer net qty must be 0")
                    assertEquals(0L, rs.getLong(3), "Inventory layer net cost must be ₩0")
                }
            }

            conn.prepareStatement(
                """
                SELECT payout_count, total_gross_krw, total_national_tax_krw, total_local_tax_krw, total_net_payable_krw
                FROM l1_acct.v_withholding_monthly_summary
                WHERE entity_id = ? AND attributed_period = ? AND income_kind = 'BUSINESS_INCOME_3_3'
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setString(2, periodNov.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(0, rs.getInt("payout_count"), "Signed payout_count must net to 0")
                    assertEquals(0L, rs.getLong("total_gross_krw"))
                    assertEquals(0L, rs.getLong("total_national_tax_krw"))
                    assertEquals(0L, rs.getLong("total_local_tax_krw"))
                    assertEquals(0L, rs.getLong("total_net_payable_krw"))
                }
            }

            conn.prepareStatement(
                "SELECT COUNT(*), SUM(amount_minor) FROM l1_acct.counterparty_contract_spend_log WHERE entity_id = ? AND counterparty_id = 'SUPPLIER_SPLIT_W2' AND contract_id = ?",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setString(2, spendContract)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(2, rs.getInt(1))
                    assertEquals(0L, rs.getLong(2), "Spend log net amount must be ₩0")
                }
            }

            // m-01: Unwound >$5,000 foreign AP invoice must mark its un-exported FX regulatory report pack CANCELLED.
            val postPackStatus = conn.prepareStatement(
                "SELECT status FROM l1_acct.fx_regulatory_report_pack WHERE entity_id = ? AND linked_event_id = ?",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setObject(2, apSpendRes.eventId)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
            assertEquals("CANCELLED", postPackStatus, "m-01: unwound FX regulatory pack must transition to CANCELLED")
        }

        // 4. Prove re-posting the corrected $10,000 invoice succeeds cleanly (because ₩13.85M unwound to ₩0 inside 24h cap ₩25M)!
        val reposted = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "SUPPLIER_SPLIT_W2",
                contractId = spendContract,
                foreignAmount = MinorAmount(1_000_000L, "USD", 2),
                nowUtc = baseNow.plusSeconds(600),
            ),
        )
        assertEquals(13_850_000L, reposted.krwFunctionalAmount)

        // 4B. Regression test for aged-out unwind splitting bypass:
        // Post Invoice A (₩13.85M) at t=0h, unwind A at t=30h (after A ages out of the 24h window),
        // post live Invoice B (₩13.85M) at t=31h, then attempt split Invoice C (₩13.85M) at t=31h+5m.
        // Live unreversed 24h spend is ₩13.85M + ₩13.85M = ₩27.7M > ₩25M cap -> MUST HARD-BLOCK!
        val agedContract = "CTR-W2-AGED-BYPASS"
        val agedBaseUtc = baseNow.plus(Duration.ofDays(2))
        val agedInvA = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "SUPPLIER_AGED_BYPASS",
                contractId = agedContract,
                foreignAmount = MinorAmount(1_000_000L, "USD", 2),
                nowUtc = agedBaseUtc,
            ),
        )
        unwindEngine.executePreVatCascadeUnwind(
            entityId = entity,
            rootEventId = agedInvA.eventId,
            rootEventPeriod = periodNov,
            actor = cfo,
            unwindPeriod = periodNov,
            unwindReasonCode = "AGED_UNWIND_AFTER_30H",
            nowUtc = agedBaseUtc.plus(Duration.ofHours(30)),
        )
        fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "SUPPLIER_AGED_BYPASS",
                contractId = agedContract,
                foreignAmount = MinorAmount(1_000_000L, "USD", 2),
                nowUtc = agedBaseUtc.plus(Duration.ofHours(31)),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                fxService.postForeignApInvoice(
                    ForeignApInvoiceRequest(
                        entityId = entity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 11, 10),
                        attributedPeriod = periodNov,
                        counterpartyId = "SUPPLIER_AGED_BYPASS",
                        contractId = agedContract,
                        foreignAmount = MinorAmount(1_000_000L, "USD", 2),
                        nowUtc = agedBaseUtc.plus(Duration.ofHours(31)).plus(Duration.ofMinutes(5)),
                    ),
                )
            }.code,
            "Aged-out unwind contra-reversal MUST NEVER credit cap headroom to bypass 24h splitting guard",
        )

        // 5. Prove fn_forbid_mutation() immutability triggers remain intact on all 3 side tables!
        DriverManager.getConnection(testCfg.jdbcUrl(), testCfg.superUser, testCfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            for (dml in listOf(
                "DELETE FROM l1_acct.inventory_cost_layer WHERE entity_id = '${entity.value}'",
                "DELETE FROM l1_acct.contractor_withholding_ledger WHERE entity_id = '${entity.value}'",
                "DELETE FROM l1_acct.counterparty_contract_spend_log WHERE entity_id = '${entity.value}'",
            )) {
                assertFailsWith<SQLException>("fn_forbid_mutation must block: $dml") {
                    adminConn.createStatement().use { it.execute(dml) }
                }
                adminConn.rollback()
            }
        }
    }

    @Test
    fun `test03 forward-only SQL migration upgrades legacy unsigned CHECK tables in place without SQLSTATE 23514`() {
        val migDb = "os_w2_mig_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { it.execute("CREATE DATABASE $migDb") }
        }
        try {
            val migCfg = adminSeedCfg.copy(database = migDb)
            DatabasePool.bootstrapSchemaAndRoles(migCfg, resetSchemas = true)
            // Simulate legacy pre-Wave-2 l1_acct unsigned tables (gross_amount_krw > 0, amount_minor > 0, no CONTRA_REVERSAL).
            DriverManager.getConnection(migCfg.jdbcUrl(), migCfg.superUser, migCfg.superPassword).use { adminConn ->
                adminConn.autoCommit = false
                adminConn.createStatement().use { st ->
                    st.execute("CREATE SCHEMA IF NOT EXISTS l1_acct")
                    st.execute(
                        """
                        CREATE TABLE l1_acct.inventory_cost_layer (
                            layer_id UUID PRIMARY KEY, entity_id TEXT NOT NULL, attributed_period TEXT NOT NULL,
                            fiscal_year SMALLINT NOT NULL, item_id TEXT NOT NULL, lot_id TEXT NOT NULL,
                            movement_kind TEXT NOT NULL CHECK (movement_kind IN ('OPENING','RECEIPT','ISSUE','CLOSING_SNAPSHOT')),
                            occurred_on DATE NOT NULL, qty_minor BIGINT NOT NULL, unit_code TEXT NOT NULL DEFAULT 'EA',
                            unit_scale SMALLINT NOT NULL DEFAULT 0, unit_cost_krw BIGINT NOT NULL DEFAULT 0,
                            total_cost_krw BIGINT NOT NULL DEFAULT 0, event_id UUID NOT NULL,
                            authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
                            created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
                        );
                        CREATE TABLE l1_acct.contractor_withholding_ledger (
                            withholding_id UUID PRIMARY KEY, entity_id TEXT NOT NULL, attributed_period TEXT NOT NULL,
                            payment_date DATE NOT NULL, filing_due_date DATE NOT NULL, income_kind TEXT NOT NULL,
                            contractor_party_id TEXT NOT NULL, pii_subject_token TEXT NOT NULL,
                            gross_amount_krw BIGINT NOT NULL CHECK (gross_amount_krw > 0),
                            necessary_expense_krw BIGINT NOT NULL DEFAULT 0 CHECK (necessary_expense_krw >= 0),
                            taxable_base_krw BIGINT NOT NULL CHECK (taxable_base_krw >= 0),
                            national_tax_krw BIGINT NOT NULL CHECK (national_tax_krw >= 0 AND national_tax_krw % 10 = 0),
                            local_tax_krw BIGINT NOT NULL CHECK (local_tax_krw >= 0 AND local_tax_krw % 10 = 0),
                            net_payable_krw BIGINT NOT NULL CHECK (net_payable_krw >= 0),
                            small_amount_exempt BOOLEAN NOT NULL DEFAULT FALSE, exempt_reason TEXT,
                            event_id UUID NOT NULL, authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
                            created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
                        );
                        CREATE TABLE l1_acct.counterparty_contract_spend_log (
                            spend_id UUID PRIMARY KEY, entity_id TEXT NOT NULL, counterparty_id TEXT NOT NULL,
                            contract_id TEXT NOT NULL, record_type TEXT NOT NULL,
                            amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
                            currency_code TEXT NOT NULL DEFAULT 'KRW', unit_scale SMALLINT NOT NULL DEFAULT 0,
                            recorded_at_utc TIMESTAMPTZ NOT NULL, event_id UUID, staged_proposal_id UUID,
                            actor_seat_id TEXT, authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id)
                        );
                        CREATE TABLE l1_acct.fx_regulatory_report_pack (
                            pack_id UUID PRIMARY KEY, entity_id TEXT NOT NULL, event_id UUID NOT NULL,
                            counterparty_id TEXT NOT NULL, currency_code TEXT NOT NULL,
                            foreign_amount_minor BIGINT NOT NULL, foreign_unit_scale SMALLINT NOT NULL,
                            usd_equiv_cents BIGINT NOT NULL, krw_equiv_minor BIGINT NOT NULL,
                            smbs_rate_date DATE NOT NULL,
                            export_format TEXT NOT NULL DEFAULT 'UNSIGNED_FX_DECL_JSON_V1',
                            unsigned_payload_json JSONB NOT NULL,
                            payload_sha256 TEXT NOT NULL,
                            authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
                            created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
                        );
                        """.trimIndent(),
                    )
                }
                adminConn.commit()
            }

            // Run additive forward-only bootstrap (resetLayer1 = false) and verify contra-reversal columns + signed CHECKs work!
            DatabasePool.preProvisionPeriods(migCfg, listOf(periodNov))
            Layer1AccountingSchema.bootstrap(migCfg, resetLayer1 = false)

            val migEntity = EntityId("ENT_MIG")
            val actId = DatabasePool.createPool(migCfg, migCfg.writerRole, migCfg.writerPassword, "w2-mig-writer", maxPoolSize = 2).use { migPool ->
                migPool.connection.use { c ->
                    c.autoCommit = false
                    c.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default')").use { it.setString(1, migEntity.value); it.executeUpdate() }
                    c.prepareStatement("INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.finance.v1'],0)").use { it.setObject(1, UUID.randomUUID()); it.setString(2, migEntity.value); it.executeUpdate() }
                    c.prepareStatement("INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,'SEAT_CFO',?,'CFO','INDIVIDUAL_SEAT',ARRAY['FINANCE'],'ACTIVE',0)").use { it.setObject(1, UUID.randomUUID()); it.setString(2, migEntity.value); it.executeUpdate() }
                    c.prepareStatement("INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)").use { it.setObject(1, UUID.randomUUID()); it.setString(2, migEntity.value); it.setString(3, cfo.personTokenId!!); it.setString(4, cfo.principalKeyId!!); it.setString(5, "hwk_mig"); it.executeUpdate() }
                    c.prepareStatement("INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,'hold_mig',?,'SEAT_CFO',?,?,'PRIMARY',TIMESTAMPTZ '2025-01-01 00:00:00+00',0)").use { it.setObject(1, UUID.randomUUID()); it.setString(2, migEntity.value); it.setString(3, cfo.personTokenId!!); it.setString(4, cfo.principalKeyId!!); it.executeUpdate() }
                    c.prepareStatement("INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,'TX-01','vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)").use { it.setObject(1, UUID.randomUUID()); it.setString(2, migEntity.value); it.executeUpdate() }
                    c.commit()
                }
                WriteGate(migPool).submit(
                    SubmitBundle(
                        entityId = migEntity,
                        actor = cfo,
                        packId = Layer1AccountingModule.PACK_ID_FINANCE,
                        moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                        recordType = "fin.mig_anchor",
                        occurredOn = LocalDate.of(2026, 11, 10),
                        attributedPeriod = periodNov,
                        compartmentId = "FINANCE",
                        uiLaneLabel = "5D",
                        payload = mapOf("mig" to "sql_evolution_23514"),
                        nowUtc = baseNow,
                    ),
                ).t3ActId
            }

            DriverManager.getConnection(migCfg.jdbcUrl(), migCfg.superUser, migCfg.superPassword).use { adminConn ->
                adminConn.autoCommit = false
                adminConn.createStatement().use { st ->
                    val whtOrig = UUID.randomUUID()
                    val spOrig = UUID.randomUUID()
                    val invOrig = UUID.randomUUID()
                    st.execute(
                        """
                        INSERT INTO l1_acct.inventory_cost_layer
                            (layer_id, entity_id, attributed_period, fiscal_year, item_id, lot_id, movement_kind,
                             occurred_on, qty_minor, unit_cost_krw, total_cost_krw, event_id, authority_act_id)
                        VALUES ('$invOrig','ENT_MIG','2026-11',2026,'I1','L1','RECEIPT','2026-11-10',10,1000,10000,gen_random_uuid(),'$actId');
                        INSERT INTO l1_acct.inventory_cost_layer
                            (layer_id, entity_id, attributed_period, fiscal_year, item_id, lot_id, movement_kind,
                             occurred_on, qty_minor, unit_cost_krw, total_cost_krw, event_id, authority_act_id,
                             is_reversal, reversal_of_id, reversal_act_id)
                        VALUES (gen_random_uuid(),'ENT_MIG','2026-11',2026,'I1','L1','CONTRA_REVERSAL','2026-11-10',-10,1000,-10000,gen_random_uuid(),'$actId',TRUE,'$invOrig','$actId');

                        INSERT INTO l1_acct.contractor_withholding_ledger
                            (withholding_id, entity_id, attributed_period, payment_date, filing_due_date,
                             income_kind, contractor_party_id, pii_subject_token,
                             gross_amount_krw, necessary_expense_krw, taxable_base_krw,
                             national_tax_krw, local_tax_krw, net_payable_krw, event_id, authority_act_id)
                        VALUES ('$whtOrig','ENT_MIG','2026-11','2026-11-10','2026-12-10','BUSINESS_INCOME_3_3','C1','p1',
                                100000,0,100000,3000,300,96700,gen_random_uuid(),'$actId');
                        INSERT INTO l1_acct.contractor_withholding_ledger
                            (withholding_id, entity_id, attributed_period, payment_date, filing_due_date,
                             income_kind, contractor_party_id, pii_subject_token,
                             gross_amount_krw, necessary_expense_krw, taxable_base_krw,
                             national_tax_krw, local_tax_krw, net_payable_krw, event_id, authority_act_id,
                             is_reversal, reversal_of_id, reversal_act_id)
                        VALUES (gen_random_uuid(),'ENT_MIG','2026-11','2026-11-10','2026-12-10','BUSINESS_INCOME_3_3','C1','p1',
                                -100000,0,-100000,-3000,-300,-96700,gen_random_uuid(),'$actId',TRUE,'$whtOrig','$actId');

                        INSERT INTO l1_acct.counterparty_contract_spend_log
                            (spend_id, entity_id, counterparty_id, contract_id, record_type,
                             amount_minor, recorded_at_utc, authority_act_id)
                        VALUES ('$spOrig','ENT_MIG','V1','K1','fin.ap_invoice',500000,now(),'$actId');
                        INSERT INTO l1_acct.counterparty_contract_spend_log
                            (spend_id, entity_id, counterparty_id, contract_id, record_type,
                             amount_minor, recorded_at_utc, authority_act_id, is_reversal, reversal_of_id, reversal_act_id)
                        VALUES (gen_random_uuid(),'ENT_MIG','V1','K1','fin.ap_invoice.contra_reversal',-500000,now(),'$actId',TRUE,'$spOrig','$actId');

                        INSERT INTO l1_acct.fx_regulatory_report_pack
                            (pack_id, entity_id, event_id, counterparty_id, currency_code,
                             foreign_amount_minor, foreign_unit_scale, usd_equiv_cents, krw_equiv_minor,
                             official_rate_date, official_rate_source, unsigned_payload_json, payload_sha256, authority_act_id)
                        VALUES (gen_random_uuid(),'ENT_MIG',gen_random_uuid(),'V1','USD',
                                600000,2,600000,8400000,'2026-11-10','ECOS_731Y001','{}'::jsonb,'sha256:${"0".repeat(64)}','$actId');
                        """.trimIndent(),
                    )
                }
                adminConn.commit()
            }
        } finally {
            runCatching {
                DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $migDb WITH (FORCE)") }
                }
            }
        }
    }

    @Test(dependsOnMethods = ["test02 r2d CascadeUnwindEngine emits immutable contra-reversals across all 3 Layer-1 side tables with zero drift and preserved triggers"])
    fun `test04 B-03 month-end COGS excludes unwound receipts and shipments and allows re-close after CLOSING_SNAPSHOT unwind`() {
        val sku = "SKU-W2-COGS-UNWIND"

        // 1. Live Receipt 1: 10 units @ ₩1,000 = ₩10,000.
        invService.recordInventoryReceipt(
            req = PhysicalInventoryMovementRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov,
                itemId = sku,
                lotId = "LOT-COGS-LIVE",
                qty = 10L,
                totalCostKrw = 10_000L,
                nowUtc = baseNow.plus(Duration.ofDays(3)),
            ),
            counterpartyId = "SUPPLIER_COGS_LIVE",
        )

        // 2. Erroneous Receipt 2: 10 units @ ₩9,000 = ₩90,000 -> UNWOUND before month-end close!
        val (errReceiptEvId, _) = invService.recordInventoryReceipt(
            req = PhysicalInventoryMovementRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 17),
                attributedPeriod = periodNov,
                itemId = sku,
                lotId = "LOT-COGS-ERR",
                qty = 10L,
                totalCostKrw = 90_000L,
                nowUtc = baseNow.plus(Duration.ofDays(3)).plusSeconds(60),
            ),
            counterpartyId = "SUPPLIER_COGS_ERR",
        )
        val recUnwind = unwindEngine.executePreVatCascadeUnwind(
            entityId = entity,
            rootEventId = errReceiptEvId,
            rootEventPeriod = periodNov,
            actor = cfo,
            unwindPeriod = periodNov,
            unwindReasonCode = "B03_ERRONEOUS_RECEIPT_UNWIND",
            nowUtc = baseNow.plus(Duration.ofDays(3)).plusSeconds(120),
        )
        assertEquals(1, recUnwind.reversedInventoryLayerIds.size)

        // 3. Live Shipment 1: 4 units from LOT-COGS-LIVE; Erroneous Shipment 2: 3 units -> UNWOUND!
        invService.recordInventoryShipment(
            PhysicalInventoryMovementRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 18),
                attributedPeriod = periodNov,
                itemId = sku,
                lotId = "LOT-COGS-LIVE",
                qty = 4L,
                nowUtc = baseNow.plus(Duration.ofDays(3)).plusSeconds(180),
            ),
        )
        val errShipEvId = invService.recordInventoryShipment(
            PhysicalInventoryMovementRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 19),
                attributedPeriod = periodNov,
                itemId = sku,
                lotId = "LOT-COGS-LIVE",
                qty = 3L,
                nowUtc = baseNow.plus(Duration.ofDays(3)).plusSeconds(240),
            ),
        )
        val shipUnwind = unwindEngine.executePreVatCascadeUnwind(
            entityId = entity,
            rootEventId = errShipEvId,
            rootEventPeriod = periodNov,
            actor = cfo,
            unwindPeriod = periodNov,
            unwindReasonCode = "B03_ERRONEOUS_SHIPMENT_UNWIND",
            nowUtc = baseNow.plus(Duration.ofDays(3)).plusSeconds(300),
        )
        assertEquals(1, shipUnwind.reversedInventoryLayerIds.size)

        // 4. Month-end COGS close with physical count = 6 (10 live received - 4 live shipped):
        //    Unwound Receipt 2 (₩90,000) & unwound Shipment 2 (3 units) MUST be completely excluded ->
        //    COGS = ₩4,000, ending qty = 6, ending cost = ₩6,000, zero phantom shrinkage!
        val close1 = invService.runMonthEndCogsAndStockCountClose(
            entityId = entity,
            actor = cfo,
            itemId = sku,
            attributedPeriod = periodNov,
            closingDate = LocalDate.of(2026, 11, 30),
            physicalCountedQty = 6L,
            nowUtc = baseNow.plus(Duration.ofDays(4)),
        )
        assertEquals(4_000L, close1.calculation.cogsKrw, "B-03: unwound receipt/shipment must not misprice COGS")
        assertEquals(0L, close1.calculation.stockCountVarianceQty, "B-03: zero phantom shrinkage from unwound movements")
        assertEquals(0L, close1.calculation.shrinkageLossKrw)
        assertEquals(6L, close1.calculation.finalEndingQty)
        assertEquals(6_000L, close1.calculation.finalEndingCostKrw)

        // 5. While CLOSING_SNAPSHOT is active, a second close MUST still be rejected.
        assertEquals(
            "ERR_TX03A_ALREADY_CLOSED_FOR_PERIOD",
            assertFailsWith<Layer0Error> {
                invService.runMonthEndCogsAndStockCountClose(
                    entityId = entity,
                    actor = cfo,
                    itemId = sku,
                    attributedPeriod = periodNov,
                    closingDate = LocalDate.of(2026, 11, 30),
                    physicalCountedQty = 6L,
                    nowUtc = baseNow.plus(Duration.ofDays(4)).plusSeconds(30),
                )
            }.code,
        )

        // 6. Unwind the TX-03a CLOSING_SNAPSHOT event -> must cleanly allow re-closing the period!
        val closeUnwind = unwindEngine.executePreVatCascadeUnwind(
            entityId = entity,
            rootEventId = requireNotNull(close1.statutoryEventId),
            rootEventPeriod = periodNov,
            actor = cfo,
            unwindPeriod = periodNov,
            unwindReasonCode = "B03_RECOUNT_RECLOSE_PERIOD",
            nowUtc = baseNow.plus(Duration.ofDays(4)).plusSeconds(60),
        )
        assertEquals(1, closeUnwind.reversedInventoryLayerIds.size)

        // 7. Re-close the same period with updated physical count = 5 (1 unit shrinkage = ₩1,000).
        val close2 = invService.runMonthEndCogsAndStockCountClose(
            entityId = entity,
            actor = cfo,
            itemId = sku,
            attributedPeriod = periodNov,
            closingDate = LocalDate.of(2026, 11, 30),
            physicalCountedQty = 5L,
            nowUtc = baseNow.plus(Duration.ofDays(4)).plusSeconds(120),
        )
        assertEquals(4_000L, close2.calculation.cogsKrw)
        assertEquals(-1L, close2.calculation.stockCountVarianceQty)
        assertEquals(1_000L, close2.calculation.shrinkageLossKrw)
        assertEquals(5L, close2.calculation.finalEndingQty)
        assertEquals(5_000L, close2.calculation.finalEndingCostKrw)

        // 8. Verify physical warehouse main bin equals exact recounted 5 units and only 1 active CLOSING_SNAPSHOT exists.
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val whQty = conn.prepareStatement(
                """
                SELECT COALESCE(SUM(txn_balance), 0)
                FROM public.balance_current
                WHERE entity_id = ? AND book_id = 'PHYSICAL' AND resource_class = 'INVENTORY_LOT'
                  AND item_id = ? AND account_or_bin_id = ? AND stock_status = 'AVAILABLE'
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setString(2, sku)
                ps.setString(3, KoreanAccounts.PHYSICAL_WAREHOUSE_MAIN)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            assertEquals(5L, whQty, "Physical WH_MAIN balance after re-close must match recounted 5 units")

            val activeClosingCount = conn.prepareStatement(
                """
                SELECT COUNT(*)
                FROM l1_acct.inventory_cost_layer orig
                WHERE orig.entity_id = ? AND orig.item_id = ? AND orig.attributed_period = ?
                  AND orig.movement_kind = 'CLOSING_SNAPSHOT'
                  AND orig.is_reversal = FALSE
                  AND NOT EXISTS (
                      SELECT 1 FROM l1_acct.inventory_cost_layer rev
                      WHERE rev.entity_id = orig.entity_id
                        AND rev.is_reversal = TRUE
                        AND rev.reversal_of_id = orig.layer_id
                  )
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setString(2, sku)
                ps.setString(3, periodNov.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(1, activeClosingCount, "Exactly 1 unreversed CLOSING_SNAPSHOT must exist after re-close")
        }
    }

    @Test(dependsOnMethods = ["test04 B-03 month-end COGS excludes unwound receipts and shipments and allows re-close after CLOSING_SNAPSHOT unwind"])
    fun `test05 m-03 unlinked staged_proposal transitions to SUPERSEDED_INVALIDATED on cascade unwind`() {
        // 1. Post a clean foreign AP invoice and capture its root event_id + record_id.
        val rootAp = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "VENDOR_UNLINKED_PROP",
                contractId = "CTR-W2-UNLINKED-PROP",
                foreignAmount = MinorAmount(200_000L, "USD", 2), // $2,000
                nowUtc = baseNow.plus(Duration.ofDays(5)),
            ),
        )
        val rootRecordId = writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT record_id FROM public.event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setString(2, periodNov.value)
                ps.setObject(3, rootAp.eventId)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getObject(1) as UUID }
            }
        }

        // 2. Stage a downstream PENDING_APPROVAL proposal sharing record_id with linked_event_id = NULL.
        val stagedRes = writeGate.submit(
            SubmitBundle(
                entityId = entity,
                actor = finMgr,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_FN01_AP,
                recordType = "fin.ap_invoice",
                recordId = rootRecordId,
                occurredOn = LocalDate.of(2026, 11, 11),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                uiLaneLabel = "5C",
                stageAsProposal = true,
                payload = mapOf("kind" to "unlinked_downstream_amendment", "counterparty_id" to "VENDOR_UNLINKED_PROP"),
                nowUtc = baseNow.plus(Duration.ofDays(5)).plusSeconds(30),
            ),
        )
        val unlinkedProposalId = requireNotNull(stagedRes.stagedProposalId)

        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT status, linked_event_id FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setObject(2, unlinkedProposalId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("PENDING_APPROVAL", rs.getString("status"))
                    assertEquals(null, rs.getObject("linked_event_id"), "Proposal must be unlinked (linked_event_id IS NULL)")
                }
            }
        }

        // 3. Unwind root AP event -> CascadeUnwindEngine must call tx.invalidateProposalCas(pid) on the unlinked proposal.
        unwindEngine.executePreVatCascadeUnwind(
            entityId = entity,
            rootEventId = rootAp.eventId,
            rootEventPeriod = periodNov,
            actor = cfo,
            unwindPeriod = periodNov,
            unwindReasonCode = "M03_UNLINKED_PROPOSAL_INVALIDATION",
            nowUtc = baseNow.plus(Duration.ofDays(5)).plusSeconds(60),
        )

        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val postStatus = conn.prepareStatement(
                "SELECT status FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setObject(2, unlinkedProposalId)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
            assertEquals(
                "SUPERSEDED_INVALIDATED",
                postStatus,
                "m-03: unlinked open staged_proposal sharing unwound record_id must transition to SUPERSEDED_INVALIDATED via invalidateProposalCas",
            )
        }
    }
}
