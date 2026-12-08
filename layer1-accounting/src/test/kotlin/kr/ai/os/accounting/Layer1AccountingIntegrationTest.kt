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
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.ZonedDateTime
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class Layer1AccountingIntegrationTest {
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var readerPool: HikariDataSource
    private lateinit var writeGate: WriteGate

    private lateinit var coreService: KoreanAccountingCoreService
    private lateinit var withholdingService: WithholdingService
    private lateinit var fxService: FxAccountingService
    private lateinit var inventoryService: InventoryCostingService
    private lateinit var outboxGateway: AspOutboxWorkerGateway
    private lateinit var unwindEngine: CascadeUnwindEngine

    private val mainEntity = EntityId("ENT_L1_MAIN")
    private val unconfigEntity = EntityId("ENT_L1_UNCONFIG")

    private val periodSep = PeriodId("2026-09")
    private val periodOct = PeriodId("2026-10")
    private val periodNov = PeriodId("2026-11")
    private val periodDec = PeriodId("2026-12")
    private val periodJan27 = PeriodId("2027-01")

    private val apStaff = ActorRef(ActorKind.HUMAN, "human:ap_staff_1", "SEAT_AP_STAFF", "pers_ap_staff_1", "pkey_ap_staff_1")
    private val finMgr = ActorRef(ActorKind.HUMAN, "human:fin_mgr_1", "SEAT_FIN_MGR", "pers_fin_mgr_1", "pkey_fin_mgr_1")
    private val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_1", "SEAT_CFO", "pers_cfo_1", "pkey_cfo_1", hw2faVerified = true)
    private val treasury = ActorRef(ActorKind.HUMAN, "human:treasury_1", "SEAT_TREASURY", "pers_treasury_1", "pkey_treasury_1", hw2faVerified = true)
    private val aiAgent = ActorRef(ActorKind.AGENT, "agent:fin_01", agentId = "AGENT_FIN_01", sponsorSeatId = "SEAT_FIN_MGR")

    private lateinit var cfoPolicyActId: UUID
    private var monotonicBaseUtc: Instant = Instant.parse("2026-12-02T01:00:00Z")

    @BeforeClass
    fun setUp() {
        cfg = PgConfig()
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = true)
        DatabasePool.preProvisionPeriods(
            cfg,
            (1..12).map { PeriodId(String.format("2026-%02d", it)) } +
                PeriodId("2026-12-ADJ1") +
                PeriodId("2027-01"),
        )
        // Verify additive DDL applies cleanly on reset AND is 100% idempotent on replay.
        Layer1AccountingSchema.bootstrap(cfg, resetLayer1 = true)
        Layer1AccountingSchema.bootstrap(cfg, resetLayer1 = false)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "l1-acct-writer", maxPoolSize = 20)
        readerPool = DatabasePool.createPool(cfg, cfg.readerRole, cfg.readerPassword, "l1-acct-reader", maxPoolSize = 4, autoCommit = true)
        writeGate = WriteGate(writerPool)

        coreService = KoreanAccountingCoreService(writerPool, writeGate)
        withholdingService = WithholdingService(writerPool, writeGate)
        fxService = FxAccountingService(writerPool, writeGate)
        inventoryService = InventoryCostingService(writerPool, writeGate)
        outboxGateway = AspOutboxWorkerGateway(writerPool, writeGate)
        unwindEngine = CascadeUnwindEngine(writerPool, writeGate, coreService)

        seedTenant(mainEntity)
        seedTenant(unconfigEntity)

        // Commit one CFO 5D policy approval act used to authorize entity commercial parameter setup.
        val policyBoot = writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = cfo,
                packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "sys.d3_policy_bootstrap",
                occurredOn = LocalDate.of(2026, 10, 1),
                attributedPeriod = periodOct,
                compartmentId = "FINANCE",
                uiLaneLabel = "5D",
                payload = mapOf("policy_init" to "CFO_5D_COMMERCIAL_SETUP"),
            ),
        )
        cfoPolicyActId = policyBoot.t3ActId
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::readerPool.isInitialized) readerPool.close()
        if (::writerPool.isInitialized) writerPool.close()
    }

    private fun seedTenant(entityId: EntityId) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.kr_statutory.v1','vendor.finance.v1'],0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            val seats = listOf(
                Triple("SEAT_AP_STAFF", "AP_STAFF", arrayOf("FINANCE", "PLANT")),
                Triple("SEAT_FIN_MGR", "FIN_MGR", arrayOf("FINANCE", "PLANT", "PRIVACY")),
                Triple("SEAT_CFO", "CFO", arrayOf("FINANCE", "PLANT", "PRIVACY", "GOV")),
                Triple("SEAT_TREASURY", "TREASURY", arrayOf("FINANCE")),
            )
            for ((sid, code, comps) in seats) {
                conn.prepareStatement(
                    "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, sid)
                    ps.setString(3, entityId.value)
                    ps.setString(4, code)
                    ps.setArray(5, conn.createArrayOf("text", comps))
                    ps.executeUpdate()
                }
            }
            val holdings = listOf(
                Triple("SEAT_AP_STAFF", "pers_ap_staff_1", "pkey_ap_staff_1"),
                Triple("SEAT_FIN_MGR", "pers_fin_mgr_1", "pkey_fin_mgr_1"),
                Triple("SEAT_CFO", "pers_cfo_1", "pkey_cfo_1"),
                Triple("SEAT_TREASURY", "pers_treasury_1", "pkey_treasury_1"),
            )
            for ((sid, ptok, pkey) in holdings) {
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,?,?,?,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, "hold_${entityId.value}_$sid")
                    ps.setString(3, entityId.value)
                    ps.setString(4, sid)
                    ps.setString(5, ptok)
                    ps.setString(6, pkey)
                    ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                "INSERT INTO t1_agent_identity (row_id, agent_id, entity_id, module_id, sponsor_seat_id, max_auto_commit, status, valid_from_seq) VALUES (?,'AGENT_FIN_01',?,'FN-01','SEAT_FIN_MGR',FALSE,'ACTIVE',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            val apRecordTypes = listOf(
                "fin.ap_voucher",
                "fin.ap_wolhap_consolidated",
                "fin.ap_contractor_withholding",
                "fin.ap_foreign_invoice",
            )
            for (rt in apRecordTypes) {
                conn.prepareStatement(
                    """
                    INSERT INTO b3a_authority_matrix
                        (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq)
                    VALUES (?,?,'SEAT_FIN_MGR','vendor.finance.v1',?,10000000,15000000,'KRW',0,0),
                           (?,?,'SEAT_CFO','vendor.finance.v1',?,500000000,1000000000,'KRW',0,0)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, rt)
                    ps.setObject(4, UUID.randomUUID())
                    ps.setString(5, entityId.value)
                    ps.setString(6, rt)
                    ps.executeUpdate()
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
                    INSERT INTO entitlement_module
                        (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                         activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                    VALUES (?,?,?,'vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, mod)
                    ps.executeUpdate()
                }
            }
            conn.commit()
        }
    }

    @Test
    fun test01D3StatutoryConstantsNullCommercialDefaultsRoleWallsAndHolidayCalendar() {
        // Core 41-table footprint in public/t3/pii_vault must stay untouched after additive l1_acct migration.
        val coreCounts = DatabasePool.countBaseTables(writerPool)
        assertEquals(2, coreCounts["t3"])
        assertEquals(6, coreCounts["pii_vault"])
        assertEquals(33, coreCounts["public"])
        assertEquals(41, coreCounts.values.sum())

        // Verify l0_pack_reader read-only wall on l1_acct schema.
        readerPool.connection.use { conn ->
            conn.prepareStatement("SELECT COUNT(*) FROM l1_acct.l1_parameter_catalog").use { ps ->
                ps.executeQuery().use { rs -> assertTrue(rs.next() && rs.getInt(1) >= 26) }
            }
            val exDel = assertFailsWith<SQLException> {
                conn.createStatement().use { it.execute("DELETE FROM l1_acct.l1_parameter_catalog") }
            }
            assertEquals("42501", exDel.sqlState)
            val exSecret = assertFailsWith<SQLException> {
                conn.createStatement().use { it.execute("SELECT * FROM l1_acct.entity_commercial_param LIMIT 1") }
            }
            assertEquals("42501", exSecret.sqlState)
        }

        // D3: Shipped Layer-1 commercial schema has 100% NULL defaults.
        Layer1PolicyStore.assertNoLayer1CommercialDefaults(Layer1PolicyStore.SHIPPED_COMMERCIAL_SCHEMA)
        assertTrue(Layer1PolicyStore.SHIPPED_COMMERCIAL_SCHEMA.all { it.defaultValue == null })

        // Hostile D3: non-null Layer-1 commercial default rejected in Kotlin AND SQL CHECK constraint.
        assertEquals(
            "ERR_L1_COMMERCIAL_DEFAULT_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                Layer1PolicyStore.assertNoLayer1CommercialDefaults(
                    listOf(
                        Layer1ParameterDefinition("bad_tol", "FN-01", "COMMERCIAL", "BPS_INT", null, 200),
                    ),
                )
            }.code,
        )
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            val ex = assertFailsWith<SQLException> {
                adminConn.createStatement().use {
                    it.execute(
                        """
                        INSERT INTO l1_acct.l1_parameter_catalog
                            (param_key, module_id, param_class, value_type, statute_ref, default_value_json, description_ko)
                        VALUES ('hostile_commercial_default','FN-01','COMMERCIAL','BPS_INT',NULL,'{"bps":200}'::jsonb,'illegal default')
                        """.trimIndent(),
                    )
                }
            }
            assertEquals("23514", ex.sqlState)
            adminConn.rollback()
        }

        // Verify ALL commercial rows in l1_parameter_catalog are NULL while statutory rows are populated.
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val nonNullCommercial = conn.prepareStatement(
                "SELECT COUNT(*) FROM l1_acct.l1_parameter_catalog WHERE param_class = 'COMMERCIAL' AND default_value_json IS NOT NULL",
            ).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) } }
            assertEquals(0, nonNullCommercial)

            val statCount = conn.prepareStatement(
                "SELECT COUNT(*) FROM l1_acct.l1_parameter_catalog WHERE param_class = 'STATUTORY' AND default_value_json IS NOT NULL",
            ).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) } }
            assertTrue(statCount >= 16)

            // Unconfigured entity fails closed with ERR_POLICY_UNCONFIGURED before CFO setup.
            assertEquals(
                "ERR_POLICY_UNCONFIGURED",
                assertFailsWith<Layer0Error> {
                    Layer1PolicyStore.assertModuleReadyForLiveActivation(conn, unconfigEntity, Layer1AccountingModule.MOD_FN01_AP)
                }.code,
            )
            assertEquals(
                "ERR_POLICY_UNCONFIGURED",
                assertFailsWith<Layer0Error> {
                    coreService.verifyThreeWayMatch(conn, unconfigEntity, ThreeWayMatchInput(10_000L, 10L, 10L, 10_000L, 10L))
                }.code,
            )
        }

        // Configure ENT_L1_MAIN commercial parameters via CFO 5D act.
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            Layer1PolicyStore.configureEntityParam(conn, mainEntity, CommercialParamKey.AP_PRICE_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100), cfoPolicyActId, 1L)
            Layer1PolicyStore.configureEntityParam(conn, mainEntity, CommercialParamKey.AP_QTY_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 50), cfoPolicyActId, 1L)
            Layer1PolicyStore.configureEntityParam(conn, mainEntity, CommercialParamKey.DEFAULT_PAYMENT_TERMS_DAYS, mapOf("days" to 30), cfoPolicyActId, 1L)
            Layer1PolicyStore.configureEntityParam(conn, mainEntity, CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR, mapOf("amount_minor" to 10_000_000L), cfoPolicyActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, mainEntity, CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR, mapOf("amount_minor" to 15_000_000L), cfoPolicyActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, mainEntity, CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR, mapOf("amount_minor" to 25_000_000L), cfoPolicyActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, mainEntity, CommercialParamKey.AR_CREDIT_LIMIT_MINOR, mapOf("amount_minor" to 200_000_000L), cfoPolicyActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, mainEntity, CommercialParamKey.SALES_MARGIN_FLOOR_BPS, mapOf("bps" to 1200), cfoPolicyActId, 1L)
            conn.commit()

            Layer1PolicyStore.assertModuleReadyForLiveActivation(conn, mainEntity, Layer1AccountingModule.MOD_FN01_AP)
            Layer1PolicyStore.assertModuleReadyForLiveActivation(conn, mainEntity, Layer1AccountingModule.MOD_FN05_AR_CASH)
            Layer1PolicyStore.assertModuleReadyForLiveActivation(conn, mainEntity, Layer1AccountingModule.MOD_SL03_AR_SALES)

            // Verify fn_t1_temporal_guard blocks in-place mutation of entity_commercial_param.
            conn.autoCommit = false
            val exMut = assertFailsWith<SQLException> {
                conn.createStatement().use {
                    it.execute("UPDATE l1_acct.entity_commercial_param SET value_json = '{\"bps\":9999}'::jsonb WHERE entity_id = 'ENT_L1_MAIN'")
                }
            }
            assertTrue(exMut.message?.contains("ERR_T1_") == true)
            conn.rollback()
        }

        // Verify Korean holiday calendar TAX_NTBA_5 shifts (weekends, Seollal, Chuseok).
        assertEquals(LocalDate.of(2026, 2, 19), KoreanHolidayCalendar.nextBusinessDayTaxNtba5(LocalDate.of(2026, 2, 16)))
        assertEquals(LocalDate.of(2026, 9, 28), KoreanHolidayCalendar.nextBusinessDayTaxNtba5(LocalDate.of(2026, 9, 25)))
        assertEquals(LocalDate.of(2026, 10, 12), KoreanHolidayCalendar.etaxDeadlineForSupplyDate(LocalDate.of(2026, 9, 20)))
        assertEquals(LocalDate.of(2026, 10, 26), KoreanHolidayCalendar.vatReturnDeadlineForQuarter(2026, 3))
        assertEquals(LocalDate.of(2027, 1, 25), KoreanHolidayCalendar.vatReturnDeadlineForQuarter(2026, 4))
    }

    @Test(dependsOnMethods = ["test01D3StatutoryConstantsNullCommercialDefaultsRoleWallsAndHolidayCalendar"])
    fun test02CoreKoreanGlApArCashNettingWolhapAct21340AndVat9Grounds() {
        // 1. TX-01 Commercial Act Art. 398 quorum (>= 2/3) & interested director recusal.
        val balancedLegs = listOf(
            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CASH_BANK, amount = MinorAmount(1_000_000L, "KRW", 0)),
            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.SALES_REVENUE, amount = MinorAmount(-1_000_000L, "KRW", 0)),
        )
        assertEquals(
            "ERR_COMM_ACT_398_BOARD_APPROVAL_REQUIRED",
            assertFailsWith<Layer0Error> {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = mainEntity,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 9, 15),
                        attributedPeriod = periodSep,
                        legs = balancedLegs,
                        isRelatedPartySelfDealing = true,
                        boardApprovalS398 = null,
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_RECUSAL_REQUIRED",
            assertFailsWith<Layer0Error> {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = mainEntity,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 9, 15),
                        attributedPeriod = periodSep,
                        legs = balancedLegs,
                        isRelatedPartySelfDealing = true,
                        boardApprovalS398 = BoardApprovalS398(
                            totalDirectors = 5,
                            approvingDirectorIds = setOf("DIR_1", "DIR_2", "DIR_3", "DIR_4"),
                            interestedDirectorIds = setOf("DIR_1"),
                            resolutionEventId = UUID.randomUUID(),
                        ),
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_COMM_ACT_398_BOARD_APPROVAL_REQUIRED",
            assertFailsWith<Layer0Error> {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = mainEntity,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 9, 15),
                        attributedPeriod = periodSep,
                        legs = balancedLegs,
                        isRelatedPartySelfDealing = true,
                        boardApprovalS398 = BoardApprovalS398(
                            totalDirectors = 5,
                            approvingDirectorIds = setOf("DIR_2", "DIR_3", "DIR_4"), // 3/5 < 2/3
                            interestedDirectorIds = setOf("DIR_1"),
                            resolutionEventId = UUID.randomUUID(),
                        ),
                    ),
                )
            }.code,
        )
        val (s398EvId, _) = coreService.postJournalEntry(
            JournalEntryRequest(
                entityId = mainEntity,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 9, 15),
                attributedPeriod = periodSep,
                legs = balancedLegs,
                isRelatedPartySelfDealing = true,
                boardApprovalS398 = BoardApprovalS398(
                    totalDirectors = 5,
                    approvingDirectorIds = setOf("DIR_2", "DIR_3", "DIR_4", "DIR_5"), // 4/5 >= 2/3
                    interestedDirectorIds = setOf("DIR_1"),
                    resolutionEventId = UUID.randomUUID(),
                ),
            ),
        )
        assertNotNull(s398EvId)

        // WR-01 Period lock: ZERO CFO reopening and ZERO direct posting into CLOSED_CORRECTION_WINDOW or FILED_LOCKED!
        // Closed-month adjustments MUST post strictly as next-OPEN-period reversing/adjusting entries (`역분개`).
        coreService.transitionPeriodState(mainEntity, "STATUTORY", periodSep, "CLOSED_CORRECTION_WINDOW", cfo)
        assertEquals(
            "ERR_INVALID_PERIOD_TRANSITION",
            assertFailsWith<Layer0Error> {
                coreService.transitionPeriodState(mainEntity, "STATUTORY", periodSep, "OPEN", cfo)
            }.code,
        )
        assertEquals(
            "ERR_PERIOD_CLOSED_FOR_ROUTINE_POST",
            assertFailsWith<Layer0Error> {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 9, 30),
                        attributedPeriod = periodSep,
                        legs = balancedLegs,
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_PERIOD_CLOSED_FOR_ROUTINE_POST",
            assertFailsWith<Layer0Error> {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = mainEntity,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 9, 30),
                        attributedPeriod = periodSep,
                        legs = balancedLegs,
                    ),
                )
            }.code,
        )
        // Next OPEN period (`periodOct`) reversing/adjusting entry referencing closed `s398EvId` succeeds with ₩0 tie-out!
        val reversingLegs = balancedLegs.map { leg ->
            leg.copy(
                amount = MinorAmount(-leg.amount.amountMinor, leg.amount.unitCode, leg.amount.unitScale),
                functionalAmount = -leg.functionalAmount,
            )
        }
        val (adjEvId, _) = coreService.postJournalEntry(
            JournalEntryRequest(
                entityId = mainEntity,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 10, 1),
                attributedPeriod = periodOct,
                legs = reversingLegs,
                payload = mapOf("is_reversal" to true, "reason" to "WR01_NEXT_OPEN_PERIOD_REVERSAL"),
                reversesClosedPeriod = periodSep,
                reversesClosedEventId = s398EvId,
                memo = "WR-01 next-open-period reversal referencing closed periodSep $s398EvId",
            ),
        )
        assertNotNull(adjEvId)
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT target_ref, status FROM public.event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
            ).use { ps ->
                ps.setString(1, mainEntity.value)
                ps.setString(2, periodOct.value)
                ps.setObject(3, adjEvId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(s398EvId, rs.getObject("target_ref") as UUID)
                    assertEquals("REVERSED", rs.getString("status"))
                }
            }
            conn.prepareStatement(
                "SELECT COALESCE(SUM(functional_amount), 0) FROM public.ledger_leg WHERE entity_id = ? AND book_id = 'STATUTORY' AND attributed_period IN (?, ?)",
            ).use { ps ->
                ps.setString(1, mainEntity.value)
                ps.setString(2, periodSep.value)
                ps.setString(3, periodOct.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0L, rs.getLong(1))
                }
            }
        }
        coreService.transitionPeriodState(mainEntity, "STATUTORY", periodSep, "FILED_LOCKED", cfo)
        assertEquals(
            "ERR_PERIOD_FILED_LOCKED",
            assertFailsWith<Layer0Error> {
                coreService.transitionPeriodState(mainEntity, "STATUTORY", periodSep, "OPEN", cfo)
            }.code,
        )
        assertEquals(
            "ERR_PERIOD_FILED_LOCKED",
            assertFailsWith<Layer0Error> {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = mainEntity,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 9, 30),
                        attributedPeriod = periodSep,
                        legs = balancedLegs,
                    ),
                )
            }.code,
        )
        // WR-01 M2: Backward period AND CLOSING target period MUST be rejected for closed-month adjustments!
        assertEquals(
            "ERR_INVALID_ADJUSTMENT_REF",
            assertFailsWith<Layer0Error> {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = mainEntity,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 8, 15),
                        attributedPeriod = PeriodId("2026-08"),
                        legs = reversingLegs,
                        payload = mapOf("is_reversal" to true, "reason" to "BACKWARD_PERIOD_ATTACK"),
                        reversesClosedPeriod = periodSep,
                        reversesClosedEventId = s398EvId,
                    ),
                )
            }.code,
        )
        val scratchClosingPeriod = PeriodId("2026-12-ADJ1")
        coreService.transitionPeriodState(mainEntity, "STATUTORY", scratchClosingPeriod, "CLOSING", cfo)
        assertEquals(
            "ERR_PERIOD_CLOSING_ROUTINE_BLOCKED",
            assertFailsWith<Layer0Error> {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = mainEntity,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 12, 31),
                        attributedPeriod = scratchClosingPeriod,
                        legs = reversingLegs,
                        payload = mapOf("is_reversal" to true, "reason" to "CLOSING_TARGET_ATTACK"),
                        reversesClosedPeriod = periodSep,
                        reversesClosedEventId = s398EvId,
                    ),
                )
            }.code,
        )

        // 2. FN-01 3-way match tolerance & Act No. 21340 subcontracting guards.
        assertEquals(
            "ERR_THREE_WAY_MATCH_VARIANCE_EXCEEDED",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 10, 5),
                        attributedPeriod = periodOct,
                        counterpartyId = "VENDOR_CORE_A",
                        contractId = "CTR_CORE_1",
                        supplyAmountKrw = 1_050_000L,
                        threeWayMatch = ThreeWayMatchInput(100_000L, 10L, 10L, 105_000L, 10L), // +500bps > 100bps
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_ACT21340_PAYMENT_GUARANTEE_REQUIRED",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 10, 5),
                        attributedPeriod = periodOct,
                        counterpartyId = "VENDOR_CONST_SUB",
                        contractId = "CTR_SUB_21340",
                        supplyAmountKrw = 2_000_000L,
                        threeWayMatch = ThreeWayMatchInput(200_000L, 10L, 10L, 200_000L, 10L),
                        subcontract = SubcontractComplianceInput(
                            isSubcontract = true,
                            isConstructionSubcontract = true,
                            contractSignedOn = LocalDate.of(2026, 8, 15), // >= 2026-08-11 Act 21340
                            contractAmountKrw = 15_000_000L, // > 10M KRW -> guarantee mandatory
                            hasPaymentGuarantee = false,
                        ),
                    ),
                )
            }.code,
        )

        // Happy AP voucher with Act 21340 major-energy linkage check (commits truthfully with violation flag).
        val ap1 = coreService.postApVoucher(
            ApVoucherRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 10, 8),
                attributedPeriod = periodOct,
                counterpartyId = "PARTY_BILATERAL_1",
                contractId = "CTR_BI_1",
                supplyAmountKrw = 3_000_000L,
                threeWayMatch = ThreeWayMatchInput(298_000L, 10L, 10L, 300_000L, 10L), // +68bps <= 100bps
                subcontract = SubcontractComplianceInput(
                    isSubcontract = true,
                    isConstructionSubcontract = false,
                    contractSignedOn = LocalDate.of(2026, 9, 1),
                    workStartedOn = LocalDate.of(2026, 9, 2),
                    deliveryReceivedOn = LocalDate.of(2026, 10, 1),
                    scheduledPaymentOn = LocalDate.of(2026, 10, 30),
                    contractAmountKrw = 150_000_000L,
                    contractDurationDays = 120L,
                    energyCostShareBps = 1_200L, // >= 10% major energy
                    hasPriceLinkageClause = false,
                ),
                makerPersonTokenId = apStaff.personTokenId,
                makerPrincipalKeyId = apStaff.principalKeyId,
            ),
        )
        assertEquals(300_000L, ap1.vatAmountKrw)
        assertEquals(3_300_000L, ap1.totalPayableKrw)
        assertTrue("ACT21340_MAJOR_ENERGY_LINKAGE_CLAUSE_MISSING" in ap1.violationFlags)

        // FN-01 월합 (monthly consolidated AP linking 3 deliveries).
        val wolhap = coreService.postMonthlyConsolidatedAp(
            entityId = mainEntity,
            actor = finMgr,
            consolidationDate = LocalDate.of(2026, 10, 31),
            attributedPeriod = periodOct,
            counterpartyId = "VENDOR_WOLHAP_1",
            contractId = "CTR_WOLHAP_1",
            deliveryRecordIds = listOf(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID()),
            consolidatedSupplyKrw = 2_000_000L,
        )
        assertEquals(200_000L, wolhap.vatAmountKrw)

        // SL-03 AR Sales Invoice: WR-01 Phase-1 routes ALL sales tax invoices through unsigned PORTAL_DRAFT_EXPORT (zero live NTS/Popbill dispatch).
        val ar1 = coreService.postArSalesInvoice(
            ArSalesInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 10, 12),
                attributedPeriod = periodOct,
                counterpartyId = "PARTY_BILATERAL_1",
                supplyAmountKrw = 5_000_000L,
                issueDate = LocalDate.of(2026, 10, 12),
            ),
        )
        assertEquals(500_000L, ar1.vatAmountKrw)
        assertEquals("PORTAL_DRAFT_EXPORT", ar1.ntsHandoffMode)
        assertEquals("TAX_INVOICE_DRAFT_XML", ar1.outboxChannel)

        val arLate = coreService.postArSalesInvoice(
            ArSalesInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 10, 28),
                attributedPeriod = periodOct,
                counterpartyId = "CUST_LATE_1",
                supplyAmountKrw = 1_000_000L,
                issueDate = LocalDate.of(2026, 11, 10), // 10th cliff still portal-draft-only in Phase 1
            ),
        )
        assertEquals("PORTAL_DRAFT_EXPORT", arLate.ntsHandoffMode)
        assertEquals(LocalDate.of(2026, 11, 10), KoreanHolidayCalendar.etaxDeadlineForSupplyDate(LocalDate.of(2026, 10, 28)))

        // FN-01 상계 (bilateral AP/AR netting) + FN-05 AR partial cash application + over-allocation guard.
        val (_, netAllocs) = coreService.postApArNetting(
            entityId = mainEntity,
            actor = finMgr,
            occurredOn = LocalDate.of(2026, 10, 20),
            attributedPeriod = periodOct,
            counterpartyId = "PARTY_BILATERAL_1",
            nettingAgreementRef = "NETTING-AGR-2026-10",
            netAmountKrw = 3_300_000L,
            apLegPeriod = periodOct,
            apLegId = ap1.apLegId,
            arLegPeriod = periodOct,
            arLegId = ar1.arLegId,
        )
        assertEquals(2, netAllocs.size)

        // Remaining AR on ar1 is 5,500,000 - 3,300,000 = 2,200,000 KRW. Over-allocating 2,300,000 MUST fail!
        assertEquals(
            "ERR_SETTLEMENT_OVER_ALLOCATED",
            assertFailsWith<Layer0Error> {
                coreService.applyCashReceipt(
                    entityId = mainEntity,
                    actor = finMgr,
                    occurredOn = LocalDate.of(2026, 10, 25),
                    attributedPeriod = periodOct,
                    counterpartyId = "PARTY_BILATERAL_1",
                    cashAmount = MinorAmount(2_300_000L, "KRW", 0),
                    allocations = listOf(SettlementAllocationTarget(periodOct, ar1.arLegId, 2_300_000L, 2_300_000L)),
                )
            }.code,
        )
        assertEquals(
            "ERR_SETTLEMENT_UNIT_MISMATCH",
            assertFailsWith<Layer0Error> {
                coreService.applyCashReceipt(
                    entityId = mainEntity,
                    actor = finMgr,
                    occurredOn = LocalDate.of(2026, 10, 25),
                    attributedPeriod = periodOct,
                    counterpartyId = "PARTY_BILATERAL_1",
                    cashAmount = MinorAmount(100_000L, "USD", 2),
                    cashFunctionalKrw = 100_000L,
                    allocations = listOf(SettlementAllocationTarget(periodOct, ar1.arLegId, 100_000L, 100_000L)),
                )
            }.code,
        )
        val cashApp = coreService.applyCashReceipt(
            entityId = mainEntity,
            actor = finMgr,
            occurredOn = LocalDate.of(2026, 10, 25),
            attributedPeriod = periodOct,
            counterpartyId = "PARTY_BILATERAL_1",
            cashAmount = MinorAmount(2_200_000L, "KRW", 0),
            allocations = listOf(SettlementAllocationTarget(periodOct, ar1.arLegId, 2_200_000L, 2_200_000L)),
        )
        assertEquals(1, cashApp.allocationIds.size)

        // 3. TX-02 All 9 VAT Enforcement Decree Art. 70(1) grounds -> exact 6 NTS codes.
        val expectedMap = mapOf(
            VatAmendmentGround.ART70_1_GOODS_RETURN to ("03" to 1),
            VatAmendmentGround.ART70_2_CONTRACT_RESCISSION to ("04" to 1),
            VatAmendmentGround.ART70_3_SUPPLY_PRICE_CHANGE to ("02" to 1),
            VatAmendmentGround.ART70_4_POST_LOCAL_LC to ("05" to 2),
            VatAmendmentGround.ART70_5_MATERIAL_ERROR to ("01" to 2),
            VatAmendmentGround.ART70_6_NON_ERROR_CORRECTION to ("01" to 2),
            VatAmendmentGround.ART70_7_DUPLICATE_ISSUANCE to ("06" to 1),
            VatAmendmentGround.ART70_8_NON_TAXABLE_ISSUED to ("06" to 1),
            VatAmendmentGround.ART70_9_TAX_RATE_ERROR to ("01" to 2),
        )
        for ((ground, expected) in expectedMap) {
            val ev = VatAmendmentEngine.evaluate(
                VatAmendmentRequest(
                    ground = ground,
                    originalSupplyDate = LocalDate.of(2026, 10, 15),
                    amendmentOccurredOn = LocalDate.of(2026, 11, 5),
                    evaluationDate = LocalDate.of(2026, 11, 5),
                    originalSupplyKrw = 1_000_000L,
                    originalVatKrw = 100_000L,
                    correctedSupplyKrw = 800_000L,
                    correctedVatKrw = 80_000L,
                    orgNtsConfirmNum = "20261015-41000001-00000001",
                ),
            )
            assertEquals(expected.first, ev.ntsModifyCode, "Wrong NTS code for $ground")
            assertEquals(expected.second, ev.stagedLines.size, "Wrong invoice count for $ground")
        }

        // 제4호 post-local-L/C holiday-adjusted 25-day window from semi-annual 과세기간 end:
        // 제2기 (2026-09-10): Dec 31 + 25d = Mon 2027-01-25 (valid), 2027-01-26 (expired).
        // 제1기 (2026-02-15): Jun 30 + 25d = Sat 2026-07-25 -> Mon 2026-07-27 (valid), 2026-07-28 (expired).
        val lcOk = VatAmendmentEngine.evaluate(
            VatAmendmentRequest(
                ground = VatAmendmentGround.ART70_4_POST_LOCAL_LC,
                originalSupplyDate = LocalDate.of(2026, 9, 10),
                amendmentOccurredOn = LocalDate.of(2027, 1, 25),
                evaluationDate = LocalDate.of(2027, 1, 25),
                originalSupplyKrw = 5_000_000L,
                originalVatKrw = 500_000L,
                correctedSupplyKrw = 5_000_000L,
                correctedVatKrw = 0L,
                orgNtsConfirmNum = "20260910-41000001-00000002",
            ),
        )
        assertEquals("05", lcOk.ntsModifyCode)
        assertTrue(lcOk.stagedLines[1].zeroRated)
        assertEquals(
            "ERR_ETAX_POST_LC_WINDOW_EXPIRED",
            assertFailsWith<Layer0Error> {
                VatAmendmentEngine.evaluate(
                    VatAmendmentRequest(
                        ground = VatAmendmentGround.ART70_4_POST_LOCAL_LC,
                        originalSupplyDate = LocalDate.of(2026, 9, 10),
                        amendmentOccurredOn = LocalDate.of(2027, 1, 26),
                        evaluationDate = LocalDate.of(2027, 1, 26),
                        originalSupplyKrw = 5_000_000L,
                        originalVatKrw = 500_000L,
                        correctedSupplyKrw = 5_000_000L,
                        correctedVatKrw = 0L,
                        orgNtsConfirmNum = "20260910-41000001-00000002",
                    ),
                )
            }.code,
        )
        assertEquals(LocalDate.of(2026, 7, 27), KoreanHolidayCalendar.postLocalLcDeadlineForSupplyDate(LocalDate.of(2026, 2, 15)))
        assertEquals(
            "ERR_ETAX_POST_LC_WINDOW_EXPIRED",
            assertFailsWith<Layer0Error> {
                VatAmendmentEngine.evaluate(
                    VatAmendmentRequest(
                        ground = VatAmendmentGround.ART70_4_POST_LOCAL_LC,
                        originalSupplyDate = LocalDate.of(2026, 2, 15),
                        amendmentOccurredOn = LocalDate.of(2026, 7, 28),
                        evaluationDate = LocalDate.of(2026, 7, 28),
                        originalSupplyKrw = 5_000_000L,
                        originalVatKrw = 500_000L,
                        correctedSupplyKrw = 5_000_000L,
                        correctedVatKrw = 0L,
                        orgNtsConfirmNum = "20260215-41000001-00000003",
                    ),
                )
            }.code,
        )

        // Cash sales incentive (판매장려금) credit note hard-blocked; post-10th backdating hard-blocked.
        assertEquals(
            "ERR_SALES_INCENTIVE_CREDIT_NOTE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                VatAmendmentEngine.evaluate(
                    VatAmendmentRequest(
                        ground = VatAmendmentGround.ART70_3_SUPPLY_PRICE_CHANGE,
                        originalSupplyDate = LocalDate.of(2026, 10, 15),
                        amendmentOccurredOn = LocalDate.of(2026, 10, 25),
                        evaluationDate = LocalDate.of(2026, 10, 25),
                        originalSupplyKrw = 1_000_000L,
                        originalVatKrw = 100_000L,
                        correctedSupplyKrw = 900_000L,
                        correctedVatKrw = 90_000L,
                        orgNtsConfirmNum = "20261015-41000001-00000003",
                        isCashSalesIncentive = true,
                    ),
                )
            }.code,
        )
        val backdateReq = VatAmendmentRequest(
            ground = VatAmendmentGround.ART70_5_MATERIAL_ERROR,
            originalSupplyDate = LocalDate.of(2026, 10, 15),
            amendmentOccurredOn = LocalDate.of(2026, 11, 12),
            evaluationDate = LocalDate.of(2026, 11, 12), // Past 2026-11-10 cliff
            originalSupplyKrw = 1_000_000L,
            originalVatKrw = 100_000L,
            correctedSupplyKrw = 1_200_000L,
            correctedVatKrw = 120_000L,
            orgNtsConfirmNum = "20261015-41000001-00000004",
        )
        assertEquals("ERR_ETAX_BACKDATE_FORBIDDEN", assertFailsWith<Layer0Error> { VatAmendmentEngine.evaluate(backdateReq) }.code)
        val packet = VatAmendmentEngine.buildTaxAccountantReviewPacket(backdateReq)
        assertEquals("수정신고", packet.filingKind)
        assertEquals(20_000L, packet.vatTaxDeltaKrw)

        // TX-02 Quarterly VAT return packager ties out with ₩0 drift against GL ledger_leg.
        val vatPack = coreService.packageQuarterlyVatReturn(mainEntity, 2026, 4)
        assertEquals(6_000_000L, vatPack.salesTaxableSupplyKrw)
        assertEquals(600_000L, vatPack.salesTaxableVatKrw)
        assertEquals(5_000_000L, vatPack.purchaseInputSupplyKrw)
        assertEquals(500_000L, vatPack.purchaseInputVatKrw)
        assertEquals(100_000L, vatPack.netVatPayableKrw)
        assertEquals(0L, vatPack.ledgerTieOutDriftKrw)
        assertEquals(LocalDate.of(2027, 1, 25), vatPack.filingDueDate)
    }

    @Test(dependsOnMethods = ["test02CoreKoreanGlApArCashNettingWolhapAct21340AndVat9Grounds"])
    fun test03Tx03aBatchWeightedAvgMovingAvgFifoStockCountAndFyMethodLock() {
        // 1. Pure integer-won conservation across all 3 methods with odd unit prices & shrinkage/surplus.
        val movements = listOf(
            InventoryMovementRow(InventoryMovementKind.OPENING, LocalDate.of(2026, 11, 1), 1L, "LOT_0", 100L, 1_000_000L),
            InventoryMovementRow(InventoryMovementKind.RECEIPT, LocalDate.of(2026, 11, 5), 2L, "LOT_1", 70L, 933_310L),
            InventoryMovementRow(InventoryMovementKind.ISSUE, LocalDate.of(2026, 11, 10), 3L, "LOT_0", 80L, 0L),
            InventoryMovementRow(InventoryMovementKind.RECEIPT, LocalDate.of(2026, 11, 15), 4L, "LOT_2", 50L, 758_850L),
            InventoryMovementRow(InventoryMovementKind.ISSUE, LocalDate.of(2026, 11, 20), 5L, "LOT_1", 60L, 0L),
        )
        // Total available = 220 qty, 2,692,160 KRW; total issued = 140 qty; book ending = 80 qty; counted = 77 (-3 shrinkage).
        val wAvg = InventoryCostingCalculator.computeMonthEndClose(InventoryValuationMethod.PERIODIC_WEIGHTED_AVG, movements, 77L)
        assertEquals(2_692_160L, wAvg.cogsKrw + wAvg.bookEndingCostKrw)
        assertEquals(-3L, wAvg.stockCountVarianceQty)
        assertEquals(wAvg.bookEndingCostKrw - wAvg.shrinkageLossKrw, wAvg.finalEndingCostKrw)

        val mAvg = InventoryCostingCalculator.computeMonthEndClose(InventoryValuationMethod.MOVING_AVG, movements, 77L)
        assertEquals(2_692_160L, mAvg.cogsKrw + mAvg.bookEndingCostKrw)
        assertEquals(mAvg.bookEndingCostKrw - mAvg.shrinkageLossKrw, mAvg.finalEndingCostKrw)

        val fifo = InventoryCostingCalculator.computeMonthEndClose(InventoryValuationMethod.FIFO, movements, 77L)
        assertEquals(2_692_160L, fifo.cogsKrw + fifo.bookEndingCostKrw)
        // FIFO exact verification:
        // Issue 80 consumes 80 of LOT_0 (800,000). Remaining LOT_0: 20 (200,000).
        // Issue 60 consumes 20 of LOT_0 (200,000) + 40 of LOT_1 (floor(933,310 * 40 / 70) = 533,320) -> COGS = 1,533,320!
        assertEquals(1_533_320L, fifo.cogsKrw)
        assertEquals(1_158_840L, fifo.bookEndingCostKrw)
        assertEquals(fifo.bookEndingCostKrw - fifo.shrinkageLossKrw, fifo.finalEndingCostKrw)

        // Surplus stock count (+4 units) check.
        val fifoSurplus = InventoryCostingCalculator.computeMonthEndClose(InventoryValuationMethod.FIFO, movements, 84L)
        assertEquals(4L, fifoSurplus.stockCountVarianceQty)
        assertTrue(fifoSurplus.surplusGainKrw > 0L)
        assertEquals(fifoSurplus.bookEndingCostKrw + fifoSurplus.surplusGainKrw, fifoSurplus.finalEndingCostKrw)

        // 2. Live PG18 FY Valuation Method Lock (법인세법 시행령 §74) + SQL immutability.
        inventoryService.lockFiscalYearValuationMethod(mainEntity, 2026, InventoryValuationMethod.FIFO, cfoPolicyActId)
        // Re-locking same method is idempotent; switching method mid-year is hard-blocked!
        inventoryService.lockFiscalYearValuationMethod(mainEntity, 2026, InventoryValuationMethod.FIFO, cfoPolicyActId)
        assertEquals(
            "ERR_VALUATION_METHOD_LOCKED_FOR_FY",
            assertFailsWith<Layer0Error> {
                inventoryService.lockFiscalYearValuationMethod(mainEntity, 2026, InventoryValuationMethod.PERIODIC_WEIGHTED_AVG, cfoPolicyActId)
            }.code,
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            val exImm = assertFailsWith<SQLException> {
                conn.createStatement().use {
                    it.execute("UPDATE l1_acct.entity_fy_valuation_method SET valuation_method = 'MOVING_AVG' WHERE entity_id = 'ENT_L1_MAIN'")
                }
            }
            assertTrue(exImm.message?.contains("ERR_APPEND_ONLY_IMMUTABLE") == true)
            conn.rollback()
        }

        // 3. Hostile PHYSICAL vs STATUTORY book split & negative stock guard.
        assertEquals(
            "ERR_INVENTORY_MUST_USE_PHYSICAL_BOOK",
            assertFailsWith<Layer0Error> {
                inventoryService.recordInventoryReceipt(
                    PhysicalInventoryMovementRequest(
                        entityId = mainEntity,
                        actor = apStaff,
                        occurredOn = LocalDate.of(2026, 11, 2),
                        attributedPeriod = periodNov,
                        itemId = "SKU_TX03A_1",
                        lotId = "LOT_A",
                        qty = 100L,
                        totalCostKrw = 1_000_000L,
                        bookIdOverride = "STATUTORY",
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_NEGATIVE_BIN_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                inventoryService.recordInventoryShipment(
                    PhysicalInventoryMovementRequest(
                        entityId = mainEntity,
                        actor = apStaff,
                        occurredOn = LocalDate.of(2026, 11, 2),
                        attributedPeriod = periodNov,
                        itemId = "SKU_TX03A_NEG",
                        lotId = "LOT_NEG",
                        qty = 10L,
                        allowOutOfOrderNegativeStock = false,
                    ),
                )
            }.code,
        )
        // Out-of-order negative stock allowed strictly via virtual clearing bin stamped COMMIT_WITH_VIOLATION.
        val negEvId = inventoryService.recordInventoryShipment(
            PhysicalInventoryMovementRequest(
                entityId = mainEntity,
                actor = apStaff,
                occurredOn = LocalDate.of(2026, 11, 2),
                attributedPeriod = periodNov,
                itemId = "SKU_TX03A_NEG",
                lotId = "LOT_NEG",
                qty = 10L,
                allowOutOfOrderNegativeStock = true,
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val st = conn.prepareStatement("SELECT status FROM public.event WHERE event_id = ?").use { ps ->
                ps.setObject(1, negEvId)
                ps.executeQuery().use { rs -> rs.next(); rs.getString(1) }
            }
            assertEquals("COMMIT_WITH_VIOLATION", st)
        }

        // 4. Full live PG18 FIFO receipts -> shipment -> TX-03a month-end COGS & stock-count close.
        inventoryService.recordInventoryReceipt(
            PhysicalInventoryMovementRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 1),
                attributedPeriod = periodNov,
                itemId = "SKU_TX03A_LIVE",
                lotId = "LOT_L1",
                qty = 100L,
                totalCostKrw = 1_000_000L,
            ),
            isOpening = true,
        )
        inventoryService.recordInventoryReceipt(
            PhysicalInventoryMovementRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 8),
                attributedPeriod = periodNov,
                itemId = "SKU_TX03A_LIVE",
                lotId = "LOT_L2",
                qty = 50L,
                totalCostKrw = 750_000L,
            ),
            counterpartyId = "VENDOR_INV_1",
        )
        inventoryService.recordInventoryShipment(
            PhysicalInventoryMovementRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 15),
                attributedPeriod = periodNov,
                itemId = "SKU_TX03A_LIVE",
                lotId = "LOT_L1",
                qty = 100L,
            ),
        )
        inventoryService.recordInventoryShipment(
            PhysicalInventoryMovementRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 18),
                attributedPeriod = periodNov,
                itemId = "SKU_TX03A_LIVE",
                lotId = "LOT_L2",
                qty = 20L,
            ),
        )

        // Hostile: requesting MOVING_AVG against FY-locked FIFO fails closed.
        assertEquals(
            "ERR_VALUATION_METHOD_LOCKED_FOR_FY",
            assertFailsWith<Layer0Error> {
                inventoryService.runMonthEndCogsAndStockCountClose(
                    entityId = mainEntity,
                    actor = finMgr,
                    itemId = "SKU_TX03A_LIVE",
                    attributedPeriod = periodNov,
                    closingDate = LocalDate.of(2026, 11, 30),
                    physicalCountedQty = 28L,
                    requestedMethod = InventoryValuationMethod.MOVING_AVG,
                )
            }.code,
        )

        // Close with 28 physical counted vs 30 book (-2 shrinkage @ 15,000 KRW = 30,000 KRW loss).
        val closeRes = inventoryService.runMonthEndCogsAndStockCountClose(
            entityId = mainEntity,
            actor = finMgr,
            itemId = "SKU_TX03A_LIVE",
            attributedPeriod = periodNov,
            closingDate = LocalDate.of(2026, 11, 30),
            physicalCountedQty = 28L,
        )
        assertEquals(1_300_000L, closeRes.calculation.cogsKrw) // 100*10k + 20*15k
        assertEquals(30_000L, closeRes.calculation.shrinkageLossKrw) // 2*15k
        assertEquals(420_000L, closeRes.calculation.finalEndingCostKrw) // 28*15k
        assertNotNull(closeRes.statutoryEventId)
        assertNotNull(closeRes.physicalAdjustmentEventId)
    }

    @Test(dependsOnMethods = ["test03Tx03aBatchWeightedAvgMovingAvgFifoStockCountAndFyMethodLock"])
    fun test04Cs051ContractorWithholdingExactTruncationAndHr03Exclusion() {
        val payDate = LocalDate.of(2026, 11, 20)
        // Exact 3.3% (사업소득) tests: standard, odd-won 10-won truncation, and <1,000 KRW 소액부징수.
        val bStd = WithholdingCalculator.calculate(ContractorIncomeKind.BUSINESS_INCOME_3_3, 1_000_000L, payDate)
        assertEquals(30_000L, bStd.nationalTaxKrw)
        assertEquals(3_000L, bStd.localTaxKrw)
        assertEquals(967_000L, bStd.netPayableKrw)
        assertFalse(bStd.smallAmountExempt)

        val bOdd = WithholdingCalculator.calculate(ContractorIncomeKind.BUSINESS_INCOME_3_3, 123_456L, payDate)
        assertEquals(3_700L, bOdd.nationalTaxKrw) // floor_10(3703.68) = 3,700
        assertEquals(370L, bOdd.localTaxKrw)     // floor_10(370) = 370
        assertEquals(119_386L, bOdd.netPayableKrw)

        val bSmall = WithholdingCalculator.calculate(ContractorIncomeKind.BUSINESS_INCOME_3_3, 33_300L, payDate)
        assertEquals(0L, bSmall.nationalTaxKrw) // 999 < 1,000 소액부징수
        assertEquals(0L, bSmall.localTaxKrw)
        assertEquals(33_300L, bSmall.netPayableKrw)
        assertTrue(bSmall.smallAmountExempt)

        // Exact 8.8% (기타소득) tests: standard, odd-won 10-won truncation, and <=50,000 KRW 과세최저한.
        val oStd = WithholdingCalculator.calculate(ContractorIncomeKind.OTHER_INCOME_8_8, 500_000L, payDate)
        assertEquals(300_000L, oStd.necessaryExpenseKrw)
        assertEquals(200_000L, oStd.taxableBaseKrw)
        assertEquals(40_000L, oStd.nationalTaxKrw)
        assertEquals(4_000L, oStd.localTaxKrw)
        assertEquals(456_000L, oStd.netPayableKrw)

        val oOdd = WithholdingCalculator.calculate(ContractorIncomeKind.OTHER_INCOME_8_8, 333_355L, payDate)
        assertEquals(200_013L, oOdd.necessaryExpenseKrw)
        assertEquals(133_342L, oOdd.taxableBaseKrw)
        assertEquals(26_660L, oOdd.nationalTaxKrw) // floor_10(26,668.4) = 26,660
        assertEquals(2_660L, oOdd.localTaxKrw)     // floor_10(2,666) = 2,660
        assertEquals(304_035L, oOdd.netPayableKrw)

        val oMinExempt = WithholdingCalculator.calculate(ContractorIncomeKind.OTHER_INCOME_8_8, 125_000L, payDate)
        assertEquals(50_000L, oMinExempt.taxableBaseKrw)
        assertEquals(0L, oMinExempt.nationalTaxKrw) // <= 50,000 과세최저한
        assertEquals(0L, oMinExempt.localTaxKrw)
        assertTrue(oMinExempt.smallAmountExempt)

        val oJustAbove = WithholdingCalculator.calculate(ContractorIncomeKind.OTHER_INCOME_8_8, 125_001L, payDate)
        assertEquals(50_001L, oJustAbove.taxableBaseKrw)
        assertEquals(10_000L, oJustAbove.nationalTaxKrw)
        assertEquals(1_000L, oJustAbove.localTaxKrw)
        assertEquals(114_001L, oJustAbove.netPayableKrw)

        // Hostile: HR-03 employee payroll permanently excluded in Kotlin AND PostgreSQL CHECK.
        assertEquals(
            "ERR_HR03_PAYROLL_OUT_OF_PHASE1_SCOPE",
            assertFailsWith<Layer0Error> {
                WithholdingCalculator.calculate(ContractorIncomeKind.EMPLOYEE_PAYROLL_HR03, 3_500_000L, payDate)
            }.code,
        )
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            val exHr03 = assertFailsWith<SQLException> {
                adminConn.createStatement().use {
                    it.execute(
                        """
                        INSERT INTO l1_acct.contractor_withholding_ledger
                            (withholding_id, entity_id, attributed_period, payment_date, filing_due_date,
                             income_kind, contractor_party_id, pii_subject_token,
                             gross_amount_krw, necessary_expense_krw, taxable_base_krw,
                             national_tax_krw, local_tax_krw, net_payable_krw, event_id, authority_act_id)
                        VALUES (gen_random_uuid(),'ENT_L1_MAIN','2026-11','2026-11-20','2026-12-10',
                                'EMPLOYEE_PAYROLL_HR03','EMP_1','pii_x',1000000,0,1000000,30000,3000,967000,gen_random_uuid(),'$cfoPolicyActId')
                        """.trimIndent(),
                    )
                }
            }
            assertEquals("23514", exHr03.sqlState)
            adminConn.rollback()

            // Non-10-won truncated tax rejected by PostgreSQL CHECK constraint.
            val exTrunc = assertFailsWith<SQLException> {
                adminConn.createStatement().use {
                    it.execute(
                        """
                        INSERT INTO l1_acct.contractor_withholding_ledger
                            (withholding_id, entity_id, attributed_period, payment_date, filing_due_date,
                             income_kind, contractor_party_id, pii_subject_token,
                             gross_amount_krw, necessary_expense_krw, taxable_base_krw,
                             national_tax_krw, local_tax_krw, net_payable_krw, event_id, authority_act_id)
                        VALUES (gen_random_uuid(),'ENT_L1_MAIN','2026-11','2026-11-20','2026-12-10',
                                'BUSINESS_INCOME_3_3','CTR_1','pii_x',123456,0,123456,3703,370,119383,gen_random_uuid(),'$cfoPolicyActId')
                        """.trimIndent(),
                    )
                }
            }
            assertEquals("23514", exTrunc.sqlState)
            adminConn.rollback()
        }

        // Live PG18 posting with contractor PII vaulted off-chain in pii_vault.person_pii.
        val piiTok = writerPool.connection.use { conn ->
            conn.autoCommit = true
            PiiVault.upsertPersonPii(
                conn = conn,
                entityId = mainEntity,
                subjectKind = "FREELANCE_CONTRACTOR",
                fullName = "김용역",
                govIdNumber = "850315-1000099",
                phone = "010-5555-0099",
            )
        }

        val r33 = withholdingService.postContractorWithholding(
            ContractorWithholdingPostRequest(
                entityId = mainEntity,
                actor = finMgr,
                paymentDate = payDate,
                attributedPeriod = periodNov,
                contractorPartyId = "FREELANCER_01",
                piiSubjectToken = piiTok,
                incomeKind = ContractorIncomeKind.BUSINESS_INCOME_3_3,
                grossAmountKrw = 123_456L,
                memoNote = "디자인 외주 용역비 정산",
            ),
        )
        assertEquals(3_700L, r33.calculation.nationalTaxKrw)
        assertEquals(370L, r33.calculation.localTaxKrw)

        val r88 = withholdingService.postContractorWithholding(
            ContractorWithholdingPostRequest(
                entityId = mainEntity,
                actor = finMgr,
                paymentDate = payDate,
                attributedPeriod = periodNov,
                contractorPartyId = "LECTURER_01",
                piiSubjectToken = piiTok,
                incomeKind = ContractorIncomeKind.OTHER_INCOME_8_8,
                grossAmountKrw = 333_355L,
            ),
        )
        assertEquals(26_660L, r88.calculation.nationalTaxKrw)
        assertEquals(2_660L, r88.calculation.localTaxKrw)

        // Verify zero raw RRN in event payload and exact view summary in l1_acct.v_withholding_monthly_summary.
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val rrnLeaks = conn.prepareStatement(
                "SELECT COUNT(*) FROM public.event WHERE entity_id = ? AND payload_json::text ~ '[0-9]{6}-[1-4][0-9]{6}'",
            ).use { ps ->
                ps.setString(1, mainEntity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(0, rrnLeaks)

            val viewRows = conn.prepareStatement(
                "SELECT income_kind, total_national_tax_krw, total_local_tax_krw FROM l1_acct.v_withholding_monthly_summary WHERE entity_id = ? AND attributed_period = ?",
            ).use { ps ->
                ps.setString(1, mainEntity.value)
                ps.setString(2, periodNov.value)
                ps.executeQuery().use { rs ->
                    buildMap {
                        while (rs.next()) put(rs.getString(1), rs.getLong(2) to rs.getLong(3))
                    }
                }
            }
            assertEquals(3_700L to 370L, viewRows["BUSINESS_INCOME_3_3"])
            assertEquals(26_660L to 2_660L, viewRows["OTHER_INCOME_8_8"])
        }
    }

    @Test(dependsOnMethods = ["test04Cs051ContractorWithholdingExactTruncationAndHr03Exclusion"])
    fun test05Cs040CoreFxSmbsZeroRatedVatThreshold5000UsdUnsignedPackAndRevaluation() {
        // Non-official and banned SMBS rate sources fail closed.
        for (bannedSource in listOf("RANDOM_WEB_SCRAPER", "SMBS")) {
            assertEquals(
                "ERR_FX_RATE_SOURCE_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    fxService.recordOfficialFxRate(
                        OfficialFxRate(LocalDate.of(2026, 11, 10), "USD", ScaledDecimal(138_550L, 2)),
                        rateSource = bannedSource,
                    )
                }.code,
            )
        }

        // Register commercial-safe official daily rates (ECOS 731Y001 / KoreaExim AP01) and month-end closing rates.
        fxService.recordOfficialFxRate(OfficialFxRate(LocalDate.of(2026, 11, 10), "USD", ScaledDecimal(138_550L, 2), basisUnit = 1))
        fxService.recordOfficialFxRate(OfficialFxRate(LocalDate.of(2026, 11, 10), "EUR", ScaledDecimal(151_025L, 2), basisUnit = 1))
        fxService.recordOfficialFxRate(OfficialFxRate(LocalDate.of(2026, 11, 10), "JPY", ScaledDecimal(91_540L, 2), basisUnit = 100))
        fxService.recordOfficialFxRate(OfficialFxRate(LocalDate.of(2026, 11, 30), "USD", ScaledDecimal(141_000L, 2), basisUnit = 1, isMonthEndClosing = true))
        fxService.recordOfficialFxRate(OfficialFxRate(LocalDate.of(2026, 11, 30), "EUR", ScaledDecimal(151_025L, 2), basisUnit = 1, isMonthEndClosing = true))

        // Hostile: zero-rated export without 수출신고필증 / 내국신용장 ref fails closed.
        assertEquals(
            "ERR_ZERO_RATE_DOC_REQUIRED",
            assertFailsWith<Layer0Error> {
                fxService.postExportZeroRatedSale(
                    ExportZeroRatedSaleRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 11, 10),
                        attributedPeriod = periodNov,
                        counterpartyId = "BUYER_US_01",
                        foreignAmount = MinorAmount(1_000_000L, "USD", 2), // $10,000.00
                        zeroRateDocRef = "   ",
                    ),
                )
            }.code,
        )

        // Happy: zero-rated export sale ($10,000.00 @ 1,385.50 = 13,855,000 KRW, 0% VAT).
        val expSale = fxService.postExportZeroRatedSale(
            ExportZeroRatedSaleRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "BUYER_US_01",
                foreignAmount = MinorAmount(1_000_000L, "USD", 2),
                zeroRateDocRef = "EXP-DECL-2026-1110-001",
            ),
        )
        assertEquals(13_855_000L, expSale.krwFunctionalAmount)
        assertEquals(0L, expSale.vatAmountKrw)

        // Hostile: FX bank wire initiation hard-blocked.
        assertEquals(
            "ERR_PAYMENT_INITIATION_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                fxService.postForeignApInvoice(
                    ForeignApInvoiceRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 11, 10),
                        attributedPeriod = periodNov,
                        counterpartyId = "SUPPLIER_US_01",
                        foreignAmount = MinorAmount(600_000L, "USD", 2),
                        executeBankTransfer = true,
                    ),
                )
            }.code,
        )

        // Threshold boundary: exactly $5,000.00 does NOT trigger alert; $5,000.01 DOES trigger unsigned export pack!
        val atThreshold = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "SUPPLIER_US_AT",
                foreignAmount = MinorAmount(500_000L, "USD", 2), // $5,000.00
            ),
        )
        assertFalse(atThreshold.triggeredForeignExchangeActAlert)
        assertNull(atThreshold.unsignedExportPack)
        assertEquals(6_927_500L, atThreshold.krwFunctionalAmount)

        val overThreshold = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "SUPPLIER_US_OVER",
                foreignAmount = MinorAmount(500_001L, "USD", 2), // $5,000.01
            ),
        )
        assertTrue(overThreshold.triggeredForeignExchangeActAlert)
        assertNotNull(overThreshold.unsignedExportPack)
        assertEquals(500_001L, overThreshold.unsignedExportPack!!.usdEquivCents)
        assertTrue(overThreshold.unsignedExportPack!!.unsignedPayloadJson.contains("\"bank_execution_permitted\":false"))

        // Cross-currency EUR AP (€4,800.00 -> 7,249,200 KRW -> ~$5,232.19 > $5,000.00) triggers unsigned pack too!
        val eurOver = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "SUPPLIER_EU_01",
                foreignAmount = MinorAmount(480_000L, "EUR", 2),
            ),
        )
        assertTrue(eurOver.triggeredForeignExchangeActAlert)
        assertTrue(eurOver.usdEquivCents > 500_000L)
        assertNotNull(eurOver.unsignedExportPack)

        // Month-end FX revaluation (USD 1,385.50 -> 1,410.00):
        // Open AR $10,000.00 -> +245,000 KRW gain; Open AP $5,000.00 (-122,500 loss) + $5,000.01 (-122,501 loss).
        val reval1 = fxService.runMonthEndFxRevaluation(
            entityId = mainEntity,
            actor = finMgr,
            closingDate = LocalDate.of(2026, 11, 30),
            attributedPeriod = periodNov,
        )
        assertNotNull(reval1.eventId)
        assertEquals(245_000L, reval1.totalUnrealizedGainKrw)
        assertEquals(245_001L, reval1.totalUnrealizedLossKrw)

        // Running month-end FX revaluation a second time at same closing rate produces ₩0 delta (idempotent!).
        val reval2 = fxService.runMonthEndFxRevaluation(
            entityId = mainEntity,
            actor = finMgr,
            closingDate = LocalDate.of(2026, 11, 30),
            attributedPeriod = periodNov,
        )
        assertNull(reval2.eventId)
        assertEquals(0L, reval2.totalUnrealizedGainKrw)
        assertEquals(0L, reval2.totalUnrealizedLossKrw)
    }

    @Test(dependsOnMethods = ["test05Cs040CoreFxSmbsZeroRatedVatThreshold5000UsdUnsignedPackAndRevaluation"])
    fun test06Spec11CustodyFirewallCrashLeaseUnsignedBankExportAndR2dPreVatUnwind() {
        // 1. Spec 11 §1.2 Zero-Custody Firewall (ERR_CERT_CUSTODY_FORBIDDEN) + TAX_FEED XMLDSig public-cert exemption.
        val pemHeaderRsa = "-----BEGIN RSA PRIVATE " + "KEY-----"
        val pemHeaderGeneric = "-----BEGIN PRIVATE " + "KEY-----"
        val hostilePayloads: List<Any> = listOf(
            mapOf("derFile" to "base64_cert_bytes"),
            mapOf("der_file" to "base64_cert_bytes"),
            mapOf("keyFile" to "base64_key_bytes"),
            mapOf("key_file" to "base64_key_bytes"),
            mapOf("nested" to mapOf("certPassword" to "secret123")),
            mapOf("nested" to mapOf("cert_password" to "secret123")),
            mapOf("otpCode" to "482910"),
            mapOf("otp_code" to "482910"),
            mapOf("bank_otp" to "112233"),
            mapOf("pfx_base64" to "AAAA"),
            mapOf("npki_bundle" to "xyz"),
            mapOf("공동인증서" to "abc"),
            mapOf("법인인감" to "seal"),
            mapOf("file" to "signPri.key"),
            mapOf("file2" to "corp_cert.der"),
            mapOf("blob" to "$pemHeaderRsa\nMIIE..."),
            mapOf("raw_der" to byteArrayOf(0x30.toByte(), 0x82.toByte(), 0x01, 0x0A)),
            mapOf("raw_pem_bytes" to "$pemHeaderGeneric\nMIIE".toByteArray()),
        )
        for (hp in hostilePayloads) {
            assertEquals(
                "ERR_CERT_CUSTODY_FORBIDDEN",
                assertFailsWith<Layer0Error>("Expected ERR_CERT_CUSTODY_FORBIDDEN on $hp") {
                    CertCustodyFirewall.assertNoCertOrOtpCustody(hp)
                }.code,
            )
        }
        val validPublicB64 = java.util.Base64.getEncoder().encodeToString("SYNTHETIC_X509_PUBLIC_CERT".toByteArray())
        val validKecXml = "<TaxInvoice><ds:Signature><ds:KeyInfo><ds:X509Data><ds:X509Certificate>$validPublicB64</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></TaxInvoice>"
        CertCustodyFirewall.assertNoCertOrOtpCustody(mapOf("xml" to validKecXml), SourceChannel.TAX_FEED)
        assertEquals(
            "ERR_CERT_CUSTODY_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                CertCustodyFirewall.assertNoCertOrOtpCustody(
                    mapOf("xml" to "$validKecXml${pemHeaderGeneric}BAD"),
                    SourceChannel.TAX_FEED,
                )
            }.code,
        )
        // Smuggling raw, valid-Base64, OR 1-char-malformed-Base64 private key inside <ds:X509Certificate> MUST fail closed!
        val b64PemKey = java.util.Base64.getEncoder().encodeToString("$pemHeaderGeneric\nMIIE".toByteArray())
        for (smuggled in listOf(pemHeaderGeneric, b64PemKey, "${b64PemKey}A", "MIIDPUBLICCERT")) {
            assertEquals(
                "ERR_CERT_CUSTODY_FORBIDDEN",
                assertFailsWith<Layer0Error>("Expected ERR_CERT_CUSTODY_FORBIDDEN on smuggled X509 inner='$smuggled'") {
                    CertCustodyFirewall.assertNoCertOrOtpCustody(
                        mapOf("xml" to "<ds:X509Certificate>$smuggled</ds:X509Certificate>"),
                        SourceChannel.TAX_FEED,
                    )
                }.code,
            )
        }

        // 2. Popbill & Modusign Webhook Verifier.
        AspWebhookVerifier.verifyPopbillWebhook("54.180.62.221", "1234567890", "1234567890", "tok_ok", "tok_ok")
        assertEquals(
            "ERR_WEBHOOK_SIGNATURE_INVALID",
            assertFailsWith<Layer0Error> {
                AspWebhookVerifier.verifyPopbillWebhook("1.2.3.4", "1234567890", "1234567890", "tok_ok", "tok_ok")
            }.code,
        )
        assertEquals(
            "ERR_WEBHOOK_SIGNATURE_INVALID",
            assertFailsWith<Layer0Error> {
                AspWebhookVerifier.verifyPopbillWebhook("54.180.62.221", "9999999999", "1234567890", "tok_ok", "tok_ok")
            }.code,
        )
        val nowSec = Instant.now()
        AspWebhookVerifier.verifyModusignWebhook("custom_sec", "custom_sec", nowSec.epochSecond, nowSec)
        assertEquals(
            "ERR_WEBHOOK_SIGNATURE_INVALID",
            assertFailsWith<Layer0Error> {
                AspWebhookVerifier.verifyModusignWebhook("custom_sec", "custom_sec", nowSec.epochSecond - 600, nowSec)
            }.code,
        )

        // 3. Unsigned Korean Bank 대량이체 Exporter (2-human bank master + AccountCheck + NTS 계속사업자 + zero execution).
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            // Same human twice -> blocked!
            assertEquals(
                "ERR_BANK_MASTER_REQUIRES_DUAL_HUMAN_OP",
                assertFailsWith<Layer0Error> {
                    UnsignedBankTransferExporter.registerDualHumanBankMaster(
                        conn, mainEntity, "VENDOR_PAY_1", "004", "sha256:bm_hash_1",
                        cfo, cfo, accountCheckVerified = true, ntsStatus = "ACTIVE_CONTINUING", authorityActId = cfoPolicyActId,
                    )
                }.code,
            )
            UnsignedBankTransferExporter.registerDualHumanBankMaster(
                conn, mainEntity, "VENDOR_PAY_1", "004", "sha256:bm_hash_1",
                cfo, treasury, accountCheckVerified = true, ntsStatus = "ACTIVE_CONTINUING", authorityActId = cfoPolicyActId,
            )
            UnsignedBankTransferExporter.registerDualHumanBankMaster(
                conn, mainEntity, "VENDOR_CLOSED", "088", "sha256:bm_closed",
                cfo, treasury, accountCheckVerified = true, ntsStatus = "CLOSED", authorityActId = cfoPolicyActId,
            )
            conn.commit()

            // Hostile direct payment execution -> blocked.
            val goodLine = BankPayoutLine("VENDOR_PAY_1", "004", "123-***-456", "sha256:bm_hash_1", 1_500_000L, "공급사A", "당사", "REF-01")
            assertEquals(
                "ERR_PAYMENT_INITIATION_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    UnsignedBankTransferExporter.generateUnsignedBulkTransferFile(
                        conn, mainEntity, KoreanBankTemplate.KB, "PAY-01", null, listOf(goodLine), initiateDirectPayment = true,
                    )
                }.code,
            )
            // Hostile AccountCheck hash mismatch -> blocked.
            assertEquals(
                "ERR_BANK_MASTER_HASH_MISMATCH",
                assertFailsWith<Layer0Error> {
                    UnsignedBankTransferExporter.generateUnsignedBulkTransferFile(
                        conn, mainEntity, KoreanBankTemplate.KB, "PAY-02", null,
                        listOf(goodLine.copy(bankMasterHash = "sha256:tampered")),
                    )
                }.code,
            )
            // Hostile closed NTS counterparty -> blocked.
            assertEquals(
                "ERR_COUNTERPARTY_NTS_NOT_ACTIVE",
                assertFailsWith<Layer0Error> {
                    UnsignedBankTransferExporter.generateUnsignedBulkTransferFile(
                        conn, mainEntity, KoreanBankTemplate.SHINHAN, "PAY-03", null,
                        listOf(goodLine.copy(partyId = "VENDOR_CLOSED", recipientBankCode = "088", bankMasterHash = "sha256:bm_closed")),
                    )
                }.code,
            )
            // Happy unsigned KB export!
            val export = UnsignedBankTransferExporter.generateUnsignedBulkTransferFile(
                conn, mainEntity, KoreanBankTemplate.KB, "PAY-OK-01", null, listOf(goodLine),
            )
            assertEquals(1_500_000L, export.totalKrw)
            assertTrue(export.fileSha256.startsWith("sha256:"))
            assertTrue(export.unsignedCsvContent.contains("004,123-***-456,1500000"))
        }

        // 4. WR-01 Phase-1 Draft-Only Tax Invoices (Zero Live Popbill Issuance Keys in Room 1) + Outbox Crash-Lease + TLS 1.3 + Stale Lease Fence.
        assertEquals(
            "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
            assertFailsWith<Layer0Error> {
                KoreanAccountingCoreService(writerPool, writeGate, phase1DraftOnlyTaxInvoice = false)
            }.code,
        )
        assertEquals(
            "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
            assertFailsWith<Layer0Error> {
                AspOutboxWorkerGateway(writerPool, writeGate, phase1DraftOnlyTaxInvoice = false)
            }.code,
        )
        assertEquals(
            "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
            assertFailsWith<Layer0Error> {
                coreService.postArSalesInvoice(
                    ArSalesInvoiceRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 11, 20),
                        attributedPeriod = periodNov,
                        counterpartyId = "CUST_LIVE_BLOCK_01",
                        supplyAmountKrw = 400_000L,
                        requestLivePopbillIssuance = true,
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
            assertFailsWith<Layer0Error> {
                coreService.postArSalesInvoice(
                    ArSalesInvoiceRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 11, 20),
                        attributedPeriod = periodNov,
                        counterpartyId = "CUST_LIVE_BLOCK_02",
                        supplyAmountKrw = 400_000L,
                        phase1DraftOnlyTaxInvoice = false,
                    ),
                )
            }.code,
        )

        val sl03ForLease = coreService.postArSalesInvoice(
            ArSalesInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                counterpartyId = "CUST_LEASE_01",
                supplyAmountKrw = 400_000L,
            ),
        )
        assertEquals("TAX_INVOICE_DRAFT_XML", sl03ForLease.outboxChannel)
        assertEquals("PORTAL_DRAFT_EXPORT", sl03ForLease.ntsHandoffMode)
        val draftXml = sl03ForLease.draftArtifact
        assertNotNull(draftXml)
        assertEquals("TAX_INVOICE_DRAFT_XML", draftXml.format)
        assertTrue(draftXml.sha256.startsWith("sha256:"))
        assertTrue(draftXml.xmlContent.contains("PHASE1_UNSIGNED_DRAFT"))
        assertTrue(draftXml.xmlContent.contains("UNSIGNED_PORTAL_DRAFT_ONLY"))
        assertFalse(draftXml.xmlContent.contains("<ds:Signature"))
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement("SELECT draft_mode, nts_state, nts_handoff_mode FROM l1_acct.vat_invoice_registry WHERE invoice_id = ?").use { ps ->
                ps.setObject(1, sl03ForLease.invoiceId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("PHASE1_DRAFT_ONLY", rs.getString("draft_mode"))
                    assertEquals("DRAFT_STAGED", rs.getString("nts_state"))
                    assertEquals("PORTAL_DRAFT_EXPORT", rs.getString("nts_handoff_mode"))
                }
            }
        }

        // Drain any earlier queued outbox rows so we deterministically claim sl03ForLease.
        var targetClaim = outboxGateway.claimNext(mainEntity, "worker-A-crash", leaseTtlSeconds = 1L)
        while (targetClaim != null && targetClaim.outboxId != sl03ForLease.outboxId) {
            writeGate.outboxFinalize(targetClaim.outboxId, targetClaim.claimedBy, targetClaim.dispatchAttempts, "DISPATCHED", mapOf("drained" to true))
            targetClaim = outboxGateway.claimNext(mainEntity, "worker-A-crash", leaseTtlSeconds = 1L)
        }
        assertNotNull(targetClaim)
        assertEquals(sl03ForLease.outboxId, targetClaim.outboxId)
        assertEquals("TAX_INVOICE_DRAFT_XML", targetClaim.targetChannel)
        assertEquals(1, targetClaim.dispatchAttempts)

        // WR-01: Live signing cert registration + live Popbill/NTS dispatch + issuance API keys hard-blocked in Phase 1.
        assertEquals(
            "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
            assertFailsWith<Layer0Error> {
                outboxGateway.registerHometaxTenantReadiness(mainEntity, "1234567890", deptUserVerified = true, signingCertValid = true, LocalDate.of(2027, 11, 1))
            }.code,
        )
        assertEquals(
            "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
            assertFailsWith<Layer0Error> {
                outboxGateway.dispatchAndFinalize(
                    claimed = targetClaim,
                    outboundRequestPayload = mapOf("mgtKey" to targetClaim.exportBatchKey),
                    vendorId = "POPBILL",
                    endpointHost = "popbill.linkhub.co.kr",
                    tlsVersion = "TLSv1.3",
                    tlsCipher = "TLS_AES_256_GCM_SHA384",
                    serverCertAlg = "RSA-2048",
                    httpStatus = 200,
                    latencyMs = 45,
                    vendorReceipt = mapOf("code" to 1),
                )
            }.code,
        )
        assertEquals(
            "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
            assertFailsWith<Layer0Error> {
                outboxGateway.dispatchAndFinalize(
                    claimed = targetClaim,
                    outboundRequestPayload = mapOf("popbillSecretKey" to "live_secret_dummy", "draftSha" to draftXml.sha256),
                    vendorId = "PORTAL_STAGING",
                    endpointHost = "portal-staging.local",
                    tlsVersion = "TLSv1.3",
                    tlsCipher = "TLS_AES_256_GCM_SHA384",
                    serverCertAlg = "RSA-2048",
                    httpStatus = 200,
                    latencyMs = 45,
                    vendorReceipt = mapOf("code" to 1),
                )
            }.code,
        )
        assertEquals(
            "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
            assertFailsWith<Layer0Error> {
                outboxGateway.dispatchAndFinalize(
                    claimed = targetClaim.copy(targetChannel = "POPBILL_ETAX_SL03"),
                    outboundRequestPayload = mapOf("mgtKey" to targetClaim.exportBatchKey),
                    vendorId = "PORTAL_STAGING",
                    endpointHost = "portal-staging.local",
                    tlsVersion = "TLSv1.3",
                    tlsCipher = "TLS_AES_256_GCM_SHA384",
                    serverCertAlg = "RSA-2048",
                    httpStatus = 200,
                    latencyMs = 45,
                    vendorReceipt = mapOf("code" to 1),
                )
            }.code,
        )
        for ((host, ch, extraPayload) in listOf(
            Triple("api.linkhub.co.kr", "TAX_INVOICE_DRAFT_XML", emptyMap<String, Any?>()),
            Triple("api.nts.go.kr", "TAX_INVOICE_DRAFT_XML", emptyMap<String, Any?>()),
            Triple("www.esero.go.kr", "TAX_INVOICE_DRAFT_XML", emptyMap<String, Any?>()),
            Triple("portal-staging.local", "POPBILL_LIVE", emptyMap<String, Any?>()),
            Triple("portal-staging.local", "TAX_INVOICE_DRAFT_XML", mapOf("popbillApiKey" to "live_key")),
            Triple("portal-staging.local", "TAX_INVOICE_DRAFT_XML", mapOf("linkhubSecretKey" to "live_sec")),
            Triple("portal-staging.local", "TAX_INVOICE_DRAFT_XML", mapOf("xml" to "<Invoice><Signature><SignedInfo/></Signature></Invoice>")),
        )) {
            assertEquals(
                "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
                assertFailsWith<Layer0Error> {
                    outboxGateway.dispatchAndFinalize(
                        claimed = targetClaim.copy(targetChannel = ch),
                        outboundRequestPayload = mapOf("mgtKey" to targetClaim.exportBatchKey) + extraPayload,
                        vendorId = "PORTAL_STAGING",
                        endpointHost = host,
                        tlsVersion = "TLSv1.3",
                        tlsCipher = "TLS_AES_256_GCM_SHA384",
                        serverCertAlg = "RSA-2048",
                        httpStatus = 200,
                        latencyMs = 45,
                        vendorReceipt = mapOf("code" to 1),
                    )
                }.code,
            )
        }

        // Read-only tenant metadata (without live signing cert) AND inbound Popbill webhook verification keep working!
        outboxGateway.registerHometaxTenantReadiness(mainEntity, "1234567890", deptUserVerified = true, signingCertValid = false, certExpireDate = null)
        AspWebhookVerifier.verifyPopbillWebhook("54.180.62.221", "1234567890", "1234567890", "wh_read_tok_1", "wh_read_tok_1")

        // TLSv1.2 rejected (FB-1.5 TLS 1.3 only) on customer-portal draft staging rail.
        assertEquals(
            "ERR_TLS_VERSION_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                outboxGateway.dispatchAndFinalize(
                    claimed = targetClaim,
                    outboundRequestPayload = mapOf("draftSha256" to draftXml.sha256, "format" to draftXml.format),
                    vendorId = "PORTAL_STAGING",
                    endpointHost = "portal-staging.local",
                    tlsVersion = "TLSv1.2",
                    tlsCipher = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                    serverCertAlg = "RSA-2048",
                    httpStatus = 200,
                    latencyMs = 45,
                    vendorReceipt = mapOf("code" to 1),
                )
            }.code,
        )

        // Simulate worker-A crash: wait for 1s lease to expire, worker-B reclaims (attempt=2) and dispatches unsigned portal draft.
        Thread.sleep(1_250)
        val reclaimed = outboxGateway.claimNext(mainEntity, "worker-B-recovery", leaseTtlSeconds = 30L)
        assertNotNull(reclaimed)
        assertEquals(sl03ForLease.outboxId, reclaimed.outboxId)
        assertEquals(2, reclaimed.dispatchAttempts)
        outboxGateway.dispatchAndFinalize(
            claimed = reclaimed,
            outboundRequestPayload = mapOf("draftSha256" to draftXml.sha256, "format" to draftXml.format, "mode" to "PHASE1_UNSIGNED_DRAFT"),
            vendorId = "PORTAL_STAGING",
            endpointHost = "portal-staging.local",
            tlsVersion = "TLSv1.3",
            tlsCipher = "TLS_AES_256_GCM_SHA384",
            serverCertAlg = "RSA-2048",
            httpStatus = 200,
            latencyMs = 42,
            vendorReceipt = mapOf("portalDraftStaged" to true),
        )
        // Worker-A wakes up with stale attempt=1 -> fails closed with ERR_OUTBOX_LEASE_FENCE_LOST!
        assertEquals(
            "ERR_OUTBOX_LEASE_FENCE_LOST",
            assertFailsWith<Layer0Error> {
                writeGate.outboxFinalize(targetClaim.outboxId, "worker-A-crash", 1, "DISPATCHED", mapOf("stale" to true))
            }.code,
        )

        // 5. r2d Pre-VAT Cascade Unwind: State (i) HELD_BY_UNWIND + State (ii) HOLD_UNWIND + Pre-NTS <14:30 KST.
        val sl03UnwindTarget = coreService.postArSalesInvoice(
            ArSalesInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 22),
                attributedPeriod = periodNov,
                counterpartyId = "CUST_UNWIND_01",
                supplyAmountKrw = 900_000L,
            ),
        )
        // Stage a downstream proposal linked to the same record_id so State (i) freezes it to HELD_BY_UNWIND.
        val rootRecordId = writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement("SELECT record_id FROM public.event WHERE event_id = ?").use { ps ->
                ps.setObject(1, sl03UnwindTarget.eventId)
                ps.executeQuery().use { rs -> rs.next(); rs.getObject(1) as UUID }
            }
        }
        val downstreamProposal = writeGate.submit(
            SubmitBundle(
                entityId = mainEntity,
                actor = apStaff,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_SL03_AR_SALES,
                recordType = "fin.ar_sales_invoice",
                recordId = rootRecordId,
                occurredOn = LocalDate.of(2026, 11, 22),
                attributedPeriod = periodNov,
                stageAsProposal = true,
                uiLaneLabel = "5C",
                compartmentId = "FINANCE",
                payload = mapOf("note_ref" to "downstream_amend_draft"),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("UPDATE public.staged_proposal SET linked_event_id = ? WHERE proposal_id = ?").use { ps ->
                ps.setObject(1, sl03UnwindTarget.eventId)
                ps.setObject(2, downstreamProposal.stagedProposalId!!)
                ps.executeUpdate()
            }
            conn.commit()
        }

        val kst10Am = ZonedDateTime.of(2026, 11, 23, 10, 0, 0, 0, ZoneId.of("Asia/Seoul")).toInstant()
        val unwindRes = unwindEngine.executePreVatCascadeUnwind(
            entityId = mainEntity,
            rootEventId = sl03UnwindTarget.eventId,
            rootEventPeriod = periodNov,
            actor = finMgr,
            unwindPeriod = periodNov,
            unwindReasonCode = "UNIT_PRICE_ERROR_PRE_NTS",
            nowUtc = kst10Am,
        )
        assertTrue(downstreamProposal.stagedProposalId!! in unwindRes.heldProposalIds)
        assertTrue(sl03UnwindTarget.outboxId in unwindRes.heldOutboxIds)
        assertEquals(EtaxUnwindAction.DRAFT_CANCELLED_LOCAL, unwindRes.etaxAction)
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement("SELECT nts_state FROM l1_acct.vat_invoice_registry WHERE invoice_id = ?").use { ps ->
                ps.setObject(1, sl03UnwindTarget.invoiceId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("DRAFT_CANCELLED", rs.getString("nts_state"))
                }
            }
        }

        // Verify outbox row is HOLD_UNWIND and blocked from dispatch/export (ERR_OUTBOX_HOLD_UNWIND_FROZEN).
        assertEquals(
            "ERR_OUTBOX_HOLD_UNWIND_FROZEN",
            assertFailsWith<Layer0Error> {
                writeGate.outboxFinalize(sl03UnwindTarget.outboxId, "any-worker", 1, "DISPATCHED", mapOf("x" to 1))
            }.code,
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val propStatus = conn.prepareStatement("SELECT status FROM public.staged_proposal WHERE proposal_id = ?").use { ps ->
                ps.setObject(1, downstreamProposal.stagedProposalId)
                ps.executeQuery().use { rs -> rs.next(); rs.getString(1) }
            }
            assertEquals("HELD_BY_UNWIND", propStatus)

            assertEquals(
                "ERR_OUTBOX_HOLD_UNWIND_FROZEN",
                assertFailsWith<Layer0Error> {
                    UnsignedBankTransferExporter.generateUnsignedBulkTransferFile(
                        conn, mainEntity, KoreanBankTemplate.KB, "PAY-HELD", sl03UnwindTarget.outboxId,
                        listOf(BankPayoutLine("VENDOR_PAY_1", "004", "123-***-456", "sha256:bm_hash_1", 100_000L, "공급사A", "당사", "REF-H")),
                    )
                }.code,
            )
        }

        // 6. r2d State (iii): Post-cash settlement hard-blocks automatic 역분개 (ERR_UNWIND_CASH_ALREADY_DISPATCHED) + stages 5D recovery!
        val apPaid = coreService.postApVoucher(
            ApVoucherRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 24),
                attributedPeriod = periodNov,
                counterpartyId = "VENDOR_CASH_PAID",
                contractId = "CTR_CASH_PAID",
                supplyAmountKrw = 800_000L,
                threeWayMatch = ThreeWayMatchInput(80_000L, 10L, 10L, 80_000L, 10L),
            ),
        )
        coreService.recordApCashDisbursement(
            entityId = mainEntity,
            actor = treasury,
            occurredOn = LocalDate.of(2026, 11, 25),
            attributedPeriod = periodNov,
            counterpartyId = "VENDOR_CASH_PAID",
            amountKrw = apPaid.totalPayableKrw,
            apLegPeriod = periodNov,
            apLegId = apPaid.apLegId,
        )
        assertEquals(
            "ERR_UNWIND_CASH_ALREADY_DISPATCHED",
            assertFailsWith<Layer0Error> {
                unwindEngine.executePreVatCascadeUnwind(
                    entityId = mainEntity,
                    rootEventId = apPaid.eventId,
                    rootEventPeriod = periodNov,
                    actor = cfo,
                    unwindPeriod = periodNov,
                    unwindReasonCode = "LATE_DUPLICATE_DETECTED",
                )
            }.code,
        )
        val recovery = unwindEngine.stagePostCashRecoveryProposal(
            entityId = mainEntity,
            actor = cfo,
            counterpartyId = "VENDOR_CASH_PAID",
            recoveryAmountKrw = apPaid.totalPayableKrw,
            exportBatchKeysToRecall = listOf("PAY-BATCH-20261125-01"),
            attributedPeriod = periodNov,
        )
        assertEquals("STOP_BANK_TRANSMISSION_RECALL_CMS", recovery.alertCode)
        assertEquals(880_000L, recovery.recoveryAmountKrw)
    }

    @Test(dependsOnMethods = ["test06Spec11CustodyFirewallCrashLeaseUnsignedBankExportAndR2dPreVatUnwind"])
    fun test07Fb13JeongyeolHardBlockRolling24h30dSplittingConcurrencyAndEmptyFilterAuthz() {
        // 1. Deterministic HARD_BLOCK on agent 전결 (ERR_AGENT_NO_JEONGYEOL) — never soft warning.
        assertEquals(
            "ERR_AGENT_NO_JEONGYEOL",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = aiAgent,
                        occurredOn = LocalDate.of(2026, 12, 1),
                        attributedPeriod = periodDec,
                        counterpartyId = "VENDOR_AGENT_TRY",
                        contractId = "CTR_AG_1",
                        supplyAmountKrw = 100_000L,
                        threeWayMatch = ThreeWayMatchInput(10_000L, 10L, 10L, 10_000L, 10L),
                    ),
                )
            }.code,
        )

        // 2. Maker != Checker on BOTH person_token_id and cross-entity principal_key_id.
        assertEquals(
            "ERR_MAKER_CHECKER_VIOLATION",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 12, 1),
                        attributedPeriod = periodDec,
                        counterpartyId = "VENDOR_MC_1",
                        contractId = "CTR_MC_1",
                        supplyAmountKrw = 100_000L,
                        threeWayMatch = ThreeWayMatchInput(10_000L, 10L, 10L, 10_000L, 10L),
                        makerPersonTokenId = finMgr.personTokenId,
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 12, 1),
                        attributedPeriod = periodDec,
                        counterpartyId = "VENDOR_MC_2",
                        contractId = "CTR_MC_2",
                        supplyAmountKrw = 100_000L,
                        threeWayMatch = ThreeWayMatchInput(10_000L, 10L, 10L, 10_000L, 10L),
                        makerPersonTokenId = "other_person_tok",
                        makerPrincipalKeyId = finMgr.principalKeyId,
                    ),
                )
            }.code,
        )

        // 3. Single-tx deterministic 전결 cap HARD_BLOCK (> 10,000,000 KRW).
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 12, 1),
                        attributedPeriod = periodDec,
                        counterpartyId = "VENDOR_CAP_1",
                        contractId = "CTR_CAP_1",
                        supplyAmountKrw = 9_500_000L, // +10% VAT = 10,450,000 > 10,000,000 single cap
                        threeWayMatch = ThreeWayMatchInput(950_000L, 10L, 10L, 950_000L, 10L),
                    ),
                )
            }.code,
        )

        // 4. Hard rolling 24h (counterparty, contract) splitting block (쪼개기 결재 차단; cap = 15M).
        val baseTs24h = maxOf(Instant.parse("2026-12-02T01:00:00Z"), Instant.ofEpochSecond(Instant.now().epochSecond + 3_600L))
        monotonicBaseUtc = baseTs24h
        coreService.postApVoucher(
            ApVoucherRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 12, 2),
                attributedPeriod = periodDec,
                counterpartyId = "VENDOR_SPLIT_24H",
                contractId = "CTR_SPLIT_24H",
                supplyAmountKrw = 6_000_000L, // 6.6M total (< 10M single cap)
                threeWayMatch = ThreeWayMatchInput(600_000L, 10L, 10L, 600_000L, 10L),
                nowUtc = baseTs24h,
            ),
        )
        coreService.postApVoucher(
            ApVoucherRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 12, 2),
                attributedPeriod = periodDec,
                counterpartyId = "VENDOR_SPLIT_24H",
                contractId = "CTR_SPLIT_24H",
                supplyAmountKrw = 6_000_000L, // 13.2M cumulative in 24h (<= 15M)
                threeWayMatch = ThreeWayMatchInput(600_000L, 10L, 10L, 600_000L, 10L),
                nowUtc = baseTs24h.plusSeconds(3_600),
            ),
        )
        // 3rd split invoice of 3.3M pushes 24h cumulative to 16.5M > 15M -> HARD BLOCK!
        val split24hErr = assertFailsWith<Layer0Error> {
            coreService.postApVoucher(
                ApVoucherRequest(
                    entityId = mainEntity,
                    actor = finMgr,
                    occurredOn = LocalDate.of(2026, 12, 2),
                    attributedPeriod = periodDec,
                    counterpartyId = "VENDOR_SPLIT_24H",
                    contractId = "CTR_SPLIT_24H",
                    supplyAmountKrw = 3_000_000L,
                    threeWayMatch = ThreeWayMatchInput(300_000L, 10L, 10L, 300_000L, 10L),
                    nowUtc = baseTs24h.plusSeconds(7_200),
                ),
            )
        }
        assertEquals("ERR_TRANSACTION_SPLITTING_BLOCKED", split24hErr.code)

        // Agent proposing a split draft (isBindingApproval=false) ALSO triggers HIGH_SEV_AI_SPLITTING_DEFECT!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            val aiSplitErr = assertFailsWith<Layer0Error> {
                JeongyeolAndSplittingGuard.assertAuthorityAndNoSplitting(
                    conn = conn,
                    req = JeongyeolCheckRequest(
                        entityId = mainEntity,
                        actor = aiAgent,
                        packId = Layer1AccountingModule.PACK_ID_FINANCE,
                        recordType = "fin.ap_voucher",
                        amount = MinorAmount(3_300_000L, "KRW", 0),
                        counterpartyId = "VENDOR_SPLIT_24H",
                        contractId = "CTR_SPLIT_24H",
                        isBindingApproval = false,
                        nowUtc = baseTs24h.plusSeconds(7_500),
                    ),
                )
            }
            assertEquals("ERR_TRANSACTION_SPLITTING_BLOCKED", aiSplitErr.code)
            assertTrue(aiSplitErr.message.contains("HIGH_SEV_AI_SPLITTING_DEFECT"))
            conn.rollback()
        }

        // 5. Hard rolling 30d (counterparty, contract) splitting block (cap = 25M across multi-week splits).
        val day1 = baseTs24h.plusSeconds(86_400L)
        coreService.postApVoucher(
            ApVoucherRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 12, 3),
                attributedPeriod = periodDec,
                counterpartyId = "VENDOR_SPLIT_30D",
                contractId = "CTR_SPLIT_30D",
                supplyAmountKrw = 9_000_000L, // 9.9M
                threeWayMatch = ThreeWayMatchInput(900_000L, 10L, 10L, 900_000L, 10L),
                nowUtc = day1,
            ),
        )
        coreService.postApVoucher(
            ApVoucherRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 12, 13),
                attributedPeriod = periodDec,
                counterpartyId = "VENDOR_SPLIT_30D",
                contractId = "CTR_SPLIT_30D",
                supplyAmountKrw = 9_000_000L, // 19.8M in 30d (only 9.9M in 24h)
                threeWayMatch = ThreeWayMatchInput(900_000L, 10L, 10L, 900_000L, 10L),
                nowUtc = day1.plusSeconds(10L * 86_400L),
            ),
        )
        // Day 23: 6.6M -> 24h sum is only 6.6M (<15M), but 30d cumulative is 26.4M > 25M -> HARD BLOCK!
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 12, 23),
                        attributedPeriod = periodDec,
                        counterpartyId = "VENDOR_SPLIT_30D",
                        contractId = "CTR_SPLIT_30D",
                        supplyAmountKrw = 6_000_000L,
                        threeWayMatch = ThreeWayMatchInput(600_000L, 10L, 10L, 600_000L, 10L),
                        nowUtc = day1.plusSeconds(20L * 86_400L),
                    ),
                )
            }.code,
        )
        // Day 35 (2027-01-07): Day 1 spend aged out of rolling 30d window -> 9.9M + 6.6M = 16.5M <= 25M -> succeeds!
        val agedOutOk = coreService.postApVoucher(
            ApVoucherRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2027, 1, 7),
                attributedPeriod = periodJan27,
                counterpartyId = "VENDOR_SPLIT_30D",
                contractId = "CTR_SPLIT_30D",
                supplyAmountKrw = 6_000_000L,
                threeWayMatch = ThreeWayMatchInput(600_000L, 10L, 10L, 600_000L, 10L),
                nowUtc = day1.plusSeconds(35L * 86_400L),
            ),
        )
        assertEquals(6_600_000L, agedOutOk.totalPayableKrw)

        // 6. Concurrent splitting race test: 6 threads race 5.5M vouchers on same (counterparty, contract) vs 15M cap.
        // At most 2 can succeed (11M <= 15M); remaining 4 MUST fail closed with ERR_TRANSACTION_SPLITTING_BLOCKED!
        val raceTs = day1.plusSeconds(38L * 86_400L)
        val pool = Executors.newFixedThreadPool(6)
        val startLatch = CountDownLatch(1)
        val doneLatch = CountDownLatch(6)
        val successes = AtomicInteger(0)
        val splitBlocks = AtomicInteger(0)
        val unexpected = CopyOnWriteArrayList<String>()
        for (i in 0 until 6) {
            pool.submit {
                try {
                    startLatch.await()
                    coreService.postApVoucher(
                        ApVoucherRequest(
                            entityId = mainEntity,
                            actor = finMgr,
                            occurredOn = LocalDate.of(2027, 1, 10),
                            attributedPeriod = periodJan27,
                            counterpartyId = "VENDOR_RACE_SPLIT",
                            contractId = "CTR_RACE_SPLIT",
                            supplyAmountKrw = 5_000_000L, // 5.5M total
                            threeWayMatch = ThreeWayMatchInput(500_000L, 10L, 10L, 500_000L, 10L),
                            nowUtc = raceTs,
                        ),
                    )
                    successes.incrementAndGet()
                } catch (e: Layer0Error) {
                    if (e.code == "ERR_TRANSACTION_SPLITTING_BLOCKED") {
                        splitBlocks.incrementAndGet()
                    } else {
                        unexpected.add("Layer0Error(${e.code}): ${e.message}")
                    }
                } catch (t: Throwable) {
                    unexpected.add("${t.javaClass.simpleName}: ${t.message}")
                } finally {
                    doneLatch.countDown()
                }
            }
        }
        startLatch.countDown()
        assertTrue(doneLatch.await(30, TimeUnit.SECONDS))
        pool.shutdownNow()
        assertTrue(unexpected.isEmpty(), "Unexpected race errors: $unexpected")
        assertEquals(2, successes.get())
        assertEquals(4, splitBlocks.get())

        // 7. Fail-closed ERR_AUTHZ_EMPTY_FILTER tested BOTH flag-ON and flag-OFF + Staff AI session scope pins.
        assertEquals(
            "ERR_AUTHZ_EMPTY_FILTER",
            assertFailsWith<Layer0Error> {
                JeongyeolAndSplittingGuard.assertNonEmptyAuthzFilter(emptyList(), mapOf("staff_ai_enabled" to true), "staff_ai_enabled")
            }.code,
        )
        assertEquals(
            "ERR_AUTHZ_EMPTY_FILTER",
            assertFailsWith<Layer0Error> {
                JeongyeolAndSplittingGuard.assertNonEmptyAuthzFilter(emptyList(), mapOf("staff_ai_enabled" to false), "staff_ai_enabled")
            }.code,
        )
        assertEquals(
            "ERR_AUTHZ_EMPTY_FILTER",
            assertFailsWith<Layer0Error> {
                JeongyeolAndSplittingGuard.assertNonEmptyAuthzFilter(listOf("*"), mapOf("staff_ai_enabled" to false), "staff_ai_enabled")
            }.code,
        )
        assertEquals(
            "ERR_AUTHZ_EMPTY_FILTER",
            assertFailsWith<Layer0Error> {
                JeongyeolAndSplittingGuard.assertStaffAiSessionScope(
                    StaffAiSessionScope(
                        entityId = mainEntity,
                        sessionMode = StaffAiSessionMode.WRITE_OR_DRAFT,
                        pinnedEntityIds = setOf(mainEntity),
                        workUnitIds = setOf("*"),
                        allowedCompartments = setOf("FINANCE"),
                    ),
                )
            }.code,
        )
        // Staff AI multi-entity blocked always.
        assertEquals(
            "ERR_STAFF_AI_MULTI_ENTITY_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                JeongyeolAndSplittingGuard.assertStaffAiSessionScope(
                    StaffAiSessionScope(
                        entityId = mainEntity,
                        sessionMode = StaffAiSessionMode.READ_ONLY_QUERY,
                        pinnedEntityIds = setOf(mainEntity, unconfigEntity),
                        workUnitIds = setOf("WU_FIN"),
                        allowedCompartments = setOf("FINANCE"),
                        isCfoCrossDepartmentRead = true,
                    ),
                )
            }.code,
        )
        // Staff AI write/draft pinned strictly to 1 work_unit_id.
        assertEquals(
            "ERR_STAFF_AI_WRITE_MULTI_WORK_UNIT_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                JeongyeolAndSplittingGuard.assertStaffAiSessionScope(
                    StaffAiSessionScope(
                        entityId = mainEntity,
                        sessionMode = StaffAiSessionMode.WRITE_OR_DRAFT,
                        pinnedEntityIds = setOf(mainEntity),
                        workUnitIds = setOf("WU_FIN", "WU_SALES"),
                        allowedCompartments = setOf("FINANCE"),
                    ),
                )
            }.code,
        )
        // Staff AI read-only cross-department CFO query within 1 entity ALLOWED!
        JeongyeolAndSplittingGuard.assertStaffAiSessionScope(
            StaffAiSessionScope(
                entityId = mainEntity,
                sessionMode = StaffAiSessionMode.READ_ONLY_QUERY,
                pinnedEntityIds = setOf(mainEntity),
                workUnitIds = setOf("WU_FIN", "WU_SALES", "WU_PLANT"),
                allowedCompartments = setOf("FINANCE", "PLANT"),
                isCfoCrossDepartmentRead = true,
            ),
        )
    }

    @Test(dependsOnMethods = ["test07Fb13JeongyeolHardBlockRolling24h30dSplittingConcurrencyAndEmptyFilterAuthz"])
    fun test08BlindQaAdversarialSecurityMathAndAtomicityRegressions() {
        val periodJul = PeriodId("2026-07")
        val periodAug = PeriodId("2026-08")
        val qaTsBase = maxOf(Instant.parse("2027-01-12T01:00:00Z"), monotonicBaseUtc.plusSeconds(41L * 86_400L))

        // B-02: Atomic period lock enforcement across ALL Layer-1 services + monotonic forward transition guard.
        // Note: periodSep (2026-09) is permanently FILED_LOCKED from test02.
        assertEquals(
            "ERR_PERIOD_FILED_LOCKED",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 9, 20),
                        attributedPeriod = periodSep,
                        counterpartyId = "V_LOCKED",
                        contractId = "CTR_LOCKED",
                        supplyAmountKrw = 100_000L,
                        threeWayMatch = ThreeWayMatchInput(10_000L, 10L, 10L, 10_000L, 10L),
                        nowUtc = qaTsBase,
                    ),
                )
            }.code,
        )
        fxService.recordOfficialFxRate(OfficialFxRate(LocalDate.of(2026, 9, 20), "USD", ScaledDecimal(138_550L, 2)))
        assertEquals(
            "ERR_PERIOD_FILED_LOCKED",
            assertFailsWith<Layer0Error> {
                fxService.postForeignApInvoice(
                    ForeignApInvoiceRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 9, 20),
                        attributedPeriod = periodSep,
                        counterpartyId = "V_FX_LOCKED",
                        foreignAmount = MinorAmount(100_000L, "USD", 2),
                        nowUtc = qaTsBase,
                    ),
                )
            }.code,
        )
        // First receive late GRN for test03's out-of-order item (SKU_TX03A_NEG -10 in clearing bin).
        inventoryService.recordInventoryReceipt(
            PhysicalInventoryMovementRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 25),
                attributedPeriod = periodNov,
                itemId = "SKU_TX03A_NEG",
                lotId = "LOT_NEG",
                qty = 10L,
                totalCostKrw = 100_000L,
                nowUtc = qaTsBase,
            ),
            postStatutoryPurchaseEntry = true,
        )
        // Before clearing the provisional clearing bin, closing SKU_TX03A_NEG MUST fail closed.
        assertEquals(
            "ERR_UNRESOLVED_NEGATIVE_STOCK_BEFORE_CLOSE",
            assertFailsWith<Layer0Error> {
                inventoryService.runMonthEndCogsAndStockCountClose(
                    entityId = mainEntity,
                    actor = finMgr,
                    itemId = "SKU_TX03A_NEG",
                    attributedPeriod = periodNov,
                    closingDate = LocalDate.of(2026, 11, 30),
                    physicalCountedQty = 0L,
                    nowUtc = qaTsBase,
                )
            }.code,
        )
        // Clear provisional negative bin -> now balance in 99100_INVENTORY_CLEARING_BIN == 0 and close succeeds!
        inventoryService.clearProvisionalNegativeBin(
            entityId = mainEntity,
            actor = finMgr,
            itemId = "SKU_TX03A_NEG",
            lotId = "LOT_NEG",
            qty = 10L,
            occurredOn = LocalDate.of(2026, 11, 26),
            attributedPeriod = periodNov,
            nowUtc = qaTsBase,
        )
        val negClearedClose = inventoryService.runMonthEndCogsAndStockCountClose(
            entityId = mainEntity,
            actor = finMgr,
            itemId = "SKU_TX03A_NEG",
            attributedPeriod = periodNov,
            closingDate = LocalDate.of(2026, 11, 30),
            physicalCountedQty = 0L,
            nowUtc = qaTsBase,
        )
        assertEquals(100_000L, negClearedClose.calculation.cogsKrw)
        assertEquals(0L, negClearedClose.calculation.finalEndingCostKrw)
        coreService.transitionPeriodState(mainEntity, "STATUTORY", periodJul, "CLOSED_CORRECTION_WINDOW", cfo, qaTsBase)
        assertEquals(
            "ERR_INVALID_PERIOD_TRANSITION",
            assertFailsWith<Layer0Error> {
                coreService.transitionPeriodState(mainEntity, "STATUTORY", periodJul, "OPEN", apStaff, qaTsBase)
            }.code,
        )
        assertEquals(
            "ERR_INVALID_PERIOD_TRANSITION",
            assertFailsWith<Layer0Error> {
                coreService.transitionPeriodState(mainEntity, "STATUTORY", periodJul, "OPEN", cfo, qaTsBase)
            }.code,
        )
        assertEquals(
            "ERR_PERIOD_CLOSED_FOR_ROUTINE_POST",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 7, 15),
                        attributedPeriod = periodJul,
                        counterpartyId = "V_CLOSED_WIN",
                        contractId = "CTR_CLOSED_WIN",
                        supplyAmountKrw = 100_000L,
                        threeWayMatch = ThreeWayMatchInput(10_000L, 10L, 10L, 10_000L, 10L),
                        nowUtc = qaTsBase,
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_PERIOD_CLOSED_FOR_ROUTINE_POST",
            assertFailsWith<Layer0Error> {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = mainEntity,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 7, 20),
                        attributedPeriod = periodJul,
                        legs = listOf(
                            LedgerLegInput(
                                compartmentId = "FINANCE",
                                accountOrBinId = KoreanAccounts.CASH_BANK,
                                amount = MinorAmount(10_000L, "KRW", 0),
                            ),
                            LedgerLegInput(
                                compartmentId = "FINANCE",
                                accountOrBinId = KoreanAccounts.SALES_REVENUE,
                                amount = MinorAmount(-10_000L, "KRW", 0),
                            ),
                        ),
                        nowUtc = qaTsBase,
                    ),
                )
            }.code,
        )

        // B-03: All 7 FB-1.3 authority & splitting bypass regressions.
        // 1) Unauthorized human seat (SEAT_AP_STAFF has no b3a_authority_matrix row) fails closed.
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = apStaff,
                        occurredOn = LocalDate.of(2026, 8, 5),
                        attributedPeriod = periodAug,
                        counterpartyId = "V_UNAUTH_SEAT",
                        contractId = "CTR_UNAUTH",
                        supplyAmountKrw = 100_000L,
                        threeWayMatch = ThreeWayMatchInput(10_000L, 10L, 10L, 10_000L, 10L),
                        nowUtc = qaTsBase,
                    ),
                )
            }.code,
        )
        // 2) Omitted actor.principalKeyId (null) STILL catches cross-entity self-approval via t1_seat_holding!
        val finMgrNoPrincipal = finMgr.copy(principalKeyId = null)
        assertEquals(
            "ERR_CROSS_ENTITY_MAKER_EQUALS_CHECKER",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgrNoPrincipal,
                        occurredOn = LocalDate.of(2026, 8, 5),
                        attributedPeriod = periodAug,
                        counterpartyId = "V_OMIT_PKEY",
                        contractId = "CTR_OMIT_PKEY",
                        supplyAmountKrw = 100_000L,
                        threeWayMatch = ThreeWayMatchInput(10_000L, 10L, 10L, 10_000L, 10L),
                        makerPersonTokenId = "different_person",
                        makerPrincipalKeyId = finMgr.principalKeyId,
                        nowUtc = qaTsBase,
                    ),
                )
            }.code,
        )
        // 3) Blank contractId buckets into __NO_CONTRACT__ and STILL blocks 24h splitting; whitespace cannot evade!
        coreService.postApVoucher(
            ApVoucherRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 8, 6),
                attributedPeriod = periodAug,
                counterpartyId = "V_BLANK_CTR",
                contractId = "",
                supplyAmountKrw = 8_000_000L, // 8.8M total
                threeWayMatch = ThreeWayMatchInput(800_000L, 10L, 10L, 800_000L, 10L),
                nowUtc = qaTsBase,
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 8, 6),
                        attributedPeriod = periodAug,
                        counterpartyId = " V_BLANK_CTR ",
                        contractId = "   ",
                        supplyAmountKrw = 7_000_000L, // +7.7M -> 16.5M > 15M 24h cap!
                        threeWayMatch = ThreeWayMatchInput(700_000L, 10L, 10L, 700_000L, 10L),
                        nowUtc = qaTsBase.plusSeconds(60),
                    ),
                )
            }.code,
        )
        // 4) Passing rollingWindowDays = 1 CANNOT shrink the 30-day rolling cap, nor can backdated nowUtc!
        val split30Base = qaTsBase.plusSeconds(3_600)
        coreService.postApVoucher(
            ApVoucherRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 8, 7),
                attributedPeriod = periodAug,
                counterpartyId = "V_WIN_EVADE",
                contractId = "CTR_WIN_EVADE",
                supplyAmountKrw = 9_000_000L, // 9.9M
                threeWayMatch = ThreeWayMatchInput(900_000L, 10L, 10L, 900_000L, 10L),
                nowUtc = split30Base,
            ),
        )
        coreService.postApVoucher(
            ApVoucherRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 8, 12),
                attributedPeriod = periodAug,
                counterpartyId = "V_WIN_EVADE",
                contractId = "CTR_WIN_EVADE",
                supplyAmountKrw = 9_000_000L, // 19.8M in 30d
                threeWayMatch = ThreeWayMatchInput(900_000L, 10L, 10L, 900_000L, 10L),
                nowUtc = split30Base.plusSeconds(5L * 86_400L),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 8, 17),
                        attributedPeriod = periodAug,
                        counterpartyId = "V_WIN_EVADE",
                        contractId = "CTR_WIN_EVADE",
                        supplyAmountKrw = 6_000_000L, // 26.4M > 25M 30d cap!
                        threeWayMatch = ThreeWayMatchInput(600_000L, 10L, 10L, 600_000L, 10L),
                        rollingWindowDays = 1, // Hostile attempt to shrink 30d cap to 1d
                        nowUtc = split30Base.plusSeconds(10L * 86_400L),
                    ),
                )
            }.code,
        )
        // Hostile backdated nowUtc (-60 days) clamped forward by WriteGate + guard -> still blocked!
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 8, 17),
                        attributedPeriod = periodAug,
                        counterpartyId = "V_WIN_EVADE",
                        contractId = "CTR_WIN_EVADE",
                        supplyAmountKrw = 6_000_000L,
                        threeWayMatch = ThreeWayMatchInput(600_000L, 10L, 10L, 600_000L, 10L),
                        nowUtc = split30Base.minusSeconds(60L * 86_400L),
                    ),
                )
            }.code,
        )
        // 5) Cross-currency foreign AP normalized to KRW functional cap: $8,000 USD (~11.08M KRW > 10M cap) fails closed!
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                fxService.postForeignApInvoice(
                    ForeignApInvoiceRequest(
                        entityId = mainEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 11, 10),
                        attributedPeriod = periodNov,
                        counterpartyId = "V_FX_CAP_OVER",
                        foreignAmount = MinorAmount(800_000L, "USD", 2),
                        nowUtc = split30Base.plusSeconds(11L * 86_400L),
                    ),
                )
            }.code,
        )

        // M-03: Sub-cent $5,000.001 threshold exact detection + JPY per-100 AP & revaluation + stale closing rate fail-closed + opening reversal!
        val subCentOver = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "SUPPLIER_SUBCENT_USD",
                foreignAmount = MinorAmount(5_000_001L, "USD", 3), // $5,000.001 > $5,000.00!
                nowUtc = split30Base.plusSeconds(11L * 86_400L),
            ),
        )
        assertTrue(subCentOver.triggeredForeignExchangeActAlert)
        assertEquals(500_001L, subCentOver.usdEquivCents)
        assertNotNull(subCentOver.unsignedExportPack)

        // JPY per-100 (basisUnit=100): ¥760,000 @ 915.40 KRW/100 JPY = 6,957,040 KRW (~$5,021.33 > $5,000.00)
        val jpyOver = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                counterpartyId = "SUPPLIER_JPY_01",
                foreignAmount = MinorAmount(760_000L, "JPY", 0),
                nowUtc = split30Base.plusSeconds(11L * 86_400L),
            ),
        )
        assertEquals(6_957_040L, jpyOver.krwFunctionalAmount)
        assertTrue(jpyOver.triggeredForeignExchangeActAlert)
        assertNotNull(jpyOver.unsignedExportPack)

        // Missing Dec closing rate MUST fail closed (ERR_FX_RATE_NOT_FOUND) instead of falling back to Nov closing rate!
        assertEquals(
            "ERR_FX_RATE_NOT_FOUND",
            assertFailsWith<Layer0Error> {
                fxService.runMonthEndFxRevaluation(
                    entityId = mainEntity,
                    actor = finMgr,
                    closingDate = LocalDate.of(2026, 12, 31),
                    attributedPeriod = periodDec,
                    nowUtc = split30Base.plusSeconds(11L * 86_400L),
                )
            }.code,
        )
        // Register Nov JPY closing rate (940.00/100 JPY -> 7,144,000 KRW -> AP loss 186,960 KRW) -> revalue -> opening-day reverse!
        fxService.recordOfficialFxRate(OfficialFxRate(LocalDate.of(2026, 11, 30), "JPY", ScaledDecimal(94_000L, 2), basisUnit = 100, isMonthEndClosing = true))
        val revalWithJpy = fxService.runMonthEndFxRevaluation(
            entityId = mainEntity,
            actor = finMgr,
            closingDate = LocalDate.of(2026, 11, 30),
            attributedPeriod = periodNov,
            nowUtc = split30Base.plusSeconds(11L * 86_400L),
        )
        assertNotNull(revalWithJpy.eventId)
        assertTrue(revalWithJpy.items.any { it.currencyCode == "JPY" && it.unrealizedGainOrLossKrw == -186_960L })
        val (revFxId, _) = fxService.reverseMonthEndFxRevaluation(
            entityId = mainEntity,
            actor = finMgr,
            originalRevalEventId = revalWithJpy.eventId!!,
            originalRevalPeriod = periodNov,
            reversalDate = LocalDate.of(2026, 12, 1),
            reversalPeriod = periodDec,
            nowUtc = split30Base.plusSeconds(11L * 86_400L),
        )
        assertNotNull(revFxId)

        // M-02: TX-03a double-close blocked + zero negative WH_MAIN rows + intra-month late-GRN FIFO/MA conservation!
        assertEquals(
            "ERR_TX03A_ALREADY_CLOSED_FOR_PERIOD",
            assertFailsWith<Layer0Error> {
                inventoryService.runMonthEndCogsAndStockCountClose(
                    entityId = mainEntity,
                    actor = finMgr,
                    itemId = "SKU_TX03A_LIVE",
                    attributedPeriod = periodNov,
                    closingDate = LocalDate.of(2026, 11, 30),
                    physicalCountedQty = 28L,
                    nowUtc = split30Base.plusSeconds(11L * 86_400L),
                )
            }.code,
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val negWhRows = conn.prepareStatement(
                "SELECT COUNT(*) FROM public.balance_current WHERE entity_id = ? AND book_id = 'PHYSICAL' AND account_or_bin_id = 'WH_MAIN' AND txn_balance < 0",
            ).use { ps ->
                ps.setString(1, mainEntity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(0, negWhRows, "WH_MAIN must have zero negative lot rows after stock-count shrinkage")
        }
        val lateGrnMovements = listOf(
            InventoryMovementRow(InventoryMovementKind.ISSUE, LocalDate.of(2026, 11, 2), 1L, "LOT_LATE", 10L, 0L),
            InventoryMovementRow(InventoryMovementKind.RECEIPT, LocalDate.of(2026, 11, 5), 2L, "LOT_LATE", 15L, 150_000L),
        )
        val lateFifo = InventoryCostingCalculator.computeMonthEndClose(InventoryValuationMethod.FIFO, lateGrnMovements, 5L)
        assertEquals(100_000L, lateFifo.cogsKrw)
        assertEquals(50_000L, lateFifo.finalEndingCostKrw)
        val lateMa = InventoryCostingCalculator.computeMonthEndClose(InventoryValuationMethod.MOVING_AVG, lateGrnMovements, 5L)
        assertEquals(100_000L, lateMa.cogsKrw)
        assertEquals(50_000L, lateMa.finalEndingCostKrw)

        // M-04: 3-way match 0-bps exact cross-multiplication + M:N settlement account/party guard + idempotent replay safety!
        val replayBundleId = UUID.randomUUID()
        val apFirst = coreService.postApVoucher(
            ApVoucherRequest(
                bundleId = replayBundleId,
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 8, 10),
                attributedPeriod = periodAug,
                counterpartyId = "V_REPLAY_1",
                contractId = "CTR_REPLAY_1",
                supplyAmountKrw = 100_000L,
                threeWayMatch = ThreeWayMatchInput(10_000L, 10L, 10L, 10_000L, 10L),
                nowUtc = split30Base.plusSeconds(12L * 86_400L),
            ),
        )
        val apReplay = coreService.postApVoucher(
            ApVoucherRequest(
                bundleId = replayBundleId,
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 8, 10),
                attributedPeriod = periodAug,
                counterpartyId = "V_REPLAY_1",
                contractId = "CTR_REPLAY_1",
                supplyAmountKrw = 100_000L,
                threeWayMatch = ThreeWayMatchInput(10_000L, 10L, 10L, 10_000L, 10L),
                nowUtc = split30Base.plusSeconds(12L * 86_400L),
            ),
        )
        assertEquals(apFirst.eventId, apReplay.eventId)
        assertEquals(apFirst.apLegId, apReplay.apLegId)
        // Cross-account settlement (AR cash receipt attempting to settle an AP leg) MUST fail closed!
        assertEquals(
            "ERR_SETTLEMENT_ACCOUNT_MISMATCH",
            assertFailsWith<Layer0Error> {
                coreService.applyCashReceipt(
                    entityId = mainEntity,
                    actor = finMgr,
                    occurredOn = LocalDate.of(2026, 8, 11),
                    attributedPeriod = periodAug,
                    counterpartyId = "V_REPLAY_1",
                    cashAmount = MinorAmount(110_000L, "KRW", 0),
                    allocations = listOf(SettlementAllocationTarget(periodAug, apFirst.apLegId, 110_000L, 110_000L)),
                    nowUtc = split30Base.plusSeconds(12L * 86_400L),
                )
            }.code,
        )

        // B-06: CSV row/formula injection, tampered bank code, non-human/non-2FA bank master blocked!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            assertEquals(
                "ERR_BANK_MASTER_REQUIRES_DUAL_HUMAN_OP",
                assertFailsWith<Layer0Error> {
                    UnsignedBankTransferExporter.registerDualHumanBankMaster(
                        conn, mainEntity, "V_NO2FA", "004", "sha256:h",
                        finMgr, cfo, true, "ACTIVE_CONTINUING", cfoPolicyActId,
                    )
                }.code,
            )
            assertEquals(
                "ERR_CSV_INJECTION_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    UnsignedBankTransferExporter.generateUnsignedBulkTransferFile(
                        conn, mainEntity, KoreanBankTemplate.KB, "PAY-INJ-1", null,
                        listOf(BankPayoutLine("VENDOR_PAY_1", "004", "123-***-456", "sha256:bm_hash_1", 100_000L, "공급사\n004,999,9999999,해커,당사,메모,R", "당사", "R1")),
                    )
                }.code,
            )
            assertEquals(
                "ERR_CSV_INJECTION_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    UnsignedBankTransferExporter.generateUnsignedBulkTransferFile(
                        conn, mainEntity, KoreanBankTemplate.KB, "PAY-INJ-2", null,
                        listOf(BankPayoutLine("VENDOR_PAY_1", "004", "123-***-456", "sha256:bm_hash_1", 100_000L, "=SUM(A1:A2)", "당사", "R1")),
                    )
                }.code,
            )
            assertEquals(
                "ERR_BANK_MASTER_HASH_MISMATCH",
                assertFailsWith<Layer0Error> {
                    UnsignedBankTransferExporter.generateUnsignedBulkTransferFile(
                        conn, mainEntity, KoreanBankTemplate.KB, "PAY-BANK-TAMPER", null,
                        listOf(BankPayoutLine("VENDOR_PAY_1", "088", "123-***-456", "sha256:bm_hash_1", 100_000L, "공급사A", "당사", "R1")),
                    )
                }.code,
            )
            conn.rollback()
        }

        // WR-01 Phase-1 Draft Unwind + Spec 11 §2.3 Post-14:30 KST r2d unwind on historical PHASE2_LIVE_ISSUANCE + B2 negative is_reversal allocation!
        val arPhase1DraftUnwind = coreService.postArSalesInvoice(
            ArSalesInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 8, 12),
                attributedPeriod = periodAug,
                counterpartyId = "CUST_AUG_DRAFT_UNWIND",
                supplyAmountKrw = 400_000L,
                issueDate = LocalDate.of(2026, 8, 12),
                nowUtc = split30Base.plusSeconds(12L * 86_400L),
            ),
        )
        val draftCancelRes = unwindEngine.executePreVatCascadeUnwind(
            entityId = mainEntity,
            rootEventId = arPhase1DraftUnwind.eventId,
            rootEventPeriod = periodAug,
            actor = finMgr,
            unwindPeriod = periodAug,
            unwindReasonCode = "PHASE1_DRAFT_CANCELLED_LOCALLY",
            nowUtc = split30Base.plusSeconds(12L * 86_400L + 60L),
        )
        assertEquals(EtaxUnwindAction.DRAFT_CANCELLED_LOCAL, draftCancelRes.etaxAction)
        assertEquals(0L, coreService.packageQuarterlyVatReturn(mainEntity, 2026, 3).ledgerTieOutDriftKrw)

        // Imported historical PHASE2_LIVE_ISSUANCE rows (zero live Popbill keys in Room 1) exercise Spec 11 §2.3 STAGED_AMENDMENT_INVOICE & cliff packet.
        val arPostCutoff = coreService.postArSalesInvoice(
            ArSalesInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 8, 12),
                attributedPeriod = periodAug,
                counterpartyId = "CUST_AUG_UNWIND",
                supplyAmountKrw = 1_000_000L,
                issueDate = LocalDate.of(2026, 8, 12),
                nowUtc = split30Base.plusSeconds(12L * 86_400L + 120L),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "UPDATE l1_acct.vat_invoice_registry SET draft_mode = 'PHASE2_LIVE_ISSUANCE', nts_handoff_mode = 'NEXT_BUSINESS_DAY_1500', nts_state = 'ISSUED_PRE_NTS' WHERE invoice_id = ?",
            ).use { ps ->
                ps.setObject(1, arPostCutoff.invoiceId)
                ps.executeUpdate()
            }
        }
        // Next business day 2026-08-13 15:00 KST is AFTER 14:30 KST cutoff -> STAGED_AMENDMENT_INVOICE!
        val post1430Kst = ZonedDateTime.of(2026, 8, 13, 15, 0, 0, 0, ZoneId.of("Asia/Seoul")).toInstant()
        // AI agent cannot execute binding r2d cascade unwind (ERR_AGENT_NO_JEONGYEOL).
        assertEquals(
            "ERR_AGENT_NO_JEONGYEOL",
            assertFailsWith<Layer0Error> {
                unwindEngine.executePreVatCascadeUnwind(
                    entityId = mainEntity,
                    rootEventId = arPostCutoff.eventId,
                    rootEventPeriod = periodAug,
                    actor = aiAgent,
                    unwindPeriod = periodAug,
                    unwindReasonCode = "AGENT_UNWIND_ATTEMPT",
                    nowUtc = post1430Kst,
                )
            }.code,
        )
        val amendUnwind = unwindEngine.executePreVatCascadeUnwind(
            entityId = mainEntity,
            rootEventId = arPostCutoff.eventId,
            rootEventPeriod = periodAug,
            actor = finMgr,
            unwindPeriod = periodAug,
            unwindReasonCode = "POST_1430_AMENDMENT",
            nowUtc = post1430Kst,
        )
        assertEquals(EtaxUnwindAction.STAGED_AMENDMENT_INVOICE, amendUnwind.etaxAction)
        assertNotNull(amendUnwind.amendmentEvaluation)
        val q3VatPack = coreService.packageQuarterlyVatReturn(mainEntity, 2026, 3)
        assertEquals(0L, q3VatPack.ledgerTieOutDriftKrw, "Q3 VAT registry must remain tied ₩0 to GL after STAGED_AMENDMENT_INVOICE unwind")

        // Double-unwind MUST fail closed!
        assertEquals(
            "ERR_EVENT_ALREADY_UNWOUND",
            assertFailsWith<Layer0Error> {
                unwindEngine.executePreVatCascadeUnwind(
                    entityId = mainEntity,
                    rootEventId = arPostCutoff.eventId,
                    rootEventPeriod = periodAug,
                    actor = finMgr,
                    unwindPeriod = periodAug,
                    unwindReasonCode = "DOUBLE_UNWIND_ATTEMPT",
                    nowUtc = post1430Kst,
                )
            }.code,
        )

        // Post-10th-cliff unwind requires CFO 2FA -> BLOCKED_POST_CLIFF_TAX_ACCOUNTANT_PACKET!
        val arPostCliff = coreService.postArSalesInvoice(
            ArSalesInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 8, 15),
                attributedPeriod = periodAug,
                counterpartyId = "CUST_AUG_CLIFF",
                supplyAmountKrw = 500_000L,
                issueDate = LocalDate.of(2026, 8, 15),
                nowUtc = split30Base.plusSeconds(12L * 86_400L + 180L),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "UPDATE l1_acct.vat_invoice_registry SET draft_mode = 'PHASE2_LIVE_ISSUANCE', nts_handoff_mode = 'IMMEDIATE_SEND_TO_NTS', nts_state = 'TRANSMITTED_NTS' WHERE invoice_id = ?",
            ).use { ps ->
                ps.setObject(1, arPostCliff.invoiceId)
                ps.executeUpdate()
            }
        }
        val pastSep10Cliff = ZonedDateTime.of(2026, 9, 15, 10, 0, 0, 0, ZoneId.of("Asia/Seoul")).toInstant()
        assertEquals(
            "ERR_HW_2FA_REQUIRED",
            assertFailsWith<Layer0Error> {
                unwindEngine.executePreVatCascadeUnwind(
                    entityId = mainEntity,
                    rootEventId = arPostCliff.eventId,
                    rootEventPeriod = periodAug,
                    actor = finMgr,
                    unwindPeriod = periodDec,
                    unwindReasonCode = "PAST_CLIFF_NO_2FA",
                    nowUtc = pastSep10Cliff,
                )
            }.code,
        )
        val cliffUnwind = unwindEngine.executePreVatCascadeUnwind(
            entityId = mainEntity,
            rootEventId = arPostCliff.eventId,
            rootEventPeriod = periodAug,
            actor = cfo,
            unwindPeriod = periodDec,
            unwindReasonCode = "PAST_CLIFF_CFO_2FA",
            nowUtc = pastSep10Cliff,
        )
        assertEquals(EtaxUnwindAction.BLOCKED_POST_CLIFF_TAX_ACCOUNTANT_PACKET, cliffUnwind.etaxAction)
        assertNotNull(cliffUnwind.taxAccountantPacket)

        // B2 canonical contract proof: non-cash netting unwind inserts is_reversal=TRUE with negative allocated amounts!
        val netAr = coreService.postArSalesInvoice(
            ArSalesInvoiceRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 12, 20),
                attributedPeriod = periodDec,
                counterpartyId = "DUAL_PARTY_UNWIND",
                supplyAmountKrw = 200_000L,
                issueDate = LocalDate.of(2026, 12, 20),
                nowUtc = split30Base.plusSeconds(12L * 86_400L + 240L),
            ),
        )
        val netAp = coreService.postApVoucher(
            ApVoucherRequest(
                entityId = mainEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 12, 20),
                attributedPeriod = periodDec,
                counterpartyId = "DUAL_PARTY_UNWIND",
                contractId = "CTR_DUAL_UNWIND",
                supplyAmountKrw = 200_000L,
                threeWayMatch = ThreeWayMatchInput(200_000L, 1L, 1L, 200_000L, 1L),
                nowUtc = split30Base.plusSeconds(12L * 86_400L + 250L),
            ),
        )
        val (nettingEvId, _) = coreService.postApArNetting(
            entityId = mainEntity,
            actor = cfo,
            occurredOn = LocalDate.of(2026, 12, 21),
            attributedPeriod = periodDec,
            counterpartyId = "DUAL_PARTY_UNWIND",
            nettingAgreementRef = "AGREE_UNWIND_B2",
            netAmountKrw = 220_000L,
            apLegPeriod = periodDec,
            apLegId = netAp.apLegId,
            arLegPeriod = periodDec,
            arLegId = netAr.arLegId,
            nowUtc = split30Base.plusSeconds(12L * 86_400L + 260L),
        )
        val nettingUnwind = unwindEngine.executePreVatCascadeUnwind(
            entityId = mainEntity,
            rootEventId = nettingEvId,
            rootEventPeriod = periodDec,
            actor = cfo,
            unwindPeriod = periodDec,
            unwindReasonCode = "NETTING_REVERSAL_SIGN_PROOF",
            nowUtc = split30Base.plusSeconds(12L * 86_400L + 270L),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT is_reversal, allocated_txn_amount, allocated_functional_amount FROM public.leg_settlement_alloc WHERE entity_id = ? AND event_id = ?",
            ).use { ps ->
                ps.setString(1, mainEntity.value)
                ps.setObject(2, nettingUnwind.reversalEventId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertTrue(rs.getBoolean("is_reversal"))
                    assertEquals(-220_000L, rs.getLong("allocated_txn_amount"))
                    assertEquals(-220_000L, rs.getLong("allocated_functional_amount"))
                }
            }
        }
        // D-02 Regression Proof: Sequential unwind of netting endpoint netAr AFTER nettingEvId MUST NOT duplicate negative allocation reversal!
        unwindEngine.executePreVatCascadeUnwind(
            entityId = mainEntity,
            rootEventId = netAr.eventId,
            rootEventPeriod = periodDec,
            actor = cfo,
            unwindPeriod = periodDec,
            unwindReasonCode = "SEQUENTIAL_ENDPOINT_AFTER_NETTING_UNWIND",
            nowUtc = split30Base.plusSeconds(12L * 86_400L + 280L),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT COUNT(*)::INT AS cnt, COALESCE(SUM(allocated_txn_amount), 0)::BIGINT AS net_amt FROM public.leg_settlement_alloc WHERE entity_id = ? AND (settled_leg_id = ? OR settling_leg_id = ?)",
            ).use { ps ->
                ps.setString(1, mainEntity.value)
                ps.setObject(2, netAr.arLegId)
                ps.setObject(3, netAr.arLegId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(2, rs.getInt("cnt"), "Must have exact 1 positive + 1 negative allocation row (zero duplicate reversal)")
                    assertEquals(0L, rs.getLong("net_amt"), "Sequential netting + endpoint unwind must net to exact 0L")
                }
            }
        }

        // State (iii) recovery rejects AP_TRADE credit offset and non-positive amount.
        assertEquals(
            "ERR_INVALID_RECOVERY_OFFSET_ACCOUNT",
            assertFailsWith<Layer0Error> {
                unwindEngine.stagePostCashRecoveryProposal(
                    entityId = mainEntity,
                    actor = cfo,
                    counterpartyId = "VENDOR_CASH_PAID",
                    recoveryAmountKrw = 100_000L,
                    exportBatchKeysToRecall = listOf("BATCH-1"),
                    attributedPeriod = periodDec,
                    creditOffsetAccountId = KoreanAccounts.AP_TRADE,
                )
            }.code,
        )
        assertEquals(
            "ERR_WEBHOOK_SIGNATURE_INVALID",
            assertFailsWith<Layer0Error> {
                AspWebhookVerifier.verifyPopbillWebhook("54.180.62.221", "1234567890", "1234567890", "", "")
            }.code,
        )
        assertEquals(
            "ERR_HOMETAX_TENANT_UNVERIFIED",
            assertFailsWith<Layer0Error> {
                outboxGateway.assertHometaxTenantReady(mainEntity, todayKst = LocalDate.of(2028, 1, 1))
            }.code,
        )

        // CS-051 exact boundaries (33,333 vs 33,334; 125,500; 50,000 vs 50,001) + Art. 86 vs Art. 84(3) distinction!
        val w33333 = WithholdingCalculator.calculate(ContractorIncomeKind.BUSINESS_INCOME_3_3, 33_333L, LocalDate.of(2026, 11, 20))
        assertEquals(WithholdingExemptReason.SMALL_AMOUNT_ART86, w33333.exemptReason)
        assertEquals(0L, w33333.nationalTaxKrw)
        val w33334 = WithholdingCalculator.calculate(ContractorIncomeKind.BUSINESS_INCOME_3_3, 33_334L, LocalDate.of(2026, 11, 20))
        assertEquals(WithholdingExemptReason.NONE, w33334.exemptReason)
        assertEquals(1_000L, w33334.nationalTaxKrw)
        assertEquals(100L, w33334.localTaxKrw)
        val w125500 = WithholdingCalculator.calculate(ContractorIncomeKind.BUSINESS_INCOME_3_3, 125_500L, LocalDate.of(2026, 11, 20))
        assertEquals(3_760L, w125500.nationalTaxKrw) // floor10(3,765) = 3,760
        assertEquals(370L, w125500.localTaxKrw)      // floor10(376) = 370
        val wOther50k = WithholdingCalculator.calculate(ContractorIncomeKind.OTHER_INCOME_8_8, 125_000L, LocalDate.of(2026, 11, 20))
        assertEquals(WithholdingExemptReason.MIN_TAXABLE_ART84_3, wOther50k.exemptReason)
        assertEquals(0L, wOther50k.nationalTaxKrw)

        // Art. 70(1)1 goods return bound + Art. 398 excess director count + Subcontract Art. 9 late inspection notice.
        assertEquals(
            "ERR_INVALID_RETURN_AMOUNT",
            assertFailsWith<Layer0Error> {
                VatAmendmentEngine.evaluate(
                    VatAmendmentRequest(
                        ground = VatAmendmentGround.ART70_1_GOODS_RETURN,
                        originalSupplyDate = LocalDate.of(2026, 10, 15),
                        amendmentOccurredOn = LocalDate.of(2026, 10, 20),
                        evaluationDate = LocalDate.of(2026, 10, 20),
                        originalSupplyKrw = 1_000_000L,
                        originalVatKrw = 100_000L,
                        correctedSupplyKrw = 1_200_000L,
                        correctedVatKrw = 120_000L,
                        orgNtsConfirmNum = "20261015-41000001-00000099",
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_COMM_ACT_398_BOARD_APPROVAL_REQUIRED",
            assertFailsWith<Layer0Error> {
                coreService.verifyCommAct398Quorum(
                    BoardApprovalS398(3, setOf("D1", "D2", "D3"), setOf("D4"), UUID.randomUUID()),
                )
            }.code,
        )
        val art9Flags = SubcontractAct21340Guard.evaluate(
            SubcontractComplianceInput(
                isSubcontract = true,
                contractSignedOn = LocalDate.of(2026, 9, 1),
                deliveryReceivedOn = LocalDate.of(2026, 10, 1),
                inspectionNotifiedOn = LocalDate.of(2026, 10, 15), // > 10 days after Oct 1
            ),
        ).violationFlags
        assertTrue("SUBCONTRACT_ART9_LATE_INSPECTION_NOTICE" in art9Flags)

        // Final full-entity Layer-0 audit & exact ₩0 double-entry conservation proof across ALL Wave-1 accounting ops!
        val audit = writeGate.verifyEntityAudit(mainEntity)
        assertTrue(audit.t3ActCount > 35, "Expected >35 sealed T3 acts, got ${audit.t3ActCount}")
        assertEquals(0, audit.t3ChainBreaks)
        assertEquals(0, audit.missingB1EventRefs)
        assertEquals(0, audit.wysiwysViolations)
        assertEquals(0, audit.zkLeafBreaks)
        assertEquals(0L, audit.trialBalanceDriftMinor)

        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val netByPeriod = conn.prepareStatement(
                "SELECT attributed_period, SUM(net_functional_minor)::BIGINT FROM l1_acct.v_trial_balance_period WHERE entity_id = ? GROUP BY attributed_period",
            ).use { ps ->
                ps.setString(1, mainEntity.value)
                ps.executeQuery().use { rs ->
                    buildMap { while (rs.next()) put(rs.getString(1), rs.getLong(2)) }
                }
            }
            assertTrue(netByPeriod.isNotEmpty())
            for ((per, drift) in netByPeriod) {
                assertEquals(0L, drift, "Non-zero trial balance drift in period $per")
            }
        }
    }
}
