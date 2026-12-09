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
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class Acc001ClosedPeriodAcceptanceLockedTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var coreService: KoreanAccountingCoreService

    private val dbName = "os_acc001_locked_${UUID.randomUUID().toString().replace("-", "").take(8)}"
    private val entity = EntityId("ENT_ACC001_LOCKED")
    private val periodJan = PeriodId("2026-01")
    private val periodFeb = PeriodId("2026-02")

    private val finMgr = ActorRef(ActorKind.HUMAN, "human:acc001_fin", "SEAT_FIN_MGR", "pers_acc001_fin", "pkey_acc001_fin")
    private val cfo = ActorRef(ActorKind.HUMAN, "human:acc001_cfo", "SEAT_CFO", "pers_acc001_cfo", "pkey_acc001_cfo", hw2faVerified = true)

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                st.execute("CREATE DATABASE $dbName")
            }
        }
        cfg = baseCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(periodJan, periodFeb, PeriodId("2026-03")))
        Layer1AccountingSchema.bootstrap(cfg, resetLayer1 = false)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "acc001-writer", maxPoolSize = 4)
        writeGate = WriteGate(writerPool)
        coreService = KoreanAccountingCoreService(writerPool, writeGate)
        seedEntity()
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::baseCfg.isInitialized) {
            try {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                }
            } catch (ex: SQLException) {
                System.err.println("ACC-001 teardown drop warning for $dbName: ${ex.message}")
            }
        }
    }

    private fun seedEntity() {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, entity.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.kr_statutory.v1','vendor.finance.v1'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate() }

            for ((sid, code, tok, pk, roles) in listOf(
                listOf("SEAT_FIN_MGR", "FIN_MGR", finMgr.personTokenId!!, finMgr.principalKeyId!!, emptyArray<String>()),
                listOf("SEAT_CFO", "CFO", cfo.personTokenId!!, cfo.principalKeyId!!, arrayOf("CFO")),
            )) {
                conn.prepareStatement(
                    "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, parent_edges_json, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT','[]'::jsonb,ARRAY['FINANCE','PLANT'],?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, sid as String)
                    ps.setString(3, entity.value)
                    ps.setString(4, code as String)
                    @Suppress("UNCHECKED_CAST")
                    ps.setArray(5, conn.createArrayOf("text", roles as Array<String>))
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,?,?,?,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, "hold_${entity.value}_$sid")
                    ps.setString(3, entity.value)
                    ps.setString(4, sid as String)
                    ps.setString(5, tok as String)
                    ps.setString(6, pk as String)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entity.value)
                    ps.setString(3, tok as String)
                    ps.setString(4, pk as String)
                    ps.setString(5, "hw_$tok")
                    ps.executeUpdate()
                }
                for (rt in listOf("fin.ap_voucher", "fin.ap_invoice", "gl.journal_entry")) {
                    conn.prepareStatement(
                        "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, currency_code, max_amount_minor, max_24h_amount_minor, valid_from_seq) VALUES (?,?,?,?,?,'KRW',50000000,100000000,0)",
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, entity.value)
                        ps.setString(3, sid as String)
                        ps.setString(4, Layer1AccountingModule.PACK_ID_FINANCE)
                        ps.setString(5, rt)
                        ps.executeUpdate()
                    }
                }
            }
            for (mod in listOf(Layer1AccountingModule.MOD_TX01_GL_CLOSE, Layer1AccountingModule.MOD_FN01_AP)) {
                conn.prepareStatement(
                    "INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,?,'vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entity.value)
                    ps.setString(3, mod)
                    ps.executeUpdate()
                }
            }
            conn.commit()
        }

        val policyAct = writeGate.submit(
            SubmitBundle(
                entityId = entity,
                actor = cfo,
                packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "sys.d3_policy_bootstrap",
                occurredOn = LocalDate.of(2026, 1, 2),
                attributedPeriod = periodJan,
                compartmentId = "FINANCE",
                uiLaneLabel = "5D",
                payload = mapOf("init" to "acc001"),
                nowUtc = Instant.parse("2026-01-02T01:00:00Z"),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.AP_PRICE_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100L), policyAct.t3ActId, 1L)
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.AP_QTY_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100L), policyAct.t3ActId, 1L)
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR, mapOf("amount_minor" to 50_000_000L), policyAct.t3ActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR, mapOf("amount_minor" to 100_000_000L), policyAct.t3ActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR, mapOf("amount_minor" to 200_000_000L), policyAct.t3ActId, 1L, "KRW", 0)
            conn.commit()
        }
    }

    private fun countPeriodRows(period: PeriodId): Pair<Long, Long> = writerPool.connection.use { conn ->
        fun q(sql: String): Long = conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entity.value)
            ps.setString(2, period.value)
            ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
        }
        q("SELECT COUNT(*) FROM public.event WHERE entity_id = ? AND attributed_period = ?") to
            q("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ? AND attributed_period = ?")
    }

    @Test
    fun test01_acc001ClosedPeriodRejectsDirectMutationsBackdatesAndReopenAndRequiresNextOpenReversal() {
        val (janEventId, _) = coreService.postJournalEntry(
            JournalEntryRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 1, 15),
                attributedPeriod = periodJan,
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(1_500_000L, "KRW", 0), partyId = "V_ACC001"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-1_500_000L, "KRW", 0), partyId = "V_ACC001"),
                ),
                payload = mapOf("voucher" to "JAN-001"),
                nowUtc = Instant.parse("2026-01-15T02:00:00Z"),
            ),
        )
        assertNotNull(janEventId)

        coreService.transitionPeriodState(
            entityId = entity,
            bookId = "STATUTORY",
            period = periodJan,
            targetState = "CLOSED_CORRECTION_WINDOW",
            actor = cfo,
            nowUtc = Instant.parse("2026-02-01T01:00:00Z"),
        )
        val frozenJanCounts = countPeriodRows(periodJan)

        val directErr = assertFailsWith<Layer0Error>("Direct journal entry into closed 2026-01 must fail closed") {
            coreService.postJournalEntry(
                JournalEntryRequest(
                    entityId = entity,
                    actor = cfo,
                    occurredOn = LocalDate.of(2026, 1, 20),
                    attributedPeriod = periodJan,
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(100_000L, "KRW", 0)),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-100_000L, "KRW", 0)),
                    ),
                    payload = mapOf("attempt" to "CLOSED_BACKDATE"),
                    nowUtc = Instant.parse("2026-02-02T01:00:00Z"),
                ),
            )
        }
        assertEquals("ERR_PERIOD_CLOSED_FOR_ROUTINE_POST", directErr.code)

        val apBackdateErr = assertFailsWith<Layer0Error>("Backdated AP voucher into closed 2026-01 must fail closed") {
            coreService.postApVoucher(
                ApVoucherRequest(
                    entityId = entity,
                    actor = cfo,
                    occurredOn = LocalDate.of(2026, 1, 25),
                    attributedPeriod = periodJan,
                    counterpartyId = "V_ACC001",
                    contractId = "CTR_ACC001",
                    supplyAmountKrw = 500_000L,
                    expenseAccountId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE,
                    threeWayMatch = ThreeWayMatchInput(50_000L, 10L, 10L, 50_000L, 10L),
                    nowUtc = Instant.parse("2026-02-02T02:00:00Z"),
                ),
            )
        }
        assertEquals("ERR_PERIOD_CLOSED_FOR_ROUTINE_POST", apBackdateErr.code)

        val reversalIntoClosedErr = assertFailsWith<Layer0Error>("Posting a reversal directly into closed 2026-01 must fail closed") {
            coreService.postJournalEntry(
                JournalEntryRequest(
                    entityId = entity,
                    actor = cfo,
                    occurredOn = LocalDate.of(2026, 1, 28),
                    attributedPeriod = periodJan,
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(1_500_000L, "KRW", 0), partyId = "V_ACC001"),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(-1_500_000L, "KRW", 0), partyId = "V_ACC001"),
                    ),
                    payload = mapOf("is_reversal" to true),
                    reversesClosedPeriod = periodJan,
                    reversesClosedEventId = janEventId,
                    nowUtc = Instant.parse("2026-02-02T02:30:00Z"),
                ),
            )
        }
        assertEquals("ERR_PERIOD_CLOSED_FOR_ROUTINE_POST", reversalIntoClosedErr.code)

        val reopenErr = assertFailsWith<Layer0Error>("Reopening closed 2026-01 must be forbidden") {
            coreService.transitionPeriodState(
                entityId = entity,
                bookId = "STATUTORY",
                period = periodJan,
                targetState = "OPEN",
                actor = cfo,
                nowUtc = Instant.parse("2026-02-02T03:00:00Z"),
            )
        }
        assertEquals("ERR_INVALID_PERIOD_TRANSITION", reopenErr.code)

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            assertFailsWith<SQLException>("UPDATE on closed 2026-01 public.event must fail via immutability trigger") {
                adminConn.prepareStatement(
                    "UPDATE public.event SET status = 'VOIDED' WHERE entity_id = ? AND attributed_period = '2026-01' AND event_id = ?",
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.setObject(2, janEventId)
                    ps.executeUpdate()
                }
            }
            adminConn.rollback()
            assertFailsWith<SQLException>("DELETE on closed 2026-01 public.ledger_leg must fail via immutability trigger") {
                adminConn.prepareStatement(
                    "DELETE FROM public.ledger_leg WHERE entity_id = ? AND attributed_period = '2026-01' AND event_id = ?",
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.setObject(2, janEventId)
                    ps.executeUpdate()
                }
            }
            adminConn.rollback()
        }

        assertEquals(frozenJanCounts, countPeriodRows(periodJan), "Closed 2026-01 row counts must remain unchanged")

        val (febReversalId, _) = coreService.postJournalEntry(
            JournalEntryRequest(
                entityId = entity,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 2, 3),
                attributedPeriod = periodFeb,
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(1_500_000L, "KRW", 0), partyId = "V_ACC001"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(-1_500_000L, "KRW", 0), partyId = "V_ACC001"),
                ),
                payload = mapOf("is_reversal" to true, "reason" to "ACC001_NEXT_OPEN_REVERSAL"),
                reversesClosedPeriod = periodJan,
                reversesClosedEventId = janEventId,
                nowUtc = Instant.parse("2026-02-03T01:00:00Z"),
            ),
        )
        assertNotNull(febReversalId)
        assertEquals(frozenJanCounts, countPeriodRows(periodJan), "Next-open reversal must leave 2026-01 immutable")

        writerPool.connection.use { conn ->
            val netAp = conn.prepareStatement(
                "SELECT COALESCE(SUM(functional_amount), 0) FROM public.ledger_leg WHERE entity_id = ? AND account_or_bin_id = ? AND attributed_period IN ('2026-01','2026-02')",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setString(2, KoreanAccounts.AP_TRADE)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            assertEquals(0L, netAp, "Closed 2026-01 entry plus 2026-02 reversal must net to exact ₩0")
        }

        coreService.transitionPeriodState(
            entityId = entity,
            bookId = "STATUTORY",
            period = periodJan,
            targetState = "FILED_LOCKED",
            actor = cfo,
            nowUtc = Instant.parse("2026-02-10T01:00:00Z"),
        )
        val filedJanCounts = countPeriodRows(periodJan)
        assertEquals(frozenJanCounts.second, filedJanCounts.second, "FILED_LOCKED transition must not alter closed 2026-01 ledger legs")

        val filedErr = assertFailsWith<Layer0Error>("FILED_LOCKED period must reject any further transition") {
            coreService.transitionPeriodState(
                entityId = entity,
                bookId = "STATUTORY",
                period = periodJan,
                targetState = "CLOSED_CORRECTION_WINDOW",
                actor = cfo,
                nowUtc = Instant.parse("2026-02-11T01:00:00Z"),
            )
        }
        assertEquals("ERR_PERIOD_FILED_LOCKED", filedErr.code)

        val postAfterFiledErr = assertFailsWith<Layer0Error>("Direct journal post after FILED_LOCKED must fail closed") {
            coreService.postJournalEntry(
                JournalEntryRequest(
                    entityId = entity,
                    actor = cfo,
                    occurredOn = LocalDate.of(2026, 1, 29),
                    attributedPeriod = periodJan,
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(50_000L, "KRW", 0)),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-50_000L, "KRW", 0)),
                    ),
                    payload = mapOf("attempt" to "POST_AFTER_FILED_LOCKED"),
                    nowUtc = Instant.parse("2026-02-12T01:00:00Z"),
                ),
            )
        }
        assertEquals("ERR_PERIOD_FILED_LOCKED", postAfterFiledErr.code)
        assertEquals(filedJanCounts, countPeriodRows(periodJan), "FILED_LOCKED 2026-01 must remain permanently immutable")
    }
}
