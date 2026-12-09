package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class Acc006SbsWatermarkAtomicityAcceptanceLockedTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var sbsService: SbsErpTransferService

    private val dbName = "os_acc006_sbs_${UUID.randomUUID().toString().replace("-", "").take(16)}"
    private var dbCreated = false
    private val entity = EntityId("ENT_ACC006_SBS")
    private val periodDec = PeriodId("2026-12")
    private val cfo = ActorRef(ActorKind.HUMAN, "human:acc006_sbs_cfo", "SEAT_CFO", "pers_sbs_cfo", "pkey_sbs_cfo", hw2faVerified = true)

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        dbCreated = true
        cfg = baseCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-11"), periodDec))
        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "acc006-sbs-w", maxPoolSize = 12)
        writeGate = WriteGate(writerPool)
        sbsService = SbsErpTransferService(writerPool, writeGate)
        seedEntity()
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (dbCreated && ::baseCfg.isInitialized) {
            try {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                }
            } catch (ex: SQLException) {
                System.err.println("ACC-006 SBS teardown warning for $dbName: ${ex.message}")
            }
        }
    }

    private fun seedEntity() {
        writeGate.withEntityChainTx(entity) { }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.kr_statutory.v1','vendor.finance.v1','vendor.onboarding.v1'],0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, parent_edges_json, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,'SEAT_CFO',?,'CFO','INDIVIDUAL_SEAT','[]'::jsonb,ARRAY['FINANCE','GOV'],ARRAY['CFO'],'ACTIVE',0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,'hold_sbs_cfo',?,'SEAT_CFO','pers_sbs_cfo','pkey_sbs_cfo',0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,'pers_sbs_cfo','pkey_sbs_cfo','hw_sbs_cfo','ACTIVE',0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,'SBS_TRANSFER','vendor.onboarding.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            conn.commit()
        }
    }

    private fun buildVouchers(date: LocalDate): List<SbsVoucherInput> = (1..3).map { idx ->
        val supply = 1_000_000L * idx
        val vat = supply / 10L
        val total = supply + vat
        SbsVoucherInput(
            sourceEventId = UUID.nameUUIDFromBytes("ACC006-SBS-$date-$idx".toByteArray(StandardCharsets.UTF_8)),
            postingDate = date,
            voucherType = "AP_PURCHASE",
            headerMemo = "원자재 정산 #$idx",
            lines = listOf(
                SbsVoucherLine(1, "50100", "P-100", supply, 0L, "매입 #$idx", "CC-MFG", "TAX10"),
                SbsVoucherLine(2, "13500", "P-100", vat, 0L, "부가세 #$idx", "CC-MFG", "TAX10"),
                SbsVoucherLine(3, "25100", "P-100", 0L, total, "외상매입 #$idx", "CC-MFG", "TAX10"),
            ),
        )
    }

    private fun buildMaster(): SbsMasterSnapshot = SbsMasterSnapshot(
        entityId = entity,
        erpProfile = SbsErpProfile.DOUZONE,
        capturedAtUtc = Instant.parse("2026-12-04T00:00:00Z"),
        accountCodes = setOf("50100", "13500", "25100"),
        partnerCodes = setOf("P-100"),
        costCenterCodes = setOf("CC-MFG"),
        vatCodes = setOf("TAX10"),
    )

    @Test
    fun test01_acc006SbsReconcileRollbackAtomicityAndConcurrentWatermarkRace() {
        val bizDate = LocalDate.of(2026, 12, 5)
        val master = buildMaster()
        sbsService.persistMasterSnapshot(master)
        val vouchers = buildVouchers(bizDate)

        val bundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "ACC006-SBS-BATCH-1",
            entityId = entity,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.CP949_STRICT,
            vouchers = vouchers,
            masterSnapshot = master,
            nowUtc = Instant.parse("2026-12-05T07:30:00Z"),
        )
        val submitRes = writeGate.submit(
            SubmitBundle(
                entityId = entity,
                actor = cfo,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.daily_batch",
                occurredOn = bizDate,
                attributedPeriod = periodDec,
                compartmentId = "FINANCE",
                payload = mapOf(
                    "batch_ref" to bundle.manifest.batchId,
                    "manifest_sha256" to bundle.manifest.manifestSha256.removePrefix("sha256:"),
                ),
                queueOutboxExportKey = "${bundle.manifest.batchId}-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
                nowUtc = Instant.parse("2026-12-05T07:00:00Z"),
            ),
        )
        val outboxClaim = assertNotNull(writeGate.outboxClaim(entity, "acc006-sbs-worker"))
        sbsService.persistExportBundle(bundle, outboxId = submitRes.outboxId)

        val erpLog = bundle.manifest.vouchers.mapIndexed { idx, v ->
            ErpPostingLogRow("ERP-ACC006-${idx + 1}", v.postingDate, ErpVoucherStatus.POSTED, v.debitKrw, v.creditKrw, v.lineCount, v.taggedMemo20ByteSafe)
        }
        val cleanTb = bundle.manifest.trialBalanceVector.map { (acct, net) -> ErpTrialBalanceEntry(acct, net) }
        val t1 = Instant.parse("2026-12-05T08:05:00Z")

        val injectedFault = IllegalStateException("SIMULATED_SBS_BEFORE_COMMIT_CRASH_${UUID.randomUUID()}")
        val caughtFault = assertFailsWith<IllegalStateException>("Mid-step beforeCommitHook fault must roll back reconciliation & watermark atomically") {
            sbsService.reconcileAndStampWatermark(
                originalManifest = bundle.manifest,
                erpPostingLog = erpLog,
                erpTrialBalance = cleanTb,
                outboxClaim = outboxClaim,
                nowUtc = t1,
                beforeCommitHook = { throw injectedFault },
            )
        }
        assertSame(injectedFault, caughtFault, "Exact injected beforeCommitHook exception instance must propagate to caller")

        writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entity.value)
            val reconCount = conn.prepareStatement("SELECT COUNT(*) FROM onboarding.sbs_reconciliation_run WHERE entity_id = ?").use { ps ->
                ps.setString(1, entity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(0, reconCount, "Injected beforeCommit fault must persist 0 reconciliation runs")
            val wmTs = conn.prepareStatement("SELECT synced_through_ts FROM public.mirror_sync_watermark WHERE entity_id = ?").use { ps ->
                ps.setString(1, entity.value)
                ps.executeQuery().use { rs -> if (rs.next()) rs.getTimestamp(1) else null }
            }
            assertNull(wmTs, "Injected beforeCommit fault must not advance mirror_sync_watermark")
            val postRollbackOutbox = conn.prepareStatement("SELECT status FROM public.outbound_dispatch_outbox WHERE outbox_id = ?").use { ps ->
                ps.setObject(1, submitRes.outboxId!!)
                ps.executeQuery().use { rs -> rs.next(); rs.getString(1) }
            }
            assertEquals("DISPATCHING", postRollbackOutbox, "Injected beforeCommit fault must leave outbox lease in DISPATCHING")
        }

        // Concurrent 6-thread reconciliation & watermark serialization race on the exact same batch & outbox lease.
        val threads = 6
        val start = CountDownLatch(1)
        val done = CountDownLatch(threads)
        val exec = Executors.newFixedThreadPool(threads)
        val cleanSuccesses = AtomicInteger(0)
        val unexpected = CopyOnWriteArrayList<Throwable>()

        try {
            for (i in 0 until threads) {
                exec.submit {
                    try {
                        start.await()
                        val rep = sbsService.reconcileAndStampWatermark(
                            originalManifest = bundle.manifest,
                            erpPostingLog = erpLog,
                            erpTrialBalance = cleanTb,
                            outboxClaim = outboxClaim,
                            nowUtc = t1.plusSeconds(i.toLong()),
                        )
                        if (rep.status == SbsReconcileStatus.RECONCILED_CLEAN && rep.netDebitDriftKrw == 0L) {
                            cleanSuccesses.incrementAndGet()
                        }
                    } catch (err: OnboardingError) {
                        if (err.code !in setOf("ERR_OUTBOX_LEASE_LOST", "ERR_OUTBOX_ALREADY_DISPATCHED", "ERR_SBS_CONCURRENT_RECONCILE")) {
                            unexpected.add(err)
                        }
                    } catch (err: kr.ai.os.core.Layer0Error) {
                        if (err.code !in setOf("ERR_OUTBOX_LEASE_LOST", "ERR_OUTBOX_ALREADY_DISPATCHED")) {
                            unexpected.add(err)
                        }
                    } catch (t: Throwable) {
                        unexpected.add(t)
                    } finally {
                        done.countDown()
                    }
                }
            }
            start.countDown()
            assertTrue(done.await(30, TimeUnit.SECONDS), "Concurrent SBS reconcile race timed out")
        } finally {
            exec.shutdownNow()
        }
        assertTrue(unexpected.isEmpty(), "Unexpected concurrent SBS reconcile errors: $unexpected")
        assertTrue(cleanSuccesses.get() >= 1, "At least one concurrent reconciler must cleanly finalize watermark and outbox")

        writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entity.value)
            val durableReconCount = conn.prepareStatement(
                "SELECT COUNT(*) FROM onboarding.sbs_reconciliation_run WHERE entity_id = ? AND batch_id = ?",
            ).use { ps ->
                ps.setString(1, entity.value)
                ps.setString(2, bundle.manifest.batchId)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(1, durableReconCount, "Strictly 1 durable reconciliation run may be persisted for batch ${bundle.manifest.batchId} after 6-thread race")

            val outboxState = conn.prepareStatement("SELECT status FROM public.outbound_dispatch_outbox WHERE outbox_id = ?").use { ps ->
                ps.setObject(1, submitRes.outboxId!!)
                ps.executeQuery().use { rs -> rs.next(); rs.getString(1) }
            }
            assertEquals("DISPATCHED", outboxState)
            val wmTs = conn.prepareStatement("SELECT synced_through_ts FROM public.mirror_sync_watermark WHERE entity_id = ?").use { ps ->
                ps.setString(1, entity.value)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getTimestamp(1) }
            }
            assertNotNull(wmTs, "mirror_sync_watermark must be stamped cleanly after serialized reconciliation")
            val stampedUtc = wmTs.toInstant()
            assertTrue(
                !stampedUtc.isBefore(t1) && !stampedUtc.isAfter(t1.plusSeconds(5)),
                "mirror_sync_watermark must be within serialized race window [$t1, ${t1.plusSeconds(5)}], got $stampedUtc",
            )
        }
    }
}
