package kr.ai.os.slice

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.accounting.ContractorIncomeKind
import kr.ai.os.accounting.ContractorWithholdingPostRequest
import kr.ai.os.accounting.JournalEntryRequest
import kr.ai.os.accounting.KoreanAccountingCoreService
import kr.ai.os.accounting.KoreanAccounts
import kr.ai.os.accounting.Layer1AccountingSchema
import kr.ai.os.accounting.WithholdingService
import kr.ai.os.approval.ActionSpecMeta
import kr.ai.os.approval.ApprovalDeskEngine
import kr.ai.os.approval.ApprovalDeskRls
import kr.ai.os.approval.ApprovalDeskSchemaBootstrap
import kr.ai.os.approval.LaneRouteRequest
import kr.ai.os.approval.T1AuthAndRecoveryService
import kr.ai.os.approval.WorkflowCategory
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.WriteGate
import kr.ai.os.ingest.Bt02IntakePolicy
import kr.ai.os.ingest.Bt02OcrIntakeGateway
import kr.ai.os.ingest.Cp949ApParser
import kr.ai.os.ingest.IntakePersistenceSink
import kr.ai.os.ingest.OcrModelInvoker
import kr.ai.os.ingest.OcrRawExtraction
import kr.ai.os.memory.MemoryDatabaseBootstrap
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class Acc003DisabledVerifiedOffSwitchAcceptanceLockedTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var coreService: KoreanAccountingCoreService
    private lateinit var whtService: WithholdingService
    private lateinit var deskEngine: ApprovalDeskEngine

    private val dbName = "os_acc003_locked_${UUID.randomUUID().toString().replace("-", "").take(16)}"
    private var dbCreated = false
    private val entity = EntityId("ENT_ACC003_LOCKED")
    private val periodNov = PeriodId("2026-11")
    private val cfo = ActorRef(ActorKind.HUMAN, "human:acc003_cfo", "SEAT_CFO", "pers_acc003_cfo", "pkey_acc003_cfo", hw2faVerified = true)

    private val pdfBytes = "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n".toByteArray(Charsets.US_ASCII)
    private val pngBytes = Base64.getDecoder().decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")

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
        DatabasePool.preProvisionPeriods(cfg, listOf(periodNov, PeriodId("2026-12")))
        MemoryDatabaseBootstrap.bootstrapMemorySchema(cfg, resetMemorySchemas = false)
        Layer1AccountingSchema.bootstrap(cfg, resetLayer1 = false)
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "acc003-writer", maxPoolSize = 4)
        writeGate = WriteGate(writerPool)
        coreService = KoreanAccountingCoreService(writerPool, writeGate)
        whtService = WithholdingService(writerPool, writeGate)
        deskEngine = ApprovalDeskEngine(writerPool, writeGate, T1AuthAndRecoveryService(writerPool))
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
                System.err.println("ACC-003 teardown warning for $dbName: ${ex.message}")
            }
        }
    }

    private fun seedEntity() {
        writeGate.withEntityChainTx(entity) { }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.kr_statutory.v1','vendor.finance.v1'],0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, parent_edges_json, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,'SEAT_CFO',?,'CFO','INDIVIDUAL_SEAT','[]'::jsonb,ARRAY['FINANCE','OPS','GOV'],ARRAY['CFO'],'ACTIVE',0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,'hold_cfo',?,'SEAT_CFO','pers_acc003_cfo','pkey_acc003_cfo',0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,'pers_acc003_cfo','pkey_acc003_cfo','hw_cfo','ACTIVE',0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            conn.commit()
        }
    }

    private fun listAllBaseAndPartitionTables(conn: java.sql.Connection): List<Pair<String, String>> =
        conn.prepareStatement(
            """
            SELECT n.nspname, c.relname
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname IN ('public', 't3', 'pii_vault', 'l1_acct', 'approval_desk', 'core_memory', 'brain')
              AND c.relkind = 'r'
            ORDER BY n.nspname, c.relname
            """.trimIndent(),
        ).use { ps ->
            ps.executeQuery().use { rs ->
                buildList {
                    while (rs.next()) add(rs.getString(1) to rs.getString(2))
                }
            }
        }

    private fun snapshotAllRowCounts(): Map<String, Long> =
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            val tables = listAllBaseAndPartitionTables(conn)
            require(tables.size >= 50) {
                "Expected full bootstrapped DB inventory (>=50 storage tables & partitions), found only ${tables.size}"
            }
            linkedMapOf<String, Long>().apply {
                for ((schema, table) in tables) {
                    val fq = "\"$schema\".\"$table\""
                    val count = conn.createStatement().use { st ->
                        st.executeQuery("SELECT COUNT(*) FROM $fq").use { rs ->
                            rs.next()
                            rs.getLong(1)
                        }
                    }
                    put("$schema.$table", count)
                }
            }
        }

    private fun <T> withZeroWriteGuardTriggers(block: () -> T): T {
        val tables = DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            val found = listAllBaseAndPartitionTables(conn)
            conn.createStatement().use { st ->
                st.execute(
                    """
                    CREATE OR REPLACE FUNCTION public.fn_acc003_forbid_any_dml() RETURNS trigger AS $$
                    BEGIN
                        RAISE EXCEPTION 'ERR_DISABLED_VERIFIED_WRITE_DETECTED: % on %.%', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME
                            USING ERRCODE = 'P0001';
                    END;
                    $$ LANGUAGE plpgsql;
                    """.trimIndent(),
                )
                for ((schema, table) in found) {
                    st.execute(
                        "CREATE TRIGGER trg_acc003_zero_write BEFORE INSERT OR UPDATE OR DELETE ON \"$schema\".\"$table\" FOR EACH STATEMENT EXECUTE FUNCTION public.fn_acc003_forbid_any_dml()",
                    )
                }
            }
            found
        }
        try {
            return block()
        } finally {
            DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
                conn.autoCommit = true
                conn.createStatement().use { st ->
                    for ((schema, table) in tables) {
                        st.execute("DROP TRIGGER IF EXISTS trg_acc003_zero_write ON \"$schema\".\"$table\"")
                    }
                    st.execute("DROP FUNCTION IF EXISTS public.fn_acc003_forbid_any_dml()")
                }
            }
        }
    }

    @Test
    fun test01_acc003DisabledVerifiedCapabilitiesRefuseImmediatelyWithZeroDbWritesAndZeroModelCalls() {
        val before = snapshotAllRowCounts()
        val ocrCalls = AtomicInteger(0)
        val sinkCalls = AtomicInteger(0)

        val invoker = OcrModelInvoker { req ->
            ocrCalls.incrementAndGet()
            OcrRawExtraction("NEVER_${req.fileName}", 1, "NEVER_ENGINE")
        }
        val sink = IntakePersistenceSink { _ -> sinkCalls.incrementAndGet() }

        withZeroWriteGuardTriggers {
            for ((name, bytes) in listOf("invoice_scan.pdf" to pdfBytes, "receipt_photo.png" to pngBytes)) {
                val err = assertFailsWith<Layer0Error>("BT-02 OCR intake must refuse '$name'") {
                    Bt02OcrIntakeGateway.intakeImageOrPdf(
                        entityId = entity,
                        fileName = name,
                        rawBytes = bytes,
                        claimedSourceChannel = "PDF_UPLOAD",
                        policy = Bt02IntakePolicy.DEFAULT_DISABLED,
                        ocrModelInvoker = invoker,
                        persistenceSink = sink,
                    )
                }
                assertEquals(Bt02OcrIntakeGateway.ERR_DISABLED_VERIFIED, err.code)
            }
            val spoofErr = assertFailsWith<Layer0Error>("PDF magic disguised as CSV must fail closed") {
                Cp949ApParser.parseDirtyCsvBytesStrict(pdfBytes)
            }
            assertEquals(Bt02OcrIntakeGateway.ERR_DISABLED_VERIFIED, spoofErr.code)
            assertEquals(0, ocrCalls.get(), "DISABLED_VERIFIED OCR gate must make 0 model calls")
            assertEquals(0, sinkCalls.get(), "DISABLED_VERIFIED OCR gate must invoke 0 persistence sinks")

            val fixedAssetErr = assertFailsWith<Layer0Error>("Firm #1 shadow fixed-asset branch must refuse in Approval Desk") {
                deskEngine.routeAction(
                    LaneRouteRequest(
                        entityId = entity,
                        actor = cfo,
                        actionSpec = ActionSpecMeta("vendor.finance.v1", "FN-01", "fin.fixed_asset_post", "fin.fixed_asset", WorkflowCategory.ACCOUNTING_WORKFLOW),
                        attributedPeriod = periodNov,
                        amount = MinorAmount(5_000_000L, "KRW", 0),
                        extraMetadata = mapOf("account_or_bin_id" to "20100"),
                        nowUtc = Instant.parse("2026-11-15T01:00:00Z"),
                    ),
                )
            }
            assertEquals("ERR_DISABLED_VERIFIED_BRANCH", fixedAssetErr.code)

            val deskOcrErr = assertFailsWith<Layer0Error>("Phase-1 OCR intake must refuse in Approval Desk") {
                deskEngine.routeAction(
                    LaneRouteRequest(
                        entityId = entity,
                        actor = cfo,
                        actionSpec = ActionSpecMeta("vendor.finance.v1", "FN-01", "doc.ocr_ingest", "fin.ap_voucher", WorkflowCategory.ACCOUNTING_WORKFLOW),
                        attributedPeriod = periodNov,
                        amount = MinorAmount(500_000L, "KRW", 0),
                        extraMetadata = mapOf("intake_format" to "PDF"),
                        nowUtc = Instant.parse("2026-11-15T01:05:00Z"),
                    ),
                )
            }
            assertEquals("ERR_DISABLED_VERIFIED_BRANCH", deskOcrErr.code)

            val consolErr = assertFailsWith<Layer0Error>("Multi-entity consolidation must refuse in Layer-1") {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = entity,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 11, 15),
                        attributedPeriod = periodNov,
                        recordType = "gl.multi_entity_rollup_consolidation",
                        legs = listOf(
                            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(100_000L, "KRW", 0)),
                            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-100_000L, "KRW", 0)),
                        ),
                        payload = mapOf("consolidation_entity_ids" to listOf("ENT_A", "ENT_B")),
                        nowUtc = Instant.parse("2026-11-15T01:10:00Z"),
                    ),
                )
            }
            assertEquals("ERR_DISABLED_VERIFIED_BRANCH", consolErr.code)

            val hr03Err = assertFailsWith<Layer0Error>("HR-03 employee payroll must refuse in Phase-1 Layer-1") {
                whtService.postContractorWithholding(
                    ContractorWithholdingPostRequest(
                        entityId = entity,
                        actor = cfo,
                        paymentDate = LocalDate.of(2026, 11, 15),
                        attributedPeriod = periodNov,
                        contractorPartyId = "EMP_001",
                        piiSubjectToken = "pii_tok_emp_001",
                        incomeKind = ContractorIncomeKind.EMPLOYEE_PAYROLL_HR03,
                        grossAmountKrw = 3_000_000L,
                        nowUtc = Instant.parse("2026-11-15T01:15:00Z"),
                    ),
                )
            }
            assertEquals("ERR_HR03_PAYROLL_OUT_OF_PHASE1_SCOPE", hr03Err.code)
        }

        assertEquals(before, snapshotAllRowCounts(), "All DISABLED_VERIFIED refusals combined must write 0 database rows across all tables and partitions")
    }
}
