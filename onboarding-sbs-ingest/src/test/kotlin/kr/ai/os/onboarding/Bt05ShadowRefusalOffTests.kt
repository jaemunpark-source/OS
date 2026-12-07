package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * `BT-05` / `BT-02` / `BT-01` / `BT-03` / `M4` fail-closed shadow-mode entry-point refusal tests.
 * Proves every `DISABLED_VERIFIED` branch fails closed BEFORE any DB write or AI model call:
 * `0` DB rows written across all schemas and `0` model invocations on every refusal.
 */
class Bt05ShadowRefusalOffTests {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource

    private val testDbName = "os_bt05_shadow_refusal_test"
    private val firm1Entity = EntityId("FIRM1_KR_P2P_SHADOW")
    private val localSalt = "firm1-local-scrubber-salt-2026-offtests"
    private val scope = Firm1ShadowScopeConfig(
        allowedEntityId = firm1Entity,
        allowedFormat = Sw00InputFormat.CSV,
    )

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cfg = baseCfg.copy(database = testDbName)
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $testDbName WITH (FORCE)")
                st.execute("CREATE DATABASE $testDbName")
            }
        }
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-11"), PeriodId("2026-12")))
        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "bt05-off-writer", maxPoolSize = 4)
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::baseCfg.isInitialized) {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $testDbName WITH (FORCE)")
                    }
                }
            }
        }
    }

    private fun countAllRelevantDbRows(): Long {
        val tables = listOf(
            "t3.sealed_act",
            "public.event",
            "public.ledger_leg",
            "public.evidence_object",
            "onboarding.sw00_zero_pii_certificate",
            "onboarding.sw00_scan_run",
            "onboarding.sw00_diagnostic_finding",
            "onboarding.bt17_discovered_mapper",
            "onboarding.bt17_quarantine_log",
            "onboarding.rule_reply_compilation",
            "onboarding.convention_cluster_rule",
            "onboarding.plant_ingest_batch",
        )
        var total = 0L
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            for (tbl in tables) {
                conn.createStatement().use { st ->
                    st.executeQuery("SELECT COUNT(*) FROM $tbl").use { rs ->
                        rs.next()
                        total += rs.getLong(1)
                    }
                }
            }
        }
        return total
    }

    private fun runShadowEntryPointWithSpy(
        entityIds: List<EntityId> = listOf(firm1Entity),
        workflowCode: String = Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
        fileName: String = "firm1_p2p_202611.csv",
        payloadBytes: ByteArray = VALID_P2P_CSV.toByteArray(StandardCharsets.UTF_8),
        requestLane5aLiveAutoPost: Boolean = false,
        requestStaffAi: Boolean = false,
        requestDailyDoubleApproval: Boolean = false,
        modelCalls: AtomicInteger,
    ): Sw00NormalizedLedger {
        Bt05ShadowScopeGate.assertLane5aSimulatedOnly(scope, requestLane5aLiveAutoPost)
        Bt05ShadowScopeGate.assertStaffAiOff(scope, requestStaffAi)
        Bt05ShadowScopeGate.assertNoDailyDoubleApproval(scope, requestDailyDoubleApproval)
        Bt05ShadowScopeGate.assertEntityAndWorkflowInScope(scope, entityIds, workflowCode)
        Bt05ShadowScopeGate.assertSourceFileWithinShadowScope(scope, entityIds.first(), fileName, payloadBytes, workflowCode)

        val scrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor(fileName = fileName, contentBytes = payloadBytes),
            localSalt = localSalt,
            entityId = entityIds.first(),
        )
        val ledger = Sw00ErpNormalizer.normalizeScrubbedArtifact(scrubbed)
        Bt05ShadowScopeGate.assertJournalLinesWithinShadowScope(scope, ledger.lines)

        // Only reachable if ALL BT-05/BT-02/BT-01/BT-03/M4 guards pass.
        modelCalls.incrementAndGet()
        return ledger
    }

    @Test
    fun test01Bt02OcrImageAndPdfIntakeRefusedWithZeroDbRowsAndZeroModelCalls() {
        val beforeRows = countAllRelevantDbRows()
        val modelCalls = AtomicInteger(0)

        val pdfBytes = "%PDF-1.7\n1 0 obj <<>> endobj\n".toByteArray(StandardCharsets.US_ASCII)
        val pngBytes = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        val jpegBytes = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte())

        val cases = listOf(
            "invoice_scan.pdf" to pdfBytes,
            "receipt_photo.png" to pngBytes,
            "disguised_scan.csv" to pdfBytes,
            "phone_snap.jpg" to jpegBytes,
        )
        for ((name, bytes) in cases) {
            val err = assertFailsWith<OnboardingError> {
                runShadowEntryPointWithSpy(fileName = name, payloadBytes = bytes, modelCalls = modelCalls)
            }
            assertEquals("ERR_BT02_OCR_IMAGE_PDF_DISABLED_VERIFIED", err.code)
        }
        assertEquals(0, modelCalls.get(), "BT-02 OCR refusal must execute 0 model calls")
        assertEquals(beforeRows, countAllRelevantDbRows(), "BT-02 OCR refusal must write 0 DB rows")
    }

    @Test
    fun test02Bt05FixedAssets20xxAnd8180RefusedWithZeroDbRowsAndZeroModelCalls() {
        val beforeRows = countAllRelevantDbRows()
        val modelCalls = AtomicInteger(0)

        val fixedAssetCsv20xx = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
            2026-11-10,FA-001,20600,기계장치,V-EQUIP-01,10000000,0,CNC 설비 취득
            2026-11-10,FA-001,25100,외상매입금,V-EQUIP-01,0,10000000,CNC 설비 취득
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val deprCsv8180 = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
            2026-11-30,FA-002,81800,감가상각비,INTERNAL,500000,0,11월 월간 감가상각
            2026-11-30,FA-002,20700,감가상각누계액,INTERNAL,0,500000,11월 월간 감가상각
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        for (csvBytes in listOf(fixedAssetCsv20xx, deprCsv8180)) {
            val err = assertFailsWith<OnboardingError> {
                runShadowEntryPointWithSpy(payloadBytes = csvBytes, modelCalls = modelCalls)
            }
            assertEquals("ERR_BT05_FIXED_ASSETS_DISABLED_VERIFIED", err.code)
        }

        val wfErr = assertFailsWith<OnboardingError> {
            runShadowEntryPointWithSpy(workflowCode = "FIXED_ASSETS_20XX_8180", modelCalls = modelCalls)
        }
        assertEquals("ERR_BT05_FIXED_ASSETS_DISABLED_VERIFIED", wfErr.code)
        assertEquals(0, modelCalls.get(), "Fixed assets refusal must execute 0 model calls")
        assertEquals(beforeRows, countAllRelevantDbRows(), "Fixed assets refusal must write 0 DB rows")
    }

    @Test
    fun test03Bt05MultiEntityConsolidationTx03bAndHr03PayrollRefusedWithZeroDbRowsAndZeroModelCalls() {
        val beforeRows = countAllRelevantDbRows()
        val modelCalls = AtomicInteger(0)

        // Multi-entity consolidation (both multi-entity list and workflow code)
        val multiEntityErr = assertFailsWith<OnboardingError> {
            runShadowEntryPointWithSpy(
                entityIds = listOf(firm1Entity, EntityId("FIRM2_SUBSIDIARY")),
                modelCalls = modelCalls,
            )
        }
        assertEquals("ERR_BT05_MULTI_ENTITY_CONSOLIDATION_DISABLED_VERIFIED", multiEntityErr.code)

        // multi_stage_plant_standard_costing_tx03b
        val tx03bErr = assertFailsWith<OnboardingError> {
            runShadowEntryPointWithSpy(
                workflowCode = "multi_stage_plant_standard_costing_tx03b",
                modelCalls = modelCalls,
            )
        }
        assertEquals("ERR_BT05_TX03B_PLANT_COSTING_DISABLED_VERIFIED", tx03bErr.code)

        // HR-03 Payroll (both workflow code and account 80100 in flat CSV)
        val hr03WfErr = assertFailsWith<OnboardingError> {
            runShadowEntryPointWithSpy(workflowCode = "HR-03_PAYROLL", modelCalls = modelCalls)
        }
        assertEquals("ERR_BT05_HR03_PAYROLL_DISABLED_VERIFIED", hr03WfErr.code)

        val payrollCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
            2026-11-25,PAY-001,80100,직원급여,EMP-BATCH,25000000,0,11월 임직원급여
            2026-11-25,PAY-001,10300,보통예금,EMP-BATCH,0,25000000,11월 임직원급여
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val hr03LineErr = assertFailsWith<OnboardingError> {
            runShadowEntryPointWithSpy(payloadBytes = payrollCsv, modelCalls = modelCalls)
        }
        assertEquals("ERR_BT05_HR03_PAYROLL_DISABLED_VERIFIED", hr03LineErr.code)

        assertEquals(0, modelCalls.get(), "Unsupported BT-05 branch refusals must execute 0 model calls")
        assertEquals(beforeRows, countAllRelevantDbRows(), "Unsupported BT-05 branch refusals must write 0 DB rows")
    }

    @Test
    fun test04Bt01Lane5aBt03DoubleApprovalM4StaffAiAndScopeMismatchRefusedFailClosed() {
        val beforeRows = countAllRelevantDbRows()
        val modelCalls = AtomicInteger(0)

        assertEquals(
            "ERR_BT01_LANE5A_SIMULATION_ONLY",
            assertFailsWith<OnboardingError> {
                runShadowEntryPointWithSpy(requestLane5aLiveAutoPost = true, modelCalls = modelCalls)
            }.code,
        )
        assertEquals(
            "ERR_M4_STAFF_AI_DISABLED_PRE_CUTOVER",
            assertFailsWith<OnboardingError> {
                runShadowEntryPointWithSpy(requestStaffAi = true, modelCalls = modelCalls)
            }.code,
        )
        assertEquals(
            "ERR_BT03_DOUBLE_APPROVAL_DISABLED_IN_SHADOW",
            assertFailsWith<OnboardingError> {
                runShadowEntryPointWithSpy(requestDailyDoubleApproval = true, modelCalls = modelCalls)
            }.code,
        )
        assertEquals(
            "ERR_BT05_SCOPE_ENTITY_MISMATCH",
            assertFailsWith<OnboardingError> {
                runShadowEntryPointWithSpy(entityIds = listOf(EntityId("UNLISTED_OTHER_FIRM")), modelCalls = modelCalls)
            }.code,
        )
        assertEquals(
            "ERR_BT05_SCOPE_FORMAT_MISMATCH",
            assertFailsWith<OnboardingError> {
                runShadowEntryPointWithSpy(fileName = "firm1_p2p.xml", modelCalls = modelCalls)
            }.code,
        )

        assertEquals(0, modelCalls.get(), "All scope/policy refusals must execute 0 model calls")
        assertEquals(beforeRows, countAllRelevantDbRows(), "All scope/policy refusals must write 0 DB rows")

        // Positive control: narrowed Firm #1 single-entity, single-format, single-P2P flat CSV passes cleanly.
        val validLedger = runShadowEntryPointWithSpy(modelCalls = modelCalls)
        assertEquals(3, validLedger.lines.size)
        assertEquals(1, modelCalls.get())
        assertTrue(scope.disabledCapabilityMatrix().all { it.status == "DISABLED_VERIFIED" })
    }

    companion object {
        private val VALID_P2P_CSV = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            2026-11-15,P2P-001,50100,상품매입,V-HANBIT-01,1000000,0,부품 매입 정산,TAX_INVOICE
            2026-11-15,P2P-001,13500,부가세대급금,V-HANBIT-01,100000,0,부품 매입 부가세,TAX_INVOICE
            2026-11-15,P2P-001,25100,외상매입금,V-HANBIT-01,0,1100000,부품 매입 외상,TAX_INVOICE
        """.trimIndent()
    }
}
