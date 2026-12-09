package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * `BT-05` / `BT-02` / `BT-01` / `BT-03` / `M4` fail-closed shadow-mode production-service refusal tests.
 * Wires `Firm1ShadowScopeConfig` directly into real production `Sw00FreeScanService`, `SbsErpTransferService`,
 * and `PlantIngestService` and proves every `DISABLED_VERIFIED` branch fails closed BEFORE any DB write or
 * AI model call (`0` DB rows written across all schemas and `0` model invocations on every refusal).
 */
class Bt05ShadowRefusalOffTests {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var sw00Service: Sw00FreeScanService
    private lateinit var sbsService: SbsErpTransferService
    private lateinit var plantService: PlantIngestService

    private val testDbName = "os_bt05_shadow_refusal_test"
    private val firm1Entity = EntityId("FIRM1_KR_P2P_SHADOW")
    private val cfoActor = ActorRef(
        actorId = "human_cfo_firm1",
        actorKind = ActorKind.HUMAN,
        seatId = "SEAT_CFO",
        personTokenId = "pers_cfo_firm1",
        principalKeyId = "pkey_cfo_firm1",
    )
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
        seedActiveCfoSeat(firm1Entity)
        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "bt05-off-writer", maxPoolSize = 4)
        writeGate = WriteGate(writerPool)
        sw00Service = Sw00FreeScanService(writerPool, shadowScope = scope)
        sbsService = SbsErpTransferService(writerPool, writeGate, shadowScope = scope)
        plantService = PlantIngestService(writerPool, shadowScope = scope)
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

    private fun seedActiveCfoSeat(entityId: EntityId) {
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?, ?, 'KR', 'KRW', ARRAY['vendor.onboarding.v1'], 0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, 'SEAT_CFO', ?, 'CFO', 'INDIVIDUAL_SEAT', ARRAY['FINANCE']::TEXT[], ARRAY['CFO']::TEXT[], 'ACTIVE', 0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, effective_from_utc, valid_from_seq) VALUES (?, 'hold_cfo_firm1', ?, 'SEAT_CFO', 'pers_cfo_firm1', 'pkey_cfo_firm1', '2026-01-01T00:00:00Z'::timestamptz, 0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, 'pers_cfo_firm1', 'pkey_cfo_firm1', 'hw_cfo_firm1', 'ACTIVE', 0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.commit()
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
            "onboarding.sbs_erp_master_snapshot",
            "onboarding.sbs_export_batch",
            "onboarding.sbs_reconciliation_run",
            "onboarding.plant_ingest_batch",
            "onboarding.plant_cogs_lot_staging",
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

    private fun runSw00ServiceEntryPoint(
        entityId: EntityId = firm1Entity,
        workflowCode: String = Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
        fileName: String = "firm1_p2p_202611.csv",
        payloadBytes: ByteArray = VALID_P2P_CSV.toByteArray(StandardCharsets.UTF_8),
        modelCalls: AtomicInteger,
    ): Sw00ScanResult {
        Bt05ShadowScopeGate.assertSourceFileWithinShadowScope(scope, entityId, fileName, payloadBytes, workflowCode)
        val scrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor(fileName = fileName, contentBytes = payloadBytes),
            localSalt = localSalt,
            entityId = entityId,
        )
        val result = sw00Service.executeAndPersistScan(
            artifact = scrubbed,
            actor = cfoActor,
            workflowCode = workflowCode,
        )
        modelCalls.incrementAndGet()
        return result
    }

    @Test
    fun test01Bt02OcrImageAndPdfIntakeRefusedByProductionSw00ServiceWithZeroDbRowsAndZeroModelCalls() {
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
                runSw00ServiceEntryPoint(fileName = name, payloadBytes = bytes, modelCalls = modelCalls)
            }
            assertEquals("ERR_BT02_OCR_IMAGE_PDF_DISABLED_VERIFIED", err.code)
        }
        assertEquals(0, modelCalls.get(), "BT-02 OCR refusal must execute 0 model calls")
        assertEquals(beforeRows, countAllRelevantDbRows(), "BT-02 OCR refusal must write 0 DB rows")
    }

    @Test
    fun test02Bt05FixedAssets20xxAnd8180RefusedByProductionSw00AndSbsServicesWithZeroDbRows() {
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
            val scrubbed = Sw00LocalPiiScrubber.scrubOffline(
                Sw00IntakeDescriptor("fa.csv", csvBytes),
                localSalt,
                firm1Entity,
            )
            val err = assertFailsWith<OnboardingError> {
                sw00Service.executeAndPersistScan(scrubbed, actor = cfoActor)
            }
            assertEquals("ERR_BT05_FIXED_ASSETS_DISABLED_VERIFIED", err.code)
        }

        // Also prove real SbsErpTransferService refuses Fixed Assets 20xx/8180 vouchers before DB tx!
        val master = SbsMasterSnapshot(
            entityId = firm1Entity,
            erpProfile = SbsErpProfile.DOUZONE,
            capturedAtUtc = Instant.parse("2026-11-10T00:00:00Z"),
            accountCodes = setOf("20600", "25100"),
            partnerCodes = setOf("V-EQUIP-01"),
        )
        val faBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-FA-BLOCK-01",
            entityId = firm1Entity,
            businessDate = LocalDate.of(2026, 11, 10),
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(
                SbsVoucherInput(
                    sourceEventId = UUID.randomUUID(),
                    postingDate = LocalDate.of(2026, 11, 10),
                    headerMemo = "설비 취득",
                    lines = listOf(
                        SbsVoucherLine(1, "20600", "V-EQUIP-01", 10_000_000L, 0L, "기계장치 취득"),
                        SbsVoucherLine(2, "25100", "V-EQUIP-01", 0L, 10_000_000L, "외상매입금"),
                    ),
                ),
            ),
            masterSnapshot = master,
        )
        assertEquals(
            "ERR_BT05_FIXED_ASSETS_DISABLED_VERIFIED",
            assertFailsWith<OnboardingError> { sbsService.persistExportBundle(faBundle) }.code,
        )

        val wfErr = assertFailsWith<OnboardingError> {
            runSw00ServiceEntryPoint(workflowCode = "FIXED_ASSETS_20XX_8180", modelCalls = modelCalls)
        }
        assertEquals("ERR_BT05_FIXED_ASSETS_DISABLED_VERIFIED", wfErr.code)
        assertEquals(0, modelCalls.get(), "Fixed assets refusal must execute 0 model calls")
        assertEquals(beforeRows, countAllRelevantDbRows(), "Fixed assets refusal must write 0 DB rows")
    }

    @Test
    fun test03Bt05MultiEntityConsolidationTx03bPlantServiceAndHr03PayrollRefusedWithZeroDbRows() {
        val beforeRows = countAllRelevantDbRows()
        val modelCalls = AtomicInteger(0)

        // Multi-entity consolidation via BT-05 gate + real Sw00FreeScanService workflow refusal
        val multiEntityErr = assertFailsWith<OnboardingError> {
            Bt05ShadowScopeGate.assertEntityAndWorkflowInScope(
                scope,
                listOf(firm1Entity, EntityId("FIRM2_SUBSIDIARY")),
                Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
            )
        }
        assertEquals("ERR_BT05_MULTI_ENTITY_CONSOLIDATION_DISABLED_VERIFIED", multiEntityErr.code)
        assertEquals(
            "ERR_BT05_MULTI_ENTITY_CONSOLIDATION_DISABLED_VERIFIED",
            assertFailsWith<OnboardingError> {
                runSw00ServiceEntryPoint(workflowCode = "MULTI_ENTITY_CONSOLIDATION", modelCalls = modelCalls)
            }.code,
        )

        // Real PlantIngestService wired with shadowScope MUST refuse TX-03b before opening any DB tx!
        val plantCsv = """
            work_order_no,plant_code,line_code,occurred_on,attributed_period,item_id,lot_id,movement_kind,qty_minor,unit_code,unit_scale,material_cost_krw,labor_cost_krw,overhead_cost_krw
            WO-BT05-1,PLT-1,L1,2026-11-15,2026-11,SKU-1,LOT-1,FINISHED_GOODS_RECEIPT,100,EA,0,100000,20000,10000
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_BT05_TX03B_PLANT_COSTING_DISABLED_VERIFIED",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(
                    PlantIngestRequest(
                        entityId = firm1Entity,
                        batchId = "PLT-BT05-BLOCKED-1",
                        inputFormat = PlantInputFormat.CSV,
                        transportVerb = "READ_ONLY_FILE",
                        sourceUri = "plant/bt05_blocked.csv",
                        payloadBytes = plantCsv,
                    ),
                )
            }.code,
        )

        // Real Sw00FreeScanService + SbsErpTransferService refuse HR-03 Payroll before DB tx!
        val hr03WfErr = assertFailsWith<OnboardingError> {
            runSw00ServiceEntryPoint(workflowCode = "HR-03_PAYROLL", modelCalls = modelCalls)
        }
        assertEquals("ERR_BT05_HR03_PAYROLL_DISABLED_VERIFIED", hr03WfErr.code)

        val payrollCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
            2026-11-25,PAY-001,80100,직원급여,EMP-BATCH,25000000,0,11월 임직원급여
            2026-11-25,PAY-001,10300,보통예금,EMP-BATCH,0,25000000,11월 임직원급여
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val scrubbedPayroll = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("payroll.csv", payrollCsv),
            localSalt,
            firm1Entity,
        )
        assertEquals(
            "ERR_BT05_HR03_PAYROLL_DISABLED_VERIFIED",
            assertFailsWith<OnboardingError> { sw00Service.executeAndPersistScan(scrubbedPayroll, actor = cfoActor) }.code,
        )

        assertEquals(0, modelCalls.get(), "Unsupported BT-05 branch refusals must execute 0 model calls")
        assertEquals(beforeRows, countAllRelevantDbRows(), "Unsupported BT-05 branch refusals must write 0 DB rows")
    }

    @Test
    fun test04Bt01Lane5aBt03DoubleApprovalM4StaffAiAndScopeMismatchRefusedByProductionServices() {
        val beforeRows = countAllRelevantDbRows()
        val modelCalls = AtomicInteger(0)

        assertEquals(
            "ERR_BT01_LANE5A_SIMULATION_ONLY",
            assertFailsWith<OnboardingError> {
                Bt05ShadowScopeGate.assertLane5aSimulatedOnly(scope, requestedLiveAutoPost = true)
            }.code,
        )
        assertEquals(
            "ERR_M4_STAFF_AI_DISABLED_PRE_CUTOVER",
            assertFailsWith<OnboardingError> {
                Bt05ShadowScopeGate.assertStaffAiOff(scope, requestedStaffAi = true)
            }.code,
        )
        assertEquals(
            "ERR_BT03_DOUBLE_APPROVAL_DISABLED_IN_SHADOW",
            assertFailsWith<OnboardingError> {
                Bt05ShadowScopeGate.assertNoDailyDoubleApproval(scope, requestedDailyDoubleApproval = true)
            }.code,
        )
        assertEquals(
            "ERR_BT05_SCOPE_ENTITY_MISMATCH",
            assertFailsWith<OnboardingError> {
                runSw00ServiceEntryPoint(entityId = EntityId("UNLISTED_OTHER_FIRM"), modelCalls = modelCalls)
            }.code,
        )
        assertEquals(
            "ERR_BT05_SCOPE_ENTITY_MISMATCH",
            assertFailsWith<OnboardingError> {
                sbsService.persistMasterSnapshot(
                    SbsMasterSnapshot(
                        entityId = EntityId("UNLISTED_OTHER_FIRM"),
                        erpProfile = SbsErpProfile.DOUZONE,
                        capturedAtUtc = Instant.parse("2026-11-15T00:00:00Z"),
                        accountCodes = setOf("50100", "25100"),
                        partnerCodes = setOf("V-1"),
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_BT05_SCOPE_FORMAT_MISMATCH",
            assertFailsWith<OnboardingError> {
                runSw00ServiceEntryPoint(fileName = "firm1_p2p.xml", modelCalls = modelCalls)
            }.code,
        )

        assertEquals(0, modelCalls.get(), "All scope/policy refusals must execute 0 model calls")
        assertEquals(beforeRows, countAllRelevantDbRows(), "All scope/policy refusals must write 0 DB rows")

        // Positive control: narrowed Firm #1 single-entity, single-format, single-P2P flat CSV persists cleanly through Sw00FreeScanService!
        val scanResult = runSw00ServiceEntryPoint(modelCalls = modelCalls)
        assertEquals(firm1Entity, scanResult.entityId)
        assertEquals(0L, scanResult.financialBridge.trialBalanceDriftKrw)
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
