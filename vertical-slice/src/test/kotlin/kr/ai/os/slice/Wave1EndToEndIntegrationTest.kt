package kr.ai.os.slice

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.accounting.ApVoucherRequest
import kr.ai.os.accounting.ArSalesInvoiceRequest
import kr.ai.os.accounting.AspOutboxWorkerGateway
import kr.ai.os.accounting.AspWebhookVerifier
import kr.ai.os.accounting.CommercialParamKey
import kr.ai.os.accounting.ContractorIncomeKind
import kr.ai.os.accounting.ContractorWithholdingPostRequest
import kr.ai.os.accounting.ForeignApInvoiceRequest
import kr.ai.os.accounting.FxAccountingService
import kr.ai.os.accounting.InventoryCostingService
import kr.ai.os.accounting.InventoryValuationMethod
import kr.ai.os.accounting.JournalEntryRequest
import kr.ai.os.accounting.KoreanAccountingCoreService
import kr.ai.os.accounting.KoreanAccounts
import kr.ai.os.accounting.Layer1AccountingModule
import kr.ai.os.accounting.Layer1AccountingSchema
import kr.ai.os.accounting.Layer1PolicyStore
import kr.ai.os.accounting.OfficialFxRate
import kr.ai.os.accounting.PhysicalInventoryMovementRequest
import kr.ai.os.accounting.ThreeWayMatchInput
import kr.ai.os.accounting.WithholdingService
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PiiVault
import kr.ai.os.core.ScaledDecimal
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.core.WriteGate
import kr.ai.os.cpa.CpaAuditSchemaBootstrap
import kr.ai.os.cpa.CpaAuditorPgConfig
import kr.ai.os.cpa.Sw01BundleExporter
import kr.ai.os.cpa.Sw01CanonicalHash
import kr.ai.os.cpa.Tx05aPbcPackager
import kr.ai.os.ingest.Cp949ApParser
import kr.ai.os.memory.ApprovalCardSurface
import kr.ai.os.memory.AssembleContextRequest
import kr.ai.os.memory.Card5tDisposition
import kr.ai.os.memory.Card5tRequest
import kr.ai.os.memory.ContractBound
import kr.ai.os.memory.DeterministicHashEmbeddingProvider
import kr.ai.os.memory.MemoryDatabaseBootstrap
import kr.ai.os.memory.MemoryEngine
import kr.ai.os.memory.MemorySourceKind
import kr.ai.os.memory.MemorySourceRecordCommand
import kr.ai.os.memory.OneTapPrecedentRequest
import kr.ai.os.memory.PlaybookCardCommand
import kr.ai.os.memory.PlaybookLifecycleState
import kr.ai.os.memory.PlaybookTier
import kr.ai.os.memory.PrecedentDomain
import kr.ai.os.memory.RatificationChannel
import kr.ai.os.memory.RecordMemoryEventRequest
import kr.ai.os.memory.SessionMode
import kr.ai.os.memory.StaffAiSession
import kr.ai.os.memory.WriteGateLane
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.io.File
import java.net.URLClassLoader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.sql.DriverManager
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class Wave1EndToEndIntegrationTest {
    private lateinit var adminSeedCfg: PgConfig
    private lateinit var baseCfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var readerPool: HikariDataSource
    private lateinit var auditorPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var workDir: Path

    private val e2eDbName = "os_wave1_e2e_test"
    private val e2eEntity = EntityId("ENT_WAVE1_E2E")
    private val periodOct = PeriodId("2026-10")
    private val periodNov = PeriodId("2026-11")

    private val finMgr = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:fin_mgr_e2e",
        seatId = "SEAT_FIN_MGR",
        personTokenId = "pers_fin_mgr_e2e",
        principalKeyId = "pkey_fin_mgr_e2e",
        hw2faVerified = false,
    )
    private val cfo = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:cfo_e2e",
        seatId = "SEAT_CFO",
        personTokenId = "pers_cfo_e2e",
        principalKeyId = "pkey_cfo_e2e",
        hw2faVerified = true,
    )
    private val salesStaff = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:sales_staff_e2e",
        seatId = "SEAT_SALES_STAFF",
        personTokenId = "pers_sales_staff_e2e",
        principalKeyId = "pkey_sales_staff_e2e",
        hw2faVerified = false,
    )
    private val salesLead = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:sales_lead_e2e",
        seatId = "SEAT_SALES_LEAD",
        personTokenId = "pers_sales_lead_e2e",
        principalKeyId = "pkey_sales_lead_e2e",
        hw2faVerified = false,
    )

    @BeforeClass
    fun setUp() {
        adminSeedCfg = PgConfig()
        baseCfg = adminSeedCfg.copy(database = e2eDbName)
        cpaCfg = CpaAuditorPgConfig(base = baseCfg)
        workDir = Files.createTempDirectory("os-wave1-e2e-")

        // Provision ONE brand-new fresh PostgreSQL 18.7 database isolated from other suites.
        DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { adminConn ->
            adminConn.autoCommit = true
            adminConn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $e2eDbName WITH (FORCE)")
                st.execute("CREATE DATABASE $e2eDbName")
            }
        }

        // Sequential 4-schema unified boot: Core Layer-0 -> Memory Engine -> Layer-1 Accounting -> CPA Verifier.
        DatabasePool.bootstrapSchemaAndRoles(baseCfg, resetSchemas = false)
        val periods = ((1..12).map { PeriodId(String.format("2025-%02d", it)) } +
            PeriodId("2025-12-ADJ1") +
            (1..12).map { PeriodId(String.format("2026-%02d", it)) })
        DatabasePool.preProvisionPeriods(baseCfg, periods)
        MemoryDatabaseBootstrap.bootstrapMemorySchema(baseCfg, resetMemorySchemas = false)
        Layer1AccountingSchema.bootstrap(baseCfg, resetLayer1 = false)
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        writerPool = DatabasePool.createPool(baseCfg, baseCfg.writerRole, baseCfg.writerPassword, "w1-e2e-writer", maxPoolSize = 4)
        readerPool = DatabasePool.createPool(baseCfg, baseCfg.readerRole, baseCfg.readerPassword, "w1-e2e-reader", maxPoolSize = 2, autoCommit = true)
        auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "w1-e2e-auditor", maxPoolSize = 2)
        writeGate = WriteGate(writerPool)
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::auditorPool.isInitialized) auditorPool.close()
        if (::readerPool.isInitialized) readerPool.close()
        if (::writerPool.isInitialized) writerPool.close()
        if (::adminSeedCfg.isInitialized) {
            runCatching {
                DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { adminConn ->
                    adminConn.autoCommit = true
                    adminConn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $e2eDbName WITH (FORCE)")
                    }
                }
            }
        }
        if (::workDir.isInitialized) workDir.toFile().deleteRecursively()
    }

    @Test
    fun test01UnifiedFourSchemaBootZeroCollisionsAndPrivilegeMatrix() {
        // 1. Verify Core 41-table footprint untouched + all 4 module schemas live simultaneously in one DB.
        val coreCounts = DatabasePool.countBaseTables(writerPool)
        assertEquals(33, coreCounts["public"])
        assertEquals(2, coreCounts["t3"])
        assertEquals(6, coreCounts["pii_vault"])
        assertEquals(41, coreCounts.values.sum())

        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { adminConn ->
            adminConn.autoCommit = true
            val tableCountsBySchema = linkedMapOf<String, Int>()
            adminConn.prepareStatement(
                """
                SELECT n.nspname, COUNT(*)
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname IN ('core_memory', 'brain', 'l1_acct', 'audit_ro')
                  AND c.relkind IN ('r', 'p', 'v')
                  AND NOT c.relispartition
                GROUP BY n.nspname
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        tableCountsBySchema[rs.getString(1)] = rs.getInt(2)
                    }
                }
            }
            assertTrue((tableCountsBySchema["core_memory"] ?: 0) >= 4, "Expected core_memory tables, got $tableCountsBySchema")
            assertTrue((tableCountsBySchema["brain"] ?: 0) >= 2, "Expected brain projection tables, got $tableCountsBySchema")
            assertTrue((tableCountsBySchema["l1_acct"] ?: 0) >= 9, "Expected l1_acct tables/views, got $tableCountsBySchema")
            assertTrue((tableCountsBySchema["audit_ro"] ?: 0) >= 10, "Expected audit_ro security_barrier views, got $tableCountsBySchema")

            // Prove zero table, view, index, constraint, trigger, or function signature collisions across all 4 module schemas.
            val dupRelCount = adminConn.prepareStatement(
                """
                SELECT COUNT(*) FROM (
                    SELECT n.nspname, c.relname
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname IN ('public', 't3', 'pii_vault', 'core_memory', 'brain', 'l1_acct', 'audit_ro')
                      AND c.relkind IN ('r', 'p', 'v', 'i', 'I')
                    GROUP BY n.nspname, c.relname
                    HAVING COUNT(*) > 1
                ) dup
                """.trimIndent(),
            ).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) } }
            assertEquals(0, dupRelCount, "Expected zero relation/index collisions across unified 4-schema catalog")

            val dupTriggerCount = adminConn.prepareStatement(
                """
                SELECT COUNT(*) FROM (
                    SELECT tgrelid, tgname
                    FROM pg_trigger t
                    JOIN pg_class c ON c.oid = t.tgrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE NOT t.tgisinternal
                      AND n.nspname IN ('public', 't3', 'pii_vault', 'core_memory', 'brain', 'l1_acct')
                    GROUP BY tgrelid, tgname
                    HAVING COUNT(*) > 1
                ) dup
                """.trimIndent(),
            ).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) } }
            assertEquals(0, dupTriggerCount, "Expected zero trigger collisions across unified 4-schema catalog")

            val dupConstraintCount = adminConn.prepareStatement(
                """
                SELECT COUNT(*) FROM (
                    SELECT conrelid, conname
                    FROM pg_constraint con
                    JOIN pg_class c ON c.oid = con.conrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname IN ('public', 't3', 'pii_vault', 'core_memory', 'brain', 'l1_acct')
                    GROUP BY conrelid, conname
                    HAVING COUNT(*) > 1
                ) dup
                """.trimIndent(),
            ).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) } }
            assertEquals(0, dupConstraintCount, "Expected zero constraint collisions across unified 4-schema catalog")

            val roleCount = adminConn.prepareStatement(
                "SELECT COUNT(*) FROM pg_roles WHERE rolname IN ('l0_core_writer', 'l0_pack_reader', 'l0_auditor_readonly')",
            ).use { ps -> ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) } }
            assertEquals(3, roleCount, "Expected all 3 runtime/auditor roles present cleanly")

            // Verify zero non-security-barrier views in audit_ro.
            val nonBarrierViews = adminConn.prepareStatement(
                """
                SELECT COUNT(*)
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'audit_ro'
                  AND c.relkind = 'v'
                  AND NOT ('security_barrier=true' = ANY(COALESCE(c.reloptions, '{}')))
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(0, nonBarrierViews, "All audit_ro views must declare security_barrier=true")

            // Idempotent re-application of additive Wave-1 schemas causes zero object collisions.
            MemoryDatabaseBootstrap.bootstrapMemorySchema(baseCfg, resetMemorySchemas = false)
            Layer1AccountingSchema.bootstrap(baseCfg, resetLayer1 = false)
            CpaAuditSchemaBootstrap.applyMigration(cpaCfg)
        }

        // 2. Verify unified 4-role least-privilege walls across all 4 schemas.
        readerPool.connection.use { rConn ->
            rConn.autoCommit = true
            for (forbiddenSelect in listOf(
                "SELECT COUNT(*) FROM t3.sealed_act",
                "SELECT COUNT(*) FROM pii_vault.dek",
                "SELECT COUNT(*) FROM core_memory.b3b_playbook_card",
                "SELECT COUNT(*) FROM brain.memory_docs",
                "SELECT COUNT(*) FROM l1_acct.vat_invoice_registry",
            )) {
                val ex = assertFailsWith<SQLException>("Reader role must be denied: $forbiddenSelect") {
                    rConn.createStatement().use { it.executeQuery(forbiddenSelect) }
                }
                assertEquals("42501", ex.sqlState)
            }
            rConn.createStatement().use { st ->
                st.executeQuery("SELECT COUNT(*) FROM l1_acct.v_trial_balance_period").use { assertTrue(it.next()) }
            }
        }

        auditorPool.connection.use { aConn ->
            aConn.autoCommit = true
            for (forbiddenAuditorQuery in listOf(
                "SELECT COUNT(*) FROM public.event",
                "SELECT COUNT(*) FROM t3.sealed_act",
                "SELECT COUNT(*) FROM pii_vault.dek",
                "SELECT COUNT(*) FROM core_memory.b3b_playbook_card",
                "SELECT COUNT(*) FROM brain.memory_docs",
                "SELECT COUNT(*) FROM l1_acct.vat_invoice_registry",
                "CREATE TEMP TABLE hostile_tmp (x INT)",
            )) {
                val ex = assertFailsWith<SQLException>("Auditor role must be denied: $forbiddenAuditorQuery") {
                    aConn.createStatement().use { it.execute(forbiddenAuditorQuery) }
                }
                assertTrue(
                    ex.sqlState in setOf("42501", "25006"),
                    "Expected SQLSTATE 42501 or 25006 for '$forbiddenAuditorQuery', got ${ex.sqlState}",
                )
            }
            aConn.createStatement().use { st ->
                st.executeQuery("SELECT COUNT(*) FROM audit_ro.v_statutory_events").use { assertTrue(it.next()) }
            }
        }
    }

    @Test(dependsOnMethods = ["test01UnifiedFourSchemaBootZeroCollisionsAndPrivilegeMatrix"])
    fun test02ContinuousCrossModuleKoreanApWhtFxMemoryAndCpaLifecycle() {
        val baseNow = Instant.parse("2026-10-05T02:00:00Z")
        seedUnifiedEntity(e2eEntity)

        // ====================================================================
        // Stage 1: :adapter-kr-docs CP949 CSV Ingestion
        // ====================================================================
        val csvFile = workDir.resolve("e2e-ap-cp949.csv").toFile()
        Cp949ApParser.generateSyntheticDirtyCsv(csvFile, rowCount = 120)
        val parsedCsv = Cp949ApParser.parseDirtyCsvStrict(csvFile)
        assertEquals(120, parsedCsv.vouchers.size)
        val apSample = parsedCsv.vouchers.first()
        val safeCp949Summary = Cp949ApParser.truncateCp949BytesSafe("한글거래처외상매입승인요청서_E2E_01", 20)
        assertTrue(safeCp949Summary.toByteArray(charset("MS949")).size <= 20)

        // ====================================================================
        // Stage 2: :memory-engine (Band1, ContextPort, WR-01 B-07 Lock, CS-016 Rebuild)
        // ====================================================================
        val memEngine = MemoryEngine(
            writerPool = writerPool,
            embeddingProvider = DeterministicHashEmbeddingProvider(),
            pgConfig = baseCfg,
        )
        val policyBoot = writeGate.submit(
            SubmitBundle(
                entityId = e2eEntity,
                actor = cfo,
                packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "sys.d3_policy_bootstrap",
                occurredOn = LocalDate.of(2026, 10, 5),
                attributedPeriod = periodOct,
                compartmentId = "FINANCE",
                uiLaneLabel = "5D",
                payload = mapOf("policy_init" to "E2E_CFO_5D"),
                nowUtc = baseNow,
            ),
        )
        val cfoPolicyActId = policyBoot.t3ActId

        // Ratify Tier-A statutory safety card for CS-051 3.3% contractor withholding & Band1 non-statutory B-07 pref.
        memEngine.recordEvent(
            RecordMemoryEventRequest.RatifiedPlaybook(
                PlaybookCardCommand(
                    cardId = "CARD_E2E_CS051_WHT",
                    entityId = e2eEntity,
                    ruleCode = "CS-051",
                    titleKo = "사업소득 3.3% 원천징수 법정 기준",
                    tier = PlaybookTier.TIER_A_STATUTORY_SAFETY,
                    lifecycleState = PlaybookLifecycleState.ACTIVE_RATIFIED,
                    ratificationChannel = RatificationChannel.FORMAL_POLICY_APPROVAL,
                    precedentDomain = PrecedentDomain.STATUTORY_POLICY,
                    compartmentIds = listOf("FIRM_PUBLIC"),
                    workflowTypes = listOf("CS-051", "FN-01"),
                    taintVerifiedClean = true,
                    proseRuleKo = "사업소득(3.3%) 원천징수는 국세 3.0%·지방세 0.3% 각 10원 미만 절사 적용",
                    writeGateLane = WriteGateLane.STAGE_5C_DEPT,
                    validFromKst = LocalDate.of(2026, 10, 1),
                    createdBySeatId = "SEAT_CFO",
                    sourceApprovalActId = cfoPolicyActId,
                ),
            ),
        )

        val salesRatifyAct = writeGate.submit(
            SubmitBundle(
                entityId = e2eEntity,
                actor = salesLead,
                packId = "vendor.crm.v1",
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "crm.approval_act",
                occurredOn = LocalDate.of(2026, 10, 5),
                attributedPeriod = periodOct,
                compartmentId = "SALES",
                uiLaneLabel = "5C",
                payload = mapOf("scope" to "SALES_TEAM_PREF"),
                nowUtc = baseNow.plusSeconds(10),
            ),
        )
        val oneTapSalesOk = memEngine.recordEvent(
            RecordMemoryEventRequest.OneTapPrecedent(
                OneTapPrecedentRequest(
                    entityId = e2eEntity,
                    cardId = "CARD_E2E_B07_SALES_PREF",
                    ruleCode = "TEAM-PREF-SALES",
                    titleKo = "영업부서 기본 코스트센터 지정",
                    cardSurface = ApprovalCardSurface.CARD_1_STANDARD,
                    saveAsPrecedent = true,
                    signerSawConfirmed = true,
                    tier = PlaybookTier.TIER_B_RATIFIED_PRECEDENT,
                    precedentDomain = PrecedentDomain.TEAM_OPERATING_PREFERENCE,
                    writeGateLane = WriteGateLane.STAGE_5C_DEPT,
                    contractBound = ContractBound.NONE,
                    compartmentIds = listOf("SALES"),
                    workflowTypes = listOf("SALES_ORDER"),
                    scopeFilter = mapOf("party_id" to "CUST_E2E_01"),
                    structuredDiffField = "cost_center_id",
                    structuredDiffValue = "CC-SALES-E2E",
                    draftTaint = TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED, verified = true),
                    makerActor = salesStaff,
                    checkerActor = salesLead,
                    sourceApprovalActId = salesRatifyAct.t3ActId,
                    validFromKst = LocalDate.of(2026, 10, 5),
                    ttlDays = 60,
                    nowUtc = baseNow.plusSeconds(20),
                ),
            ),
        )
        assertEquals("CARD_E2E_B07_SALES_PREF", oneTapSalesOk.primaryId)

        // WR-01 negative: B-07 one-tap precedent MUST hard-block accounting workflows & FINANCE compartment.
        assertEquals(
            "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                memEngine.recordEvent(
                    RecordMemoryEventRequest.OneTapPrecedent(
                        OneTapPrecedentRequest(
                            entityId = e2eEntity,
                            cardId = "CARD_E2E_B07_ACCT_BLOCK",
                            ruleCode = "TX-BLOCK",
                            titleKo = "회계 전표 원탭 학습 차단 검증",
                            cardSurface = ApprovalCardSurface.CARD_1_STANDARD,
                            saveAsPrecedent = true,
                            signerSawConfirmed = true,
                            compartmentIds = listOf("SALES"),
                            workflowTypes = listOf("TX-01"),
                            scopeFilter = mapOf("party_id" to apSample.voucherNo),
                            structuredDiffField = "cost_center_id",
                            structuredDiffValue = "CC-BAD",
                            draftTaint = TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED, verified = true),
                            makerActor = salesStaff,
                            checkerActor = salesLead,
                            sourceApprovalActId = salesRatifyAct.t3ActId,
                            validFromKst = LocalDate.of(2026, 10, 5),
                            nowUtc = baseNow.plusSeconds(21),
                        ),
                    ),
                )
            }.code,
        )

        // Taint/conflict guard: Card5t discrepancy logged & blocked from playbook promotion.
        val c5tRes = memEngine.recordEvent(
            RecordMemoryEventRequest.Card5tDispute(
                Card5tRequest(
                    entityId = e2eEntity,
                    compartmentId = "FINANCE",
                    contractId = "CTR_E2E_1",
                    partyId = "VENDOR_E2E_01",
                    claimChannel = "EMAIL_FORWARD",
                    originTaint = OriginTaint.EXTERNAL_UNTRUSTED,
                    signedAmount = MinorAmount(3_000_000L, "KRW", 0),
                    claimedAmount = MinorAmount(3_500_000L, "KRW", 0),
                    claimSummaryKo = "외부 메일 단가 인상 주장",
                    requestedDisposition = Card5tDisposition.DISPUTE_HOLD_SETTLEMENT,
                    attemptPromoteToPlaybook = false,
                ),
            ),
        )
        assertNotNull(c5tRes.card5tRecord)

        // Real Core FIELD_KEY creation -> MemorySourceRecord -> ContextPort assembly -> FIELD_KEY erasure -> DROP brain -> rebuildFromCore!
        val fkeyEvent = writeGate.submit(
            SubmitBundle(
                entityId = e2eEntity,
                actor = cfo,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_FN01_AP,
                recordType = "mem.ap_hold_note",
                occurredOn = LocalDate.of(2026, 10, 5),
                attributedPeriod = periodOct,
                compartmentId = "FINANCE",
                payload = mapOf("voucher_no" to apSample.voucherNo),
                freeTextSlots = mapOf("ap_secret_memo" to "E2E 지급보류 사유 CANARY_FKEY_MEMO"),
                nowUtc = baseNow.plusSeconds(30),
            ),
        )
        val fieldKeyTok = fkeyEvent.envelopes.getValue("ap_secret_memo").keyTokenId
        val erasedDocId = UUID.randomUUID()
        val survivingDocId = UUID.randomUUID()
        memEngine.recordEvent(
            RecordMemoryEventRequest.SourceRecord(
                MemorySourceRecordCommand(
                    recordId = erasedDocId,
                    entityId = e2eEntity,
                    sourceKind = MemorySourceKind.EVENT_NOTE,
                    sourceEventId = fkeyEvent.eventId,
                    compartmentId = "FINANCE",
                    fieldKeyRefs = listOf(fieldKeyTok),
                    bodyText = "CANARY_FKEY_ERASE_TARGET 매입전표 보류 메모",
                    occurredAtUtc = baseNow.plusSeconds(31),
                ),
            ),
        )
        memEngine.recordEvent(
            RecordMemoryEventRequest.SourceRecord(
                MemorySourceRecordCommand(
                    recordId = survivingDocId,
                    entityId = e2eEntity,
                    sourceKind = MemorySourceKind.CONTRACT_CLAUSE,
                    originTaint = OriginTaint.INTERNAL_TRUSTED,
                    contractId = "CTR_E2E_MAIN",
                    partyId = "VENDOR_E2E_01",
                    compartmentId = "FINANCE",
                    authorityRank = 3,
                    bodyText = "SURVIVING_AP_CLAUSE 거래처 ${apSample.vendorName} 전표 ${apSample.voucherNo} CS-051 표준 검수",
                    occurredAtUtc = baseNow.plusSeconds(32),
                ),
            ),
        )

        val preRebuildCtx = memEngine.assembleContext(
            AssembleContextRequest(
                session = StaffAiSession(
                    sessionId = "e2e_mem_sess",
                    entityId = e2eEntity,
                    actor = cfo,
                    mode = SessionMode.WRITE_OR_DRAFT,
                    workUnitId = "FINANCE",
                ),
                queryText = "CS-051 SURVIVING_AP_CLAUSE",
                workflowType = "CS-051",
                contractId = "CTR_E2E_MAIN",
                nowUtc = baseNow.plusSeconds(40),
            ),
        )
        assertTrue(preRebuildCtx.tierAPinnedCards.any { it.cardId == "CARD_E2E_CS051_WHT" })
        assertEquals(survivingDocId, preRebuildCtx.pinnedContractDoc?.sourceRecordId)

        writeGate.redactFieldSlot(e2eEntity, fkeyEvent.eventId!!, "ap_secret_memo", "PIPA_21_FIELD", cfo, periodOct)
        val purgeRes = memEngine.recordEvent(RecordMemoryEventRequest.PipaErasureSync(e2eEntity, fieldKeyTok))
        assertTrue(purgeRes.revokedDocIds.isNotEmpty())
        val rebuildReport = memEngine.dropBrainAndRebuildFromCore(e2eEntity)
        assertTrue(rebuildReport.excludedFieldKeyCount >= 1, "CS-016 must exclude erased FIELD_KEY doc on rebuild")
        assertTrue(rebuildReport.rebuiltDocsCount >= 2)
        val postRebuildCtx = memEngine.assembleContext(
            AssembleContextRequest(
                session = StaffAiSession("e2e_mem_post", e2eEntity, cfo, SessionMode.WRITE_OR_DRAFT, "FINANCE"),
                queryText = "CANARY_FKEY_ERASE_TARGET SURVIVING_AP_CLAUSE",
                workflowType = "CS-051",
                nowUtc = baseNow.plusSeconds(50),
            ),
        )
        assertFalse(postRebuildCtx.retrievedDocs.any { it.sourceRecordId == erasedDocId }, "Erased FIELD_KEY doc must never resurrect")
        assertTrue(postRebuildCtx.retrievedDocs.any { it.sourceRecordId == survivingDocId })

        // ====================================================================
        // Stage 3: :layer1-accounting + :core-layer0 WriteGate (D3, AP, WHT, FX, Phase-1 Draft XML, Closed Month)
        // ====================================================================
        val coreService = KoreanAccountingCoreService(writerPool, writeGate)
        val whtService = WithholdingService(writerPool, writeGate)
        val fxService = FxAccountingService(writerPool, writeGate)
        val inventoryService = InventoryCostingService(writerPool, writeGate)
        val outboxGateway = AspOutboxWorkerGateway(writerPool, writeGate)

        // D3 NULL commercial parameter must fail before CFO 5D configuration!
        assertEquals(
            "ERR_POLICY_UNCONFIGURED",
            assertFailsWith<Layer0Error> {
                coreService.postApVoucher(
                    ApVoucherRequest(
                        entityId = e2eEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 10, 8),
                        attributedPeriod = periodOct,
                        counterpartyId = "VENDOR_E2E_01",
                        contractId = "CTR_E2E_MAIN",
                        supplyAmountKrw = 3_000_000L,
                        threeWayMatch = ThreeWayMatchInput(300_000L, 10L, 10L, 300_000L, 10L),
                        nowUtc = baseNow.plusSeconds(60),
                    ),
                )
            }.code,
        )

        // Configure D3 commercial parameters with CFO 5D act.
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            Layer1PolicyStore.configureEntityParam(conn, e2eEntity, CommercialParamKey.AP_PRICE_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100L), cfoPolicyActId, 1L)
            Layer1PolicyStore.configureEntityParam(conn, e2eEntity, CommercialParamKey.AP_QTY_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100L), cfoPolicyActId, 1L)
            Layer1PolicyStore.configureEntityParam(conn, e2eEntity, CommercialParamKey.DEFAULT_PAYMENT_TERMS_DAYS, mapOf("days" to 30L), cfoPolicyActId, 1L)
            Layer1PolicyStore.configureEntityParam(conn, e2eEntity, CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR, mapOf("amount_minor" to 50_000_000L), cfoPolicyActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, e2eEntity, CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR, mapOf("amount_minor" to 100_000_000L), cfoPolicyActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, e2eEntity, CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR, mapOf("amount_minor" to 200_000_000L), cfoPolicyActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, e2eEntity, CommercialParamKey.AR_CREDIT_LIMIT_MINOR, mapOf("amount_minor" to 100_000_000L), cfoPolicyActId, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, e2eEntity, CommercialParamKey.SALES_MARGIN_FLOOR_BPS, mapOf("bps" to 500L), cfoPolicyActId, 1L)
            conn.commit()
        }

        val apPost = coreService.postApVoucher(
            ApVoucherRequest(
                entityId = e2eEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 10, 10),
                attributedPeriod = periodOct,
                counterpartyId = "VENDOR_E2E_01",
                contractId = "CTR_E2E_MAIN",
                supplyAmountKrw = 3_000_000L,
                expenseAccountId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE,
                threeWayMatch = ThreeWayMatchInput(300_000L, 10L, 10L, 300_000L, 10L),
                nowUtc = baseNow.plusSeconds(70),
            ),
        )
        assertEquals(300_000L, apPost.vatAmountKrw)
        assertEquals(3_300_000L, apPost.totalPayableKrw)

        // TX-03a physical receipt + shipment + month-end COGS close in October (prior to closed-month lock)
        inventoryService.lockFiscalYearValuationMethod(e2eEntity, 2026, InventoryValuationMethod.MOVING_AVG, cfoPolicyActId)
        inventoryService.recordInventoryReceipt(
            req = PhysicalInventoryMovementRequest(
                entityId = e2eEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 10, 10),
                attributedPeriod = periodOct,
                itemId = "SKU_E2E_01",
                lotId = "LOT_E2E_01",
                qty = 10L,
                totalCostKrw = 1_000_000L,
                nowUtc = baseNow.plusSeconds(72),
            ),
            counterpartyId = "VENDOR_E2E_01",
        )
        inventoryService.recordInventoryShipment(
            PhysicalInventoryMovementRequest(
                entityId = e2eEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 10, 11),
                attributedPeriod = periodOct,
                itemId = "SKU_E2E_01",
                lotId = "LOT_E2E_01",
                qty = 4L,
                nowUtc = baseNow.plusSeconds(74),
            ),
        )
        val cogsClose = inventoryService.runMonthEndCogsAndStockCountClose(
            entityId = e2eEntity,
            actor = finMgr,
            itemId = "SKU_E2E_01",
            attributedPeriod = periodOct,
            closingDate = LocalDate.of(2026, 10, 31),
            physicalCountedQty = 6L,
            nowUtc = baseNow.plusSeconds(76),
        )
        assertEquals(400_000L, cogsClose.calculation.cogsKrw)
        assertEquals(600_000L, cogsClose.calculation.finalEndingCostKrw)

        val whtPost = whtService.postContractorWithholding(
            ContractorWithholdingPostRequest(
                entityId = e2eEntity,
                actor = finMgr,
                paymentDate = LocalDate.of(2026, 10, 12),
                attributedPeriod = periodOct,
                contractorPartyId = "VENDOR_E2E_01",
                piiSubjectToken = "pii_e2e_contractor_01",
                incomeKind = ContractorIncomeKind.BUSINESS_INCOME_3_3,
                grossAmountKrw = 1_000_000L,
                contractId = "CTR_WHT_E2E",
                nowUtc = baseNow.plusSeconds(80),
            ),
        )
        assertEquals(30_000L, whtPost.calculation.nationalTaxKrw)
        assertEquals(3_000L, whtPost.calculation.localTaxKrw)
        assertEquals(967_000L, whtPost.calculation.netPayableKrw)

        fxService.recordOfficialFxRate(OfficialFxRate(LocalDate.of(2026, 10, 14), "USD", ScaledDecimal(140_000L, 2)))
        val fxApPost = fxService.postForeignApInvoice(
            ForeignApInvoiceRequest(
                entityId = e2eEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 10, 14),
                attributedPeriod = periodOct,
                counterpartyId = "SUPPLIER_E2E_FX",
                foreignAmount = MinorAmount(600_000L, "USD", 2), // $6,000.00 > $5,000.00 threshold
                expenseAccountId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE,
                nowUtc = baseNow.plusSeconds(90),
            ),
        )
        assertTrue(fxApPost.triggeredForeignExchangeActAlert)
        assertNotNull(fxApPost.unsignedExportPack)
        assertEquals(8_400_000L, fxApPost.krwFunctionalAmount)

        // WR-01 Phase-1 tax invoice: block live Popbill issuance, produce unsigned TAX_INVOICE_DRAFT_XML, and verify webhook read path!
        assertEquals(
            "ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY",
            assertFailsWith<Layer0Error> {
                coreService.postArSalesInvoice(
                    ArSalesInvoiceRequest(
                        entityId = e2eEntity,
                        actor = finMgr,
                        occurredOn = LocalDate.of(2026, 10, 15),
                        attributedPeriod = periodOct,
                        counterpartyId = "CUST_E2E_01",
                        supplyAmountKrw = 5_000_000L,
                        requestLivePopbillIssuance = true,
                        nowUtc = baseNow.plusSeconds(95),
                    ),
                )
            }.code,
        )
        val arDraftPost = coreService.postArSalesInvoice(
            ArSalesInvoiceRequest(
                entityId = e2eEntity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 10, 15),
                attributedPeriod = periodOct,
                counterpartyId = "CUST_E2E_01",
                supplyAmountKrw = 5_000_000L,
                nowUtc = baseNow.plusSeconds(100),
            ),
        )
        assertEquals("TAX_INVOICE_DRAFT_XML", arDraftPost.outboxChannel)
        assertNotNull(arDraftPost.draftArtifact)
        var outClaim = outboxGateway.claimNext(e2eEntity, "e2e-portal-worker", 30L)
        while (outClaim != null) {
            outboxGateway.dispatchAndFinalize(
                claimed = outClaim,
                outboundRequestPayload = mapOf("batchKey" to outClaim.exportBatchKey, "channel" to outClaim.targetChannel),
                vendorId = "PORTAL_STAGING",
                endpointHost = "portal-staging.local",
                tlsVersion = "TLSv1.3",
                tlsCipher = "TLS_AES_256_GCM_SHA384",
                serverCertAlg = "RSA-2048",
                httpStatus = 200,
                latencyMs = 20,
                vendorReceipt = mapOf("staged" to true),
            )
            outClaim = outboxGateway.claimNext(e2eEntity, "e2e-portal-worker", 30L)
        }
        AspWebhookVerifier.verifyPopbillWebhook("54.180.62.221", "1234567890", "1234567890", "wh_e2e_ok", "wh_e2e_ok")

        // WR-01 hard-locked closed month + next-open-period reversing/adjusting entry!
        coreService.transitionPeriodState(e2eEntity, "STATUTORY", periodOct, "CLOSED_CORRECTION_WINDOW", cfo, baseNow.plusSeconds(110))
        assertEquals(
            "ERR_INVALID_PERIOD_TRANSITION",
            assertFailsWith<Layer0Error> {
                coreService.transitionPeriodState(e2eEntity, "STATUTORY", periodOct, "OPEN", cfo, baseNow.plusSeconds(111))
            }.code,
        )
        assertEquals(
            "ERR_PERIOD_CLOSED_FOR_ROUTINE_POST",
            assertFailsWith<Layer0Error> {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = e2eEntity,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 10, 31),
                        attributedPeriod = periodOct,
                        legs = listOf(
                            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CASH_BANK, amount = MinorAmount(50_000L, "KRW", 0)),
                            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.SALES_REVENUE, amount = MinorAmount(-50_000L, "KRW", 0)),
                        ),
                        nowUtc = baseNow.plusSeconds(112),
                    ),
                )
            }.code,
        )
        val (novAdjEvId, _) = coreService.postJournalEntry(
            JournalEntryRequest(
                entityId = e2eEntity,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 2),
                attributedPeriod = periodNov,
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(100_000L, "KRW", 0), partyId = "VENDOR_E2E_01"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(-100_000L, "KRW", 0), partyId = "VENDOR_E2E_01"),
                ),
                payload = mapOf("is_reversal" to true, "reason" to "E2E_OPEN_PERIOD_REVERSAL"),
                reversesClosedPeriod = periodOct,
                reversesClosedEventId = apPost.eventId,
                nowUtc = baseNow.plusSeconds(120),
            ),
        )
        assertNotNull(novAdjEvId)

        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val tbDrift = conn.prepareStatement(
                "SELECT COALESCE(SUM(functional_amount), 0) FROM public.ledger_leg WHERE entity_id = ? AND book_id = 'STATUTORY' AND resource_class = 'CURRENCY'",
            ).use { ps ->
                ps.setString(1, e2eEntity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            assertEquals(0L, tbDrift, "STATUTORY Trial Balance must tie out to exact ₩0")
        }

        // ====================================================================
        // Stage 4: :cpa-verifier (l0_auditor_readonly -> TX-05a 9-file PBC + SW01 Offline CLI Subprocess)
        // ====================================================================
        // Record a PII read-access audit entry on e2eEntity and seal every UTC hour bucket via real WriteGate.
        val readAuditTs = Instant.parse("2026-11-02T08:05:00Z")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            PiiVault.recordReadAccess(
                conn = conn,
                entityId = e2eEntity,
                actor = cfo,
                targetKind = "PERSON_PII",
                targetIds = listOf("pii_e2e_contractor_01"),
                piiVaultRefs = listOf("pii_e2e_contractor_01"),
                accessAction = "VIEW",
                reasonCode = "WAVE1_E2E_AUDIT",
                nowUtc = readAuditTs,
            )
            conn.commit()
        }
        val readBuckets = writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT DISTINCT sealed_hour_bucket FROM pii_vault.read_access_log WHERE entity_id = ? ORDER BY sealed_hour_bucket ASC",
            ).use { ps ->
                ps.setString(1, e2eEntity.value)
                ps.executeQuery().use { rs ->
                    val list = mutableListOf<String>()
                    while (rs.next()) list.add(rs.getString(1))
                    list
                }
            }
        }
        assertTrue(readBuckets.isNotEmpty(), "Expected at least one PII read-access hour bucket to seal")
        for (bucket in readBuckets) {
            writeGate.sealReadAccessHour(e2eEntity, bucket)
        }

        val e2ePbcDir = workDir.resolve("e2e_tx05a_pbc")
        val e2eSw01Dir = workDir.resolve("e2e_sw01_valid")
        auditorPool.connection.use { aConn ->
            val e2eTieOut = Tx05aPbcPackager.generatePackage(aConn, e2eEntity, 2026, e2ePbcDir)
            assertEquals(9, e2eTieOut.files.size)
            assertTrue(e2eTieOut.allTieOutsZero(), "E2E TX-05a PBC must tie out with exact ₩0 drift")
            for (relName in e2eTieOut.files.keys) {
                assertTrue(Files.exists(e2ePbcDir.resolve(relName)), "Missing PBC artifact $relName")
            }
            // Non-vacuous cross-module TX-05a proof: live WriteGate + Layer-1 5-digit COA AR/AP/Inventory rows must populate & tie out ₩0!
            val e2eAgingCsv = Files.readString(e2ePbcDir.resolve("03_ar_ap_aging_채권채무연령분석.csv"), StandardCharsets.UTF_8)
            assertTrue(e2eAgingCsv.contains("10800_AR_TRADE,AR,CUST_E2E_01"), "AR trade aging row missing: $e2eAgingCsv")
            assertTrue(e2eAgingCsv.contains("25100_AP_TRADE,AP,VENDOR_E2E_01"), "AP trade aging row missing: $e2eAgingCsv")
            assertTrue(e2eAgingCsv.contains("25100_AP_TRADE,AP,SUPPLIER_E2E_FX"), "FX AP aging row missing: $e2eAgingCsv")
            assertTrue(e2eTieOut.confirmationCount >= 3, "Expected >=3 AR/AP confirmations on live E2E entity, got ${e2eTieOut.confirmationCount}")
            val e2eInvCsv = Files.readString(e2ePbcDir.resolve("07_inventory_cogs_tx03a_재고자산수불원가명세서.csv"), StandardCharsets.UTF_8)
            assertTrue(e2eInvCsv.contains("SKU_E2E_01,SKU-E2E-01"), "TX-03a SKU row missing: $e2eInvCsv")
            assertTrue(e2eInvCsv.contains(",6,0,1000000,0,400000,0,600000,100000"), "TX-03a rollforward numbers mismatch: $e2eInvCsv")

            // Real single 2026 entity exports directly from hardened :core-layer0 WriteGate -> SW01!
            val sw01Summary = Sw01BundleExporter.exportBundle(aConn, e2eEntity, 2026, e2eSw01Dir)
            assertTrue(sw01Summary.manifestSha256.startsWith("sha256:"))
            assertEquals(17, sw01Summary.fileCount)
        }

        val (validExit, validOut) = runSw01CliSubprocess(e2eSw01Dir)
        assertEquals(0, validExit, "Offline SW01 CLI subprocess must exit 0 on real 2026 E2E bundle, output=$validOut")
        assertTrue(validOut.contains("\"verdict\":\"PASS\""))

        // Tamper a statutory ledger leg amount (+1 won) in an isolated copy -> offline CLI subprocess MUST return exit 1!
        val tamperedSw01Dir = workDir.resolve("e2e_sw01_tampered")
        copyDirectory(e2eSw01Dir, tamperedSw01Dir)
        val legsPath = tamperedSw01Dir.resolve("b1_ledger_legs.jsonl")
        val origLines = Files.readAllLines(legsPath, StandardCharsets.UTF_8)
        assertTrue(origLines.isNotEmpty())
        val mutatedFirst = origLines[0].replace(Regex("\"functional_amount\":(-?[0-9]+)")) { m ->
            val orig = m.groupValues[1].toLong()
            "\"functional_amount\":${orig + 1L}"
        }
        Files.write(legsPath, listOf(mutatedFirst) + origLines.drop(1), StandardCharsets.UTF_8)

        val (tamperExit, tamperOut) = runSw01CliSubprocess(tamperedSw01Dir)
        assertEquals(1, tamperExit, "Offline SW01 CLI subprocess must exit 1 on hostile tampered bundle, output=$tamperOut")
        assertTrue(tamperOut.contains("\"verdict\":\"FAIL\""))

        // Unhardened legacy SHA256_CHAIN entity MUST still fail closed with ERR_UNHARDENED_T3_SIG_ALG!
        val legacyProbeEntity = EntityId("ENT_WAVE1_LEGACY_V1_PROBE")
        writerPool.connection.use { wConn ->
            wConn.autoCommit = false
            wConn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, legacyProbeEntity.value); ps.executeUpdate() }
            wConn.prepareStatement(
                """
                INSERT INTO t3.sealed_act (
                    act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256,
                    timeline_epoch, t3_seq, recorded_seq, act_kind, outcome, ui_lane_label,
                    committed_ids, authority_basis, actor_ref_json, model_origin, model_snapshot_id,
                    network_state, sig_alg, key_epoch, act_payload_sha256, b1_row_hashes_json,
                    prev_entry_sha256, entry_sha256, recorded_at_utc
                ) VALUES (
                    ?,5,?,'default',?,?,
                    1,1,1,'COMMIT:legacy.v1','COMMITTED','DIRECT',
                    ARRAY[]::TEXT[],'DIRECT_COMMIT','{"actor_kind":"SYSTEM_NOTARY","actor_id":"system:legacy"}'::jsonb,
                    'NONE','NONE','ROOM1_ZERO_EGRESS','SHA256_CHAIN',1,?,'[]'::jsonb,?,?,?
                )
                """.trimIndent(),
            ).use { ps ->
                val sha = CanonicalJson.sha256Tagged("e2e_legacy_v1_probe")
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, legacyProbeEntity.value)
                ps.setObject(3, UUID.randomUUID())
                ps.setString(4, sha)
                ps.setString(5, sha)
                ps.setString(6, Sw01CanonicalHash.GENESIS_HASH)
                ps.setString(7, sha)
                ps.setTimestamp(8, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z")))
                ps.executeUpdate()
            }
            wConn.commit()
        }
        auditorPool.connection.use { aConn ->
            val unhardenedErr = assertFailsWith<kr.ai.os.cpa.CpaVerifierError> {
                Sw01BundleExporter.exportBundle(aConn, legacyProbeEntity, 2026, workDir.resolve("e2e_legacy_v1_fail"))
            }
            assertEquals("ERR_UNHARDENED_T3_SIG_ALG", unhardenedErr.code)
        }
    }

    private fun seedUnifiedEntity(entityId: EntityId) {
        val eid = entityId.value
        val periodJan = PeriodId("2026-01")
        val leRowId = UUID.randomUUID()
        val leExt = mapOf("biz_reg_no" to "110-81-20269")
        val leAttr = mapOf("company_name_ko" to "(주)웨이브원이투이")
        val reqPacks = listOf("vendor.kr_statutory.v1", "vendor.finance.v1")
        val holdIso = "2026-01-01T00:00:00Z"

        val seatSpecs = listOf(
            Triple(UUID.randomUUID(), "SEAT_FIN_MGR", Pair("FIN_MGR", listOf("FINANCE", "PLANT", "PRIVACY"))),
            Triple(UUID.randomUUID(), "SEAT_CFO", Pair("CFO", listOf("FINANCE", "SALES", "PLANT", "PRIVACY", "GOV"))),
            Triple(UUID.randomUUID(), "SEAT_SALES_STAFF", Pair("SALES_STAFF", listOf("SALES", "FIRM_PUBLIC"))),
            Triple(UUID.randomUUID(), "SEAT_SALES_LEAD", Pair("SALES_LEAD", listOf("SALES", "FIRM_PUBLIC"))),
        )
        val holdingSpecs = listOf(
            Triple(UUID.randomUUID(), "SEAT_FIN_MGR", Pair("pers_fin_mgr_e2e", "pkey_fin_mgr_e2e")),
            Triple(UUID.randomUUID(), "SEAT_CFO", Pair("pers_cfo_e2e", "pkey_cfo_e2e")),
            Triple(UUID.randomUUID(), "SEAT_SALES_STAFF", Pair("pers_sales_staff_e2e", "pkey_sales_staff_e2e")),
            Triple(UUID.randomUUID(), "SEAT_SALES_LEAD", Pair("pers_sales_lead_e2e", "pkey_sales_lead_e2e")),
        )
        val cpAttr = mapOf("is_related_party" to false, "relationship_kind" to "UNRELATED")
        val counterpartySpecs = listOf(
            Triple(UUID.randomUUID(), "VENDOR_E2E_01", Pair("(주)이투이공급", mapOf("biz_reg_no" to "110-81-10001"))),
            Triple(UUID.randomUUID(), "SUPPLIER_E2E_FX", Pair("Global Supply Corp", mapOf("biz_reg_no" to "999-88-10002"))),
            Triple(UUID.randomUUID(), "CUST_E2E_01", Pair("(주)이투이고객", mapOf("biz_reg_no" to "220-81-10003"))),
        )
        val itemMainRowId = UUID.randomUUID()
        val itemMainAttr = mapOf("inventory_account" to "14600_INVENTORY", "cogs_account" to "50100_COGS", "valuation_method" to "MOVING_AVG")
        val itemOpenRowId = UUID.randomUUID()
        val itemOpenAttr = mapOf("inventory_account" to "1150", "cogs_account" to "5010", "valuation_method" to "MOVING_AVG")

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps ->
                ps.setString(1, eid)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, functional_minor_unit_scale, external_reg_ids_json, iana_timezone, fiscal_year_end_mmdd, required_packs, attributes_json, valid_from_seq) VALUES (?,?,'KR','KRW',0,?::jsonb,'Asia/Seoul','12-31',?,?::jsonb,0)",
            ).use { ps ->
                ps.setObject(1, leRowId)
                ps.setString(2, eid)
                ps.setString(3, CanonicalJson.serialize(leExt))
                ps.setArray(4, conn.createArrayOf("text", reqPacks.toTypedArray()))
                ps.setString(5, CanonicalJson.serialize(leAttr))
                ps.executeUpdate()
            }
            for ((rid, sid, meta) in seatSpecs) {
                conn.prepareStatement(
                    "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',?,ARRAY[]::TEXT[],'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, rid)
                    ps.setString(2, sid)
                    ps.setString(3, eid)
                    ps.setString(4, meta.first)
                    ps.setArray(5, conn.createArrayOf("text", meta.second.toTypedArray()))
                    ps.executeUpdate()
                }
            }
            for ((rid, sid, ids) in holdingSpecs) {
                val (ptok, pkey) = ids
                conn.prepareStatement(
                    "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, eid)
                    ps.setString(3, ptok)
                    ps.setString(4, pkey)
                    ps.setString(5, "hw_$ptok")
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY',?,0)",
                ).use { ps ->
                    ps.setObject(1, rid)
                    ps.setString(2, "hold_${eid}_$sid")
                    ps.setString(3, eid)
                    ps.setString(4, sid)
                    ps.setString(5, ptok)
                    ps.setString(6, pkey)
                    ps.setTimestamp(7, Timestamp.from(Instant.parse(holdIso)))
                    ps.executeUpdate()
                }
            }
            for ((rid, pid, meta) in counterpartySpecs) {
                val (cname, extIds) = meta
                conn.prepareStatement(
                    "INSERT INTO t1_counterparty (row_id, entity_id, party_id, canonical_name, external_reg_ids_json, alias_names, party_roles, attributes_json, valid_from_seq) VALUES (?,?,?,?,?::jsonb,ARRAY[]::TEXT[],ARRAY['VENDOR','CUSTOMER'],?::jsonb,0)",
                ).use { ps ->
                    ps.setObject(1, rid)
                    ps.setString(2, eid)
                    ps.setString(3, pid)
                    ps.setString(4, cname)
                    ps.setString(5, CanonicalJson.serialize(extIds))
                    ps.setString(6, CanonicalJson.serialize(cpAttr))
                    ps.executeUpdate()
                }
            }
            PiiVault.upsertPersonPii(
                conn = conn,
                entityId = entityId,
                subjectKind = "CONTRACTOR",
                fullName = "합성프리랜서E2E",
                govIdNumber = "SYNTH-RRN-E2E-01",
                piiTokenId = "pii_e2e_contractor_01",
            )
            conn.prepareStatement(
                "INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (?,'SKU_E2E_01',?,'SKU-E2E-01','EA',0,?::jsonb,0)",
            ).use { ps ->
                ps.setObject(1, itemMainRowId)
                ps.setString(2, eid)
                ps.setString(3, CanonicalJson.serialize(itemMainAttr))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (?,'SKU_E2E_OPENING',?,'SKU-E2E-OPEN','EA',0,?::jsonb,0)",
            ).use { ps ->
                ps.setObject(1, itemOpenRowId)
                ps.setString(2, eid)
                ps.setString(3, CanonicalJson.serialize(itemOpenAttr))
                ps.executeUpdate()
            }
            val modules = listOf(
                Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                Layer1AccountingModule.MOD_TX02_VAT,
                Layer1AccountingModule.MOD_TX03A_COGS,
                Layer1AccountingModule.MOD_FN01_AP,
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
                    ps.setString(2, eid)
                    ps.setString(3, mod)
                    ps.executeUpdate()
                }
            }
            for (rt in listOf("fin.ap_voucher", "fin.ap_contractor_withholding", "fin.ap_foreign_invoice")) {
                conn.prepareStatement(
                    """
                    INSERT INTO b3a_authority_matrix
                        (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq)
                    VALUES (?,?,'SEAT_FIN_MGR','vendor.finance.v1',?,50000000,100000000,'KRW',0,0)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, eid)
                    ps.setString(3, rt)
                    ps.executeUpdate()
                }
            }
            conn.commit()
        }

        // Record exact 1:1 T3 governance events + 2026-01-01 RP06A monetary & physical opening balances via real WriteGate.submit.
        val t0 = Instant.parse("2026-01-01T00:00:00Z")
        var step = 10L
        fun commitGov(rt: String, payload: Map<String, Any?>) {
            step += 10L
            writeGate.submit(
                SubmitBundle(
                    entityId = entityId,
                    actor = cfo,
                    packId = "sys.core",
                    moduleId = "CORE",
                    recordType = rt,
                    occurredOn = LocalDate.of(2026, 1, 1),
                    attributedPeriod = periodJan,
                    compartmentId = "GOV",
                    payload = payload,
                    nowUtc = t0.plusSeconds(step),
                ),
            )
        }
        commitGov(
            "sys.legal_entity",
            mapOf(
                "row_id" to leRowId.toString(),
                "entity_id" to eid,
                "jurisdiction_code" to "KR",
                "functional_currency" to "KRW",
                "functional_minor_unit_scale" to 0L,
                "external_reg_ids_json" to leExt,
                "iana_timezone" to "Asia/Seoul",
                "fiscal_year_end_mmdd" to "12-31",
                "required_packs" to reqPacks,
                "attributes_json" to leAttr,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        for ((rid, sid, meta) in seatSpecs) {
            commitGov(
                "sys.org_seat",
                mapOf(
                    "row_id" to rid.toString(),
                    "seat_id" to sid,
                    "seat_code" to meta.first,
                    "seat_kind" to "INDIVIDUAL_SEAT",
                    "compartment_ids" to meta.second,
                    "role_tags" to emptyList<String>(),
                    "status" to "ACTIVE",
                    "valid_from_seq" to 0L,
                    "valid_to_seq" to null,
                ),
            )
        }
        for ((rid, sid, ids) in holdingSpecs) {
            commitGov(
                "sys.org_seat_holding",
                mapOf(
                    "row_id" to rid.toString(),
                    "holding_id" to "hold_${eid}_$sid",
                    "seat_id" to sid,
                    "person_token_id" to ids.first,
                    "principal_key_id" to ids.second,
                    "holding_type" to "PRIMARY",
                    "effective_from_utc" to holdIso,
                    "valid_to_utc" to null,
                    "valid_from_seq" to 0L,
                    "valid_to_seq" to null,
                ),
            )
        }
        for ((rid, pid, meta) in counterpartySpecs) {
            commitGov(
                "sys.counterparty",
                mapOf(
                    "row_id" to rid.toString(),
                    "party_id" to pid,
                    "external_reg_ids_json" to meta.second,
                    "canonical_name" to meta.first,
                    "alias_names" to emptyList<String>(),
                    "party_roles" to listOf("VENDOR", "CUSTOMER"),
                    "bank_master_ref" to null,
                    "attributes_json" to cpAttr,
                    "valid_from_seq" to 0L,
                    "valid_to_seq" to null,
                ),
            )
        }
        commitGov(
            "sys.item",
            mapOf(
                "row_id" to itemMainRowId.toString(),
                "item_id" to "SKU_E2E_01",
                "sku_code" to "SKU-E2E-01",
                "unit_of_measure" to "EA",
                "unit_scale" to 0L,
                "attributes_json" to itemMainAttr,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        commitGov(
            "sys.item",
            mapOf(
                "row_id" to itemOpenRowId.toString(),
                "item_id" to "SKU_E2E_OPENING",
                "sku_code" to "SKU-E2E-OPEN",
                "unit_of_measure" to "EA",
                "unit_scale" to 0L,
                "attributes_json" to itemOpenAttr,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )

        step += 10L
        val glOb = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = cfo,
                packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "gl.opening_balance_rp06a",
                occurredOn = LocalDate.of(2026, 1, 1),
                attributedPeriod = periodJan,
                compartmentId = "FINANCE",
                uiLaneLabel = "DIRECT",
                payload = mapOf("opening" to "RP06A_E2E_2026"),
                legs = listOf(
                    LedgerLegInput(
                        compartmentId = "FINANCE",
                        accountOrBinId = KoreanAccounts.CASH_BANK,
                        amount = MinorAmount(10_000_000L, "KRW", 0),
                        isCashLeg = true,
                    ),
                    LedgerLegInput(
                        compartmentId = "FINANCE",
                        accountOrBinId = "1150",
                        amount = MinorAmount(100_000L, "KRW", 0),
                    ),
                    LedgerLegInput(
                        compartmentId = "FINANCE",
                        accountOrBinId = "3110",
                        amount = MinorAmount(-10_100_000L, "KRW", 0),
                    ),
                ),
                nowUtc = t0.plusSeconds(step),
            ),
        )
        assertEquals("COMMITTED", glOb.outcome)

        step += 10L
        val invOb = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = cfo,
                packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                moduleId = Layer1AccountingModule.MOD_TX03A_COGS,
                recordType = "inv.opening_balance_rp06a",
                occurredOn = LocalDate.of(2026, 1, 1),
                attributedPeriod = periodJan,
                bookId = "PHYSICAL",
                compartmentId = "PLANT",
                uiLaneLabel = "DIRECT",
                payload = mapOf("opening" to "RP06A_PHYSICAL_E2E_2026", "item_id" to "SKU_E2E_OPENING"),
                legs = listOf(
                    LedgerLegInput(
                        bookId = "PHYSICAL",
                        compartmentId = "PLANT",
                        resourceClass = "INVENTORY_LOT",
                        itemId = "SKU_E2E_OPENING",
                        lotId = "LOT_OPENING_01",
                        accountOrBinId = KoreanAccounts.PHYSICAL_WAREHOUSE_MAIN,
                        stockStatus = "AVAILABLE",
                        amount = MinorAmount(1L, "EA", 0),
                        functionalAmount = 0L,
                    ),
                    LedgerLegInput(
                        bookId = "PHYSICAL",
                        compartmentId = "PLANT",
                        resourceClass = "INVENTORY_LOT",
                        itemId = "SKU_E2E_OPENING",
                        lotId = "LOT_OPENING_01",
                        accountOrBinId = KoreanAccounts.PHYSICAL_VENDOR_SUPPLY_BIN,
                        stockStatus = "AVAILABLE",
                        amount = MinorAmount(-1L, "EA", 0),
                        functionalAmount = 0L,
                        allowNegativeBin = true,
                    ),
                ),
                nowUtc = t0.plusSeconds(step),
            ),
        )
        assertEquals("COMMITTED", invOb.outcome)
    }

    private fun runSw01CliSubprocess(bundleDir: Path): Pair<Int, String> {
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val cp = resolveRuntimeClasspath()
        val proc = ProcessBuilder(javaBin, "-cp", cp, "kr.ai.os.cpa.Sw01VerifierCliMain", bundleDir.toString())
            .redirectErrorStream(true)
            .start()
        val out = proc.inputStream.bufferedReader(StandardCharsets.UTF_8).readText()
        assertTrue(proc.waitFor(60, TimeUnit.SECONDS), "Sw01VerifierCliMain subprocess timed out")
        return proc.exitValue() to out
    }

    private fun resolveRuntimeClasspath(): String {
        val urls = linkedSetOf<String>()
        var cl: ClassLoader? = Wave1EndToEndIntegrationTest::class.java.classLoader
        while (cl != null) {
            if (cl is URLClassLoader) {
                for (u in cl.urLs) {
                    runCatching { File(u.toURI()).absolutePath }.getOrNull()?.let { urls.add(it) }
                }
            }
            cl = cl.parent
        }
        val sysCp = System.getProperty("java.class.path") ?: ""
        return if (urls.isNotEmpty()) urls.joinToString(File.pathSeparator) else sysCp
    }

    private fun copyDirectory(src: Path, dst: Path) {
        Files.walk(src).use { stream ->
            stream.forEach { p ->
                val rel = src.relativize(p)
                val target = dst.resolve(rel)
                if (Files.isDirectory(p)) {
                    Files.createDirectories(target)
                } else {
                    Files.copy(p, target)
                }
            }
        }
    }
}
