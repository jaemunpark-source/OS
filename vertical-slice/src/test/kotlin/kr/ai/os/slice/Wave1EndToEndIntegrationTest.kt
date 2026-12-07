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
import kr.ai.os.accounting.PhysicalInventoryMovementRequest
import kr.ai.os.accounting.SmbsRate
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
import kr.ai.os.core.SparseMerkleTree256
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.core.WriteGate
import kr.ai.os.cpa.CpaAuditSchemaBootstrap
import kr.ai.os.cpa.CpaAuditorPgConfig
import kr.ai.os.cpa.CpaVerifierModule
import kr.ai.os.cpa.Sw01BundleExporter
import kr.ai.os.cpa.Sw01CanonicalHash
import kr.ai.os.cpa.Sw01OfflineVerifier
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
import java.sql.Connection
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
    private val hardenedEntity = EntityId("ENT_WAVE1_CPA_HARDENED")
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

        fxService.recordSmbsRate(SmbsRate(LocalDate.of(2026, 10, 14), "USD", ScaledDecimal(140_000L, 2)))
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
        val e2ePbcDir = workDir.resolve("e2e_tx05a_pbc")
        val e2eSw01RawDir = workDir.resolve("e2e_sw01_raw")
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

            // Frozen :core-layer0 WriteGate produces SHA256_CHAIN (vs SW01 SHA256_CHAIN_V2_HARDENED); exporter fails closed instead of forging sig_alg!
            val unhardenedErr = assertFailsWith<kr.ai.os.cpa.CpaVerifierError> {
                Sw01BundleExporter.exportBundle(aConn, e2eEntity, 2026, e2eSw01RawDir)
            }
            assertEquals("ERR_UNHARDENED_T3_SIG_ALG", unhardenedErr.code)
        }

        // Seed hardened SW01_HARDENED_V2 entity inside the SAME unified 4-schema PG 18.7 DB -> TX-05a PBC -> SW01 export -> offline CLI!
        writerPool.connection.use { wConn ->
            seedMinimalHardenedSw01Ledger(wConn, hardenedEntity, 2025)
        }
        val hardenedPbcDir = workDir.resolve("hardened_tx05a_pbc")
        val hardenedSw01Dir = workDir.resolve("hardened_sw01_valid")
        auditorPool.connection.use { aConn ->
            val pbc = Tx05aPbcPackager.generatePackage(aConn, hardenedEntity, 2025, hardenedPbcDir)
            assertEquals(9, pbc.files.size)
            assertTrue(pbc.allTieOutsZero())

            val sw01Summary = Sw01BundleExporter.exportBundle(aConn, hardenedEntity, 2025, hardenedSw01Dir)
            assertTrue(sw01Summary.manifestSha256.startsWith("sha256:"))
        }

        val (validExit, validOut) = runSw01CliSubprocess(hardenedSw01Dir)
        assertEquals(0, validExit, "Offline SW01 CLI subprocess must exit 0 on valid bundle, output=$validOut")
        assertTrue(validOut.contains("\"verdict\":\"PASS\""))

        // Tamper a statutory ledger leg amount in an isolated copy -> offline CLI subprocess MUST return exit 1!
        val tamperedSw01Dir = workDir.resolve("hardened_sw01_tampered")
        copyDirectory(hardenedSw01Dir, tamperedSw01Dir)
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
    }

    private fun seedUnifiedEntity(entityId: EntityId) {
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
                Triple("SEAT_FIN_MGR", "FIN_MGR", arrayOf("FINANCE", "PLANT", "PRIVACY")),
                Triple("SEAT_CFO", "CFO", arrayOf("FINANCE", "SALES", "PLANT", "PRIVACY", "GOV")),
                Triple("SEAT_SALES_STAFF", "SALES_STAFF", arrayOf("SALES", "FIRM_PUBLIC")),
                Triple("SEAT_SALES_LEAD", "SALES_LEAD", arrayOf("SALES", "FIRM_PUBLIC")),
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
                Triple("SEAT_FIN_MGR", "pers_fin_mgr_e2e", "pkey_fin_mgr_e2e"),
                Triple("SEAT_CFO", "pers_cfo_e2e", "pkey_cfo_e2e"),
                Triple("SEAT_SALES_STAFF", "pers_sales_staff_e2e", "pkey_sales_staff_e2e"),
                Triple("SEAT_SALES_LEAD", "pers_sales_lead_e2e", "pkey_sales_lead_e2e"),
            )
            for ((sid, ptok, pkey) in holdings) {
                conn.prepareStatement(
                    "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, ptok)
                    ps.setString(4, pkey)
                    ps.setString(5, "hw_$ptok")
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY','2026-01-01T00:00:00Z',0)",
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
            val counterparties = listOf(
                Triple("VENDOR_E2E_01", "(주)이투이공급", mapOf("biz_reg_no" to "110-81-10001")),
                Triple("SUPPLIER_E2E_FX", "Global Supply Corp", mapOf("biz_reg_no" to "999-88-10002")),
                Triple("CUST_E2E_01", "(주)이투이고객", mapOf("biz_reg_no" to "220-81-10003")),
            )
            for ((pid, cname, extIds) in counterparties) {
                conn.prepareStatement(
                    "INSERT INTO t1_counterparty (row_id, entity_id, party_id, canonical_name, external_reg_ids_json, party_roles, attributes_json, valid_from_seq) VALUES (?,?,?,?,?::jsonb,ARRAY['VENDOR','CUSTOMER'],'{\"is_related_party\":false,\"relationship_kind\":\"UNRELATED\"}'::jsonb,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, pid)
                    ps.setString(4, cname)
                    ps.setString(5, CanonicalJson.serialize(extIds))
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
                "INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (?,'SKU_E2E_01',?,'SKU-E2E-01','EA',0,'{\"inventory_account\":\"14600_INVENTORY\",\"cogs_account\":\"50100_COGS\",\"valuation_method\":\"MOVING_AVG\"}'::jsonb,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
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
                    ps.setString(2, entityId.value)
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
                    ps.setString(2, entityId.value)
                    ps.setString(3, rt)
                    ps.executeUpdate()
                }
            }
            conn.commit()
        }
    }

    private fun seedMinimalHardenedSw01Ledger(conn: Connection, entityId: EntityId, fiscalYear: Int) {
        val eid = entityId.value
        val actor = ActorRef(ActorKind.HUMAN, "human:cfo_h", "SEAT_CFO", "pers_cfo_h", "pkey_cfo_h", hw2faVerified = true)
        val notary = ActorRef(ActorKind.SYSTEM_NOTARY, "system:notary", principalKeyId = "notary_key_1")
        var recSeq = 0L
        var t3Seq = 0L
        var prevHash = Sw01CanonicalHash.GENESIS_HASH
        var ts = Instant.parse("$fiscalYear-01-01T00:00:00Z")

        fun detId(tag: String): UUID = UUID.nameUUIDFromBytes("$eid|$tag".toByteArray(StandardCharsets.UTF_8))

        fun appendHardenedAct(
            actId: UUID,
            bundleId: UUID,
            bundleSha: String,
            actKind: String,
            outcome: String,
            uiLane: String,
            committedIds: List<String>,
            authorityBasis: String,
            actMetadata: Map<String, Any?>,
            actActor: ActorRef,
            actPayloadSha: String,
            b1Hashes: List<Map<String, Any>>,
            bumpSeq: Long?,
            actTs: Instant,
        ) {
            t3Seq++
            val entrySha = Sw01CanonicalHash.computeT3EntrySha256(
                actId = actId.toString(),
                coreSchemaVersion = 5,
                entityId = eid,
                chainId = "default",
                timelineEpoch = 1L,
                t3Seq = t3Seq,
                recordedSeq = bumpSeq,
                actKind = actKind,
                outcome = outcome,
                uiLaneLabel = uiLane,
                committedIds = committedIds,
                stagedProposalId = null,
                signatureScope = null,
                authorityBasis = authorityBasis,
                signerSawSha256 = null,
                highRiskAcks = emptyMap<String, Any?>(),
                parentBatchActId = null,
                actMetadata = actMetadata,
                actorRef = actActor.toCanonicalMap(),
                principalKeyId = actActor.principalKeyId,
                modelOrigin = "NONE",
                modelSnapshotId = "NONE",
                promptTemplateSha256 = null,
                networkState = "ROOM1_ZERO_EGRESS",
                sigAlg = CpaVerifierModule.HARDENED_SIG_ALG,
                keyEpoch = 1,
                bundleId = bundleId.toString(),
                bundleSha256 = bundleSha,
                actPayloadSha256 = actPayloadSha,
                b1RowHashes = b1Hashes,
                prevEntrySha256 = prevHash,
                recordedAtEpochMicros = Sw01CanonicalHash.toEpochMicros(actTs),
                shippedExternal = false,
            )
            conn.prepareStatement(
                """
                INSERT INTO t3.sealed_act (
                    act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256,
                    timeline_epoch, t3_seq, recorded_seq, act_kind, outcome,
                    ui_lane_label, committed_ids, signature_scope, authority_basis,
                    act_metadata_json, actor_ref_json, principal_key_id, model_origin, model_snapshot_id,
                    network_state, sig_alg, key_epoch, act_payload_sha256, b1_row_hashes_json,
                    prev_entry_sha256, entry_sha256, recorded_at_utc
                ) VALUES (?,5,?,'default',?,?,1,?,?,?,?,?,?,NULL,?,?::jsonb,?::jsonb,?, 'NONE','NONE','ROOM1_ZERO_EGRESS',?,1,?,?::jsonb,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, actId)
                ps.setString(2, eid)
                ps.setObject(3, bundleId)
                ps.setString(4, bundleSha)
                ps.setLong(5, t3Seq)
                if (bumpSeq != null) ps.setLong(6, bumpSeq) else ps.setNull(6, java.sql.Types.BIGINT)
                ps.setString(7, actKind)
                ps.setString(8, outcome)
                ps.setString(9, uiLane)
                ps.setArray(10, conn.createArrayOf("text", committedIds.toTypedArray()))
                ps.setString(11, authorityBasis)
                ps.setString(12, CanonicalJson.serialize(actMetadata))
                ps.setString(13, CanonicalJson.serialize(actActor.toCanonicalMap()))
                ps.setString(14, actActor.principalKeyId)
                ps.setString(15, CpaVerifierModule.HARDENED_SIG_ALG)
                ps.setString(16, actPayloadSha)
                ps.setString(17, CanonicalJson.serialize(b1Hashes))
                ps.setString(18, prevHash)
                ps.setString(19, entrySha)
                ps.setTimestamp(20, Timestamp.from(actTs))
                ps.executeUpdate()
            }
            prevHash = entrySha
            conn.prepareStatement(
                """
                UPDATE t3.entity_chain_head
                SET last_recorded_seq = GREATEST(last_recorded_seq, COALESCE(?, last_recorded_seq)),
                    last_t3_seq = ?, last_recorded_at = ?, last_entry_sha256 = ?
                WHERE entity_id = ? AND chain_id = 'default'
                """.trimIndent(),
            ).use { ps ->
                if (bumpSeq != null) ps.setLong(1, bumpSeq) else ps.setNull(1, java.sql.Types.BIGINT)
                ps.setLong(2, t3Seq)
                ps.setTimestamp(3, Timestamp.from(actTs))
                ps.setString(4, entrySha)
                ps.setString(5, eid)
                ps.executeUpdate()
            }
        }

        fun commitEvent(
            tag: String,
            occurredOn: LocalDate,
            period: String,
            packId: String,
            recordType: String,
            compartmentId: String,
            authorityBasis: String,
            payload: Map<String, Any?>,
            legs: List<Pair<String, Long>> = emptyList(),
            partyId: String? = null,
        ) {
            ts = ts.plusSeconds(60)
            recSeq++
            val actId = detId("act_$tag")
            val evId = detId("ev_$tag")
            val recId = detId("rec_$tag")
            val bndId = detId("bnd_$tag")
            val effMicros = Sw01CanonicalHash.toEpochMicros(ts)
            val contentSha = Sw01CanonicalHash.computeEventContentSha256(5, recordType, recId.toString(), 1, "POSTED", payload, emptyMap())
            val evZk = CanonicalJson.computeEventZkLeaf(eid, evId, recSeq, occurredOn, null, period, "STATUTORY", recordType, contentSha)
            val evZkHex = evZk.joinToString("") { String.format("%02x", it) }
            val taintMap = mapOf("origin" to "INTERNAL_TRUSTED", "verified" to true, "fence_tags" to emptyList<String>(), "overlay_ids" to emptyList<String>(), "crosswalk_state" to 1)
            val evRowMap = linkedMapOf<String, Any?>(
                "core_schema_version" to 5, "event_id" to evId.toString(), "entity_id" to eid, "chain_id" to "default",
                "recorded_seq" to recSeq, "recorded_at_epoch_us" to effMicros, "occurred_on" to occurredOn.toString(),
                "governing_contract_signed_on" to null, "attributed_period" to period, "book_id" to "STATUTORY",
                "pack_id" to packId, "pack_semver" to "1.0.0", "payload_schema_version" to 1,
                "record_type" to recordType, "record_id" to recId.toString(), "version_no" to 1, "status" to "POSTED",
                "authority_mode" to "NATIVE", "compartment_id" to compartmentId, "derived_wall_set" to emptyList<String>(),
                "security_fence_tags" to emptyList<String>(), "parent_event_id" to null, "causal_root_event_id" to null,
                "causal_hop_depth" to 0, "target_ref" to null, "violation_flags" to emptyList<String>(),
                "declined_options_json" to emptyList<Any?>(), "outcome_watch_json" to null, "intervention_tag" to "STANDARD",
                "context_provenance_json" to null, "evidence_anchors_json" to emptyList<Any?>(),
                "payload_json" to payload, "text_envelopes_json" to emptyMap<String, Any?>(), "content_sha256" to contentSha,
                "zk_leaf_sha256_hex" to evZkHex, "actor_ref" to actor.toCanonicalMap(), "taint_envelope" to taintMap,
                "evidence_refs" to emptyList<String>(), "prior_authority_act_ids" to emptyList<String>(),
                "matched_mandate_ids" to emptyList<String>(), "extracted_facts_json" to emptyMap<String, Any?>(), "authority_act_id" to actId.toString(),
            )
            val b1Hashes = mutableListOf<Map<String, Any>>(
                mapOf("table" to "event", "id" to evId.toString(), "sha256" to Sw01CanonicalHash.computeEventRowHash(evRowMap)),
            )
            val legIds = legs.indices.map { detId("leg_${tag}_$it") }
            val legZks = mutableListOf<ByteArray>()
            legs.forEachIndexed { idx, (acct, amt) ->
                val lid = legIds[idx]
                val zk = CanonicalJson.computeLegZkLeaf(eid, lid, evId, recSeq, occurredOn, period, "STATUTORY", acct, "KRW", 0, amt, amt, null)
                legZks.add(zk)
                val zkHex = zk.joinToString("") { String.format("%02x", it) }
                val legRow = linkedMapOf<String, Any?>(
                    "core_schema_version" to 5, "leg_id" to lid.toString(), "entity_id" to eid, "recorded_seq" to recSeq,
                    "occurred_on" to occurredOn.toString(), "attributed_period" to period, "book_id" to "STATUTORY",
                    "event_id" to evId.toString(), "compartment_id" to compartmentId, "resource_class" to "CURRENCY",
                    "item_id" to "NONE", "lot_id" to "NONE", "account_or_bin_id" to acct, "stock_status" to "N_A",
                    "unit_code" to "KRW", "unit_scale" to 0, "functional_currency" to "KRW",
                    "txn_amount" to amt, "functional_amount" to amt, "party_id" to partyId, "order_or_project_id" to null,
                    "org_unit_id" to null, "cost_center_id" to null, "cross_entity_corr_id" to null, "counterparty_entity_id" to null,
                    "allow_negative_bin" to false, "is_external_custody" to false, "is_cash_leg" to (acct == "1030"),
                    "anchor_ref_idx" to null, "zk_leaf_sha256_hex" to zkHex, "authority_act_id" to actId.toString(),
                )
                b1Hashes.add(mapOf("table" to "ledger_leg", "id" to lid.toString(), "sha256" to Sw01CanonicalHash.computeLedgerLegRowHash(legRow)))
            }
            appendHardenedAct(
                actId, bndId, contentSha, "COMMIT:$recordType", "COMMITTED", "DIRECT",
                listOf(evId.toString()) + legIds.map { it.toString() }, authorityBasis, emptyMap(),
                actor, contentSha, b1Hashes, recSeq, ts,
            )
            conn.prepareStatement(
                """
                INSERT INTO event (
                    event_id, core_schema_version, entity_id, chain_id, recorded_seq, recorded_at,
                    occurred_on, attributed_period, book_id, pack_id, pack_semver, payload_schema_version,
                    record_type, record_id, version_no, status, authority_mode, compartment_id,
                    security_fence_tags, intervention_tag, payload_json, text_envelopes_json,
                    content_sha256, zk_leaf_sha256, actor_ref, taint_envelope, evidence_refs, authority_act_id
                ) VALUES (?,5,?,'default',?,?,?,?,?,?,'1.0.0',1,?,?,1,'POSTED','NATIVE',?,ARRAY[]::TEXT[],'STANDARD',?::jsonb,?::jsonb,?,?,?::jsonb,?::jsonb,ARRAY[]::UUID[],?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, evId)
                ps.setString(2, eid)
                ps.setLong(3, recSeq)
                ps.setTimestamp(4, Timestamp.from(ts))
                ps.setObject(5, occurredOn)
                ps.setString(6, period)
                ps.setString(7, "STATUTORY")
                ps.setString(8, packId)
                ps.setString(9, recordType)
                ps.setObject(10, recId)
                ps.setString(11, compartmentId)
                ps.setString(12, CanonicalJson.serialize(payload))
                ps.setString(13, "{}")
                ps.setString(14, contentSha)
                ps.setBytes(15, evZk)
                ps.setString(16, CanonicalJson.serialize(actor.toCanonicalMap()))
                ps.setString(17, CanonicalJson.serialize(taintMap))
                ps.setObject(18, actId)
                ps.executeUpdate()
            }
            legs.forEachIndexed { idx, (acct, amt) ->
                conn.prepareStatement(
                    """
                    INSERT INTO ledger_leg (
                        leg_id, core_schema_version, entity_id, recorded_seq, occurred_on, attributed_period,
                        book_id, event_id, compartment_id, resource_class, item_id, lot_id,
                        account_or_bin_id, stock_status, unit_code, unit_scale, functional_currency,
                        txn_amount, functional_amount, party_id, allow_negative_bin, is_cash_leg, zk_leaf_sha256, authority_act_id
                    ) VALUES (?,5,?,?,?,?,'STATUTORY',?,?,'CURRENCY','NONE','NONE',?,'N_A','KRW',0,'KRW',?,?,?,FALSE,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, legIds[idx])
                    ps.setString(2, eid)
                    ps.setLong(3, recSeq)
                    ps.setObject(4, occurredOn)
                    ps.setString(5, period)
                    ps.setObject(6, evId)
                    ps.setString(7, compartmentId)
                    ps.setString(8, acct)
                    ps.setLong(9, amt)
                    ps.setLong(10, amt)
                    ps.setString(11, partyId)
                    ps.setBoolean(12, acct == "1030")
                    ps.setBytes(13, legZks[idx])
                    ps.setObject(14, actId)
                    ps.executeUpdate()
                }
            }
        }

        conn.autoCommit = false
        conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING").use { ps ->
            ps.setString(1, eid); ps.executeUpdate()
        }
        val leRowId = detId("t1_le")
        val leExt = mapOf("biz_reg_no" to "110-81-55999")
        val leAttr = mapOf("company_name_ko" to "(주)검증테스트")
        conn.prepareStatement(
            "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, functional_minor_unit_scale, external_reg_ids_json, iana_timezone, fiscal_year_end_mmdd, required_packs, attributes_json, valid_from_seq) VALUES (?,?,'KR','KRW',0,?::jsonb,'Asia/Seoul','12-31',ARRAY['kr_statutory.v1'],?::jsonb,0)",
        ).use { ps ->
            ps.setObject(1, leRowId); ps.setString(2, eid); ps.setString(3, CanonicalJson.serialize(leExt)); ps.setString(4, CanonicalJson.serialize(leAttr)); ps.executeUpdate()
        }
        commitEvent(
            "sys_le", LocalDate.of(fiscalYear, 1, 1), "$fiscalYear-01", "sys.core", "sys.legal_entity", "GOV", "STATUTORY_GOVERNANCE",
            mapOf("row_id" to leRowId.toString(), "entity_id" to eid, "jurisdiction_code" to "KR", "functional_currency" to "KRW", "functional_minor_unit_scale" to 0L, "external_reg_ids_json" to leExt, "iana_timezone" to "Asia/Seoul", "fiscal_year_end_mmdd" to "12-31", "required_packs" to listOf("kr_statutory.v1"), "attributes_json" to leAttr, "valid_from_seq" to 0L, "valid_to_seq" to null),
        )
        val seatRowId = detId("seat_cfo")
        conn.prepareStatement("INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,'SEAT_CFO',?,'CFO','INDIVIDUAL_SEAT',ARRAY['FINANCE','GOV'],'ACTIVE',0)").use { ps ->
            ps.setObject(1, seatRowId); ps.setString(2, eid); ps.executeUpdate()
        }
        commitEvent(
            "sys_seat", LocalDate.of(fiscalYear, 1, 1), "$fiscalYear-01", "sys.core", "sys.org_seat", "GOV", "STATUTORY_GOVERNANCE",
            mapOf("row_id" to seatRowId.toString(), "seat_id" to "SEAT_CFO", "seat_code" to "CFO", "seat_kind" to "INDIVIDUAL_SEAT", "compartment_ids" to listOf("FINANCE", "GOV"), "role_tags" to emptyList<String>(), "status" to "ACTIVE", "valid_from_seq" to 0L, "valid_to_seq" to null),
        )
        val holdRowId = detId("hold_cfo")
        val holdIso = "$fiscalYear-01-01T00:00:00Z"
        conn.prepareStatement("INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,'hold_cfo',?,'SEAT_CFO','pers_cfo_h','pkey_cfo_h','PRIMARY',?,0)").use { ps ->
            ps.setObject(1, holdRowId); ps.setString(2, eid); ps.setTimestamp(3, Timestamp.from(Instant.parse(holdIso))); ps.executeUpdate()
        }
        commitEvent(
            "sys_hold", LocalDate.of(fiscalYear, 1, 1), "$fiscalYear-01", "sys.core", "sys.org_seat_holding", "GOV", "STATUTORY_GOVERNANCE",
            mapOf("row_id" to holdRowId.toString(), "holding_id" to "hold_cfo", "seat_id" to "SEAT_CFO", "person_token_id" to "pers_cfo_h", "principal_key_id" to "pkey_cfo_h", "holding_type" to "PRIMARY", "effective_from_utc" to holdIso, "valid_to_utc" to null, "valid_from_seq" to 0L, "valid_to_seq" to null),
        )
        val cpRowId = detId("cp_1")
        val cpExt = mapOf("biz_reg_no" to "120-81-00001")
        val cpAttr = mapOf("is_related_party" to false, "relationship_kind" to "THIRD_PARTY")
        conn.prepareStatement("INSERT INTO t1_counterparty (row_id, party_id, entity_id, external_reg_ids_json, canonical_name, bank_master_ref, attributes_json, valid_from_seq) VALUES (?,'CUST_01',?,?::jsonb,'고객사01','BANK-CUST_01',?::jsonb,0)").use { ps ->
            ps.setObject(1, cpRowId); ps.setString(2, eid); ps.setString(3, CanonicalJson.serialize(cpExt)); ps.setString(4, CanonicalJson.serialize(cpAttr)); ps.executeUpdate()
        }
        commitEvent(
            "sys_cp", LocalDate.of(fiscalYear, 1, 1), "$fiscalYear-01", "sys.core", "sys.counterparty", "GOV", "STATUTORY_GOVERNANCE",
            mapOf("row_id" to cpRowId.toString(), "party_id" to "CUST_01", "external_reg_ids_json" to cpExt, "canonical_name" to "고객사01", "alias_names" to emptyList<String>(), "party_roles" to emptyList<String>(), "bank_master_ref" to "BANK-CUST_01", "attributes_json" to cpAttr, "valid_from_seq" to 0L, "valid_to_seq" to null),
        )
        val itemRowId = detId("item_1")
        val itemAttr = mapOf("inventory_account" to "1140", "cogs_account" to "5010", "valuation_method" to "PERIODIC_AVG")
        conn.prepareStatement("INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (?,'SKU_01',?,'SKU-01','EA',0,?::jsonb,0)").use { ps ->
            ps.setObject(1, itemRowId); ps.setString(2, eid); ps.setString(3, CanonicalJson.serialize(itemAttr)); ps.executeUpdate()
        }
        commitEvent(
            "sys_item", LocalDate.of(fiscalYear, 1, 1), "$fiscalYear-01", "sys.core", "sys.item", "GOV", "STATUTORY_GOVERNANCE",
            mapOf("row_id" to itemRowId.toString(), "item_id" to "SKU_01", "sku_code" to "SKU-01", "unit_of_measure" to "EA", "unit_scale" to 0L, "attributes_json" to itemAttr, "valid_from_seq" to 0L, "valid_to_seq" to null),
        )
        commitEvent(
            "ob_rp06a", LocalDate.of(fiscalYear, 1, 1), "$fiscalYear-01", "kr_statutory.v1", "gl.opening_balance_rp06a", "FINANCE", "DIRECT_COMMIT",
            mapOf("opening" to "RP06A"), listOf("1030" to 10_000_000L, "3110" to -10_000_000L),
        )
        commitEvent(
            "ar_sale_12", LocalDate.of(fiscalYear, 12, 15), "$fiscalYear-12", "kr_statutory.v1", "ar.sales_invoice", "FINANCE", "DIRECT_COMMIT",
            mapOf("inv" to "INV-2025-12"), listOf("1080" to 1_100_000L, "4010" to -1_000_000L, "2550" to -100_000L), partyId = "CUST_01",
        )
        val perRowId = detId("per_12")
        val perSeq = recSeq + 1L
        val perClosedSeq = recSeq
        commitEvent(
            "sys_per_12", LocalDate.of(fiscalYear, 12, 31), "$fiscalYear-12", "sys.core", "sys.period_transition", "GOV", "STATUTORY_GOVERNANCE",
            mapOf("row_id" to perRowId.toString(), "book_id" to "STATUTORY", "period_id" to "$fiscalYear-12", "start_on" to "$fiscalYear-12-01", "end_on" to "$fiscalYear-12-31", "state" to "CLOSED_CORRECTION_WINDOW", "closed_at_seq" to perClosedSeq, "valid_from_seq" to perSeq, "valid_to_seq" to null),
        )
        conn.prepareStatement("INSERT INTO period (row_id, entity_id, book_id, period_id, start_on, end_on, state, closed_at_seq, valid_from_seq) VALUES (?,?,'STATUTORY',?,?,?,?,?,?)").use { ps ->
            ps.setObject(1, perRowId); ps.setString(2, eid); ps.setString(3, "$fiscalYear-12"); ps.setObject(4, LocalDate.of(fiscalYear, 12, 1)); ps.setObject(5, LocalDate.of(fiscalYear, 12, 31)); ps.setString(6, "CLOSED_CORRECTION_WINDOW"); ps.setLong(7, perClosedSeq); ps.setLong(8, recSeq); ps.executeUpdate()
        }

        val logTs = Instant.parse("$fiscalYear-12-31T08:05:00Z")
        val logMicros = Sw01CanonicalHash.toEpochMicros(logTs)
        val hourBucket = "$fiscalYear-12-31T08"
        val logId = detId("ra_1")
        val raSha = PiiVault.computeReadLogEntryHash(logId.toString(), eid, hourBucket, actor.actorId, actor.principalKeyId, "PERSON_PII", listOf("pii_none"), listOf("pii_none"), "VIEW", "AUDIT", "room1_proxy", logMicros)
        conn.prepareStatement("INSERT INTO pii_vault.read_access_log (log_id, entity_id, sealed_hour_bucket, actor_ref_json, principal_key_id, target_kind, target_ids, pii_vault_refs, access_action, reason_code, session_or_ip, accessed_at_utc, entry_sha256) VALUES (?,?,?,?::jsonb,?, 'PERSON_PII', ARRAY['pii_none'], ARRAY['pii_none'], 'VIEW', 'AUDIT', 'room1_proxy', ?, ?)").use { ps ->
            ps.setObject(1, logId); ps.setString(2, eid); ps.setString(3, hourBucket); ps.setString(4, CanonicalJson.serialize(actor.toCanonicalMap())); ps.setString(5, actor.principalKeyId); ps.setTimestamp(6, Timestamp.from(logTs)); ps.setString(7, raSha); ps.executeUpdate()
        }
        val exportDigest = Sw01CanonicalHash.computeReadAccessExportLeafDigest(logId.toString(), eid, hourBucket, logTs.toString(), logMicros, raSha)
        val raMeta = mapOf("hour_bucket" to hourBucket, "log_count" to 1, "merkle_root_sha256" to PiiVault.computeMerkleRoot(listOf(raSha)), "smt_root_sha256" to SparseMerkleTree256(listOf(raSha)).rootSha256, "exported_leaves_merkle_root_sha256" to PiiVault.computeMerkleRoot(listOf(exportDigest)), "prev_batch_merkle_root" to Sw01CanonicalHash.GENESIS_HASH)
        val raMetaSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(raMeta))
        ts = ts.plusSeconds(60)
        appendHardenedAct(detId("t3_ra"), detId("bnd_ra"), raMetaSha, "SYS:READ_ACCESS_MERKLE_SEAL", "SEALED", "DIRECT", emptyList(), "SYSTEM_NOTARY", raMeta, notary, raMetaSha, emptyList(), null, ts)

        val genesisRoot = SparseMerkleTree256(emptyList()).rootSha256
        val keyMeta = mapOf("active_statutory_key_count" to 0, "statutory_key_tokens_smt_root_sha256" to genesisRoot, "statutory_key_manifest_smt_root_sha256" to genesisRoot, "all_entity_dek_smt_root_sha256" to genesisRoot)
        val keyMetaSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(keyMeta))
        ts = ts.plusSeconds(60)
        appendHardenedAct(detId("t3_key"), detId("bnd_key"), keyMetaSha, "SYS:STATUTORY_KEY_SMT_SEAL", "SEALED", "DIRECT", emptyList(), "SYSTEM_NOTARY", keyMeta, notary, keyMetaSha, emptyList(), null, ts)
        conn.prepareStatement("UPDATE t3.entity_chain_head SET key_state_smt_root_sha256 = ? WHERE entity_id = ? AND chain_id = 'default'").use { ps ->
            ps.setString(1, genesisRoot); ps.setString(2, eid); ps.executeUpdate()
        }
        conn.commit()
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
