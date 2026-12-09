package kr.ai.os.slice

import com.fasterxml.jackson.databind.JsonNode
import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.accounting.ApVoucherRequest
import kr.ai.os.accounting.ArSalesInvoiceRequest
import kr.ai.os.accounting.CommercialParamKey
import kr.ai.os.accounting.JournalEntryRequest
import kr.ai.os.accounting.KoreanAccountingCoreService
import kr.ai.os.accounting.KoreanAccounts
import kr.ai.os.accounting.Layer1AccountingModule
import kr.ai.os.accounting.Layer1AccountingSchema
import kr.ai.os.accounting.Layer1PolicyStore
import kr.ai.os.accounting.ThreeWayMatchInput
import kr.ai.os.approval.A04AutonomyEngine
import kr.ai.os.approval.A04GraduationRequest
import kr.ai.os.approval.ApprovalDeskEngine
import kr.ai.os.approval.ApprovalDeskModule
import kr.ai.os.approval.ApprovalDeskSchemaBootstrap
import kr.ai.os.approval.CardPattern
import kr.ai.os.approval.HighRiskConfirmations
import kr.ai.os.approval.SingleItemSignRequest
import kr.ai.os.approval.T1AuthAndRecoveryService
import kr.ai.os.approval.WebAuthnAssertion
import kr.ai.os.approval.WebAuthnEnrollmentProof
import kr.ai.os.approval.WorkflowCategory
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.EvidenceInput
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PiiVault
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import kr.ai.os.cpa.CpaAuditSchemaBootstrap
import kr.ai.os.cpa.CpaAuditorPgConfig
import kr.ai.os.cpa.CpaVerifierError
import kr.ai.os.cpa.CpaVerifierModule
import kr.ai.os.cpa.Sw01BundleExporter
import kr.ai.os.cpa.Sw01CanonicalHash
import kr.ai.os.cpa.Tx05aPbcPackager
import kr.ai.os.gateway.GatewayDatabaseBootstrap
import kr.ai.os.memory.MemoryDatabaseBootstrap
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.io.File
import java.net.URLClassLoader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.sql.Connection
import java.sql.DriverManager
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Wave-1 Serial #2 — Shrunk PR #12a Core Red Tests (`Defects #1-#5` + `BT-06` ONLY).
 *
 * Every test group is completely independent (zero `dependsOnMethods`), executes against live
 * PostgreSQL 18.7, leaves all 79 existing tests untouched, and must fail RED on `f890d84a2e`
 * for the exact intended root-cause defect before PR #12b lands production fixes.
 */
class Wave1Pr12CoreRedTests {
    private lateinit var adminSeedCfg: PgConfig
    private lateinit var workDir: Path
    private val createdDatabases = mutableListOf<String>()

    private val kst: ZoneId = ZoneId.of("Asia/Seoul")
    private val utcHourFmt: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH").withZone(ZoneOffset.UTC)

    @BeforeClass
    fun setUp() {
        adminSeedCfg = PgConfig()
        workDir = Files.createTempDirectory("os-pr12a-red-")
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        for (db in createdDatabases.toList()) {
            dropDatabaseQuietly(db)
        }
        if (::workDir.isInitialized) {
            workDir.toFile().deleteRecursively()
        }
    }

    // ========================================================================
    // Defect #1 — Single Write Gate (Zero Duplicate Writer Outside :core-layer0)
    // ========================================================================

    @Test
    fun test01a_defect1_singleWriteGateNoT3AtomicHelperOrAllowlist() {
        val rootDir = findRepoRoot()
        val legacyHelper = File(rootDir, "approval-desk/src/main/kotlin/kr/ai/os/approval/T3AtomicHelper.kt")
        assertFalse(
            legacyHelper.exists(),
            "Defect #1: duplicate writer approval-desk/src/main/kotlin/kr/ai/os/approval/T3AtomicHelper.kt must be removed",
        )

        val rootBuildText = File(rootDir, "build.gradle.kts").readText(StandardCharsets.UTF_8)
        val allowlistMarker = "KNOWN_DEFECT_1_" + "REMOVE_IN_PR12"
        assertFalse(
            rootBuildText.contains(allowlistMarker),
            "Defect #1: build.gradle.kts must contain zero $allowlistMarker allowlist entries",
        )
        assertFalse(
            rootBuildText.contains("approval-desk/src/main/kotlin/kr/ai/os/approval/T3AtomicHelper.kt"),
            "Defect #1: build.gradle.kts must not allowlist T3AtomicHelper.kt",
        )

        val settingsText = File(rootDir, "settings.gradle.kts").readText(StandardCharsets.UTF_8)
        val nonCoreModules = Regex(""":([a-zA-Z0-9_-]+)""")
            .findAll(settingsText)
            .map { it.groupValues[1] }
            .filter { it != "core-layer0" }
            .toList()

        val qIdent = """(?:"?[a-zA-Z0-9_]+"?\s*\.\s*)?"?[a-zA-Z0-9_]+"?"""
        val coreTarget = """(?:"?(?:t3|pii_vault)"?\s*\.\s*"?[a-zA-Z0-9_]+"?|(?:"?public"?\s*\.\s*)?"?(?:b1_[a-zA-Z0-9_]+|ledger_[a-zA-Z0-9_]+|seal(?:ed)?_[a-zA-Z0-9_]+|event|ledger_leg|lot_genealogy|record_head|balance_current|balance_period|evidence_object|record_unique_lock)"?)"""
        val coreWriteRx = Regex(
            """\b(?:INSERT\s+INTO|UPDATE(?:\s+ONLY)?|DELETE\s+FROM(?:\s+ONLY)?|MERGE\s+INTO|TRUNCATE(?:\s+TABLE)?(?:\s+(?:ONLY\s+)?$qIdent\s*,)*(?:\s+ONLY)?)\s+$coreTarget\b|\bCOPY(?:\s+ONLY)?\s+$coreTarget(?:\s*\([^)]*\))?\s+FROM\b""",
            RegexOption.IGNORE_CASE,
        )
        val t3AtomicRx = Regex("""\bT3Atomic[A-Za-z0-9_]*\b""")

        val violations = mutableListOf<String>()
        for (mod in nonCoreModules) {
            val mainDir = File(rootDir, "$mod/src/main")
            if (!mainDir.exists()) continue
            mainDir.walkTopDown()
                .filter { it.isFile && (it.extension == "kt" || it.extension == "sql") }
                .forEach { file ->
                    val rel = file.relativeTo(rootDir).path
                    val cleaned = stripComments(file.readText(StandardCharsets.UTF_8), isSql = file.extension == "sql")
                    val sqlSurface = if (file.extension == "sql") {
                        cleaned
                    } else {
                        cleaned.replace("\\\"", "\"").replace(Regex("\"\\s*\\+\\s*\""), "")
                    }
                    for (m in coreWriteRx.findAll(sqlSurface)) {
                        violations.add("$rel:DIRECT_CORE_WRITE:${m.value.replace(Regex("""\s+"""), " ")}")
                    }
                    for (m in t3AtomicRx.findAll(cleaned)) {
                        violations.add("$rel:DUPLICATE_T3_ATOMIC_REF:${m.value}")
                    }
                }
        }
        assertTrue(
            violations.isEmpty(),
            "Defect #1: zero direct core ledger/seal writes or T3Atomic* refs allowed outside :core-layer0; found=$violations",
        )
    }

    @Test
    fun test01b_defect1_approvalDeskSigningCommitsBalancedActsStrictlyViaWriteGate() {
        val dbName = createFreshDatabase("os_pr12a_defect1")
        val cfg = adminSeedCfg.copy(database = dbName)
        val entity = EntityId("ENT_PR12_DEF1")
        val periodNov = PeriodId("2026-11")
        val now = Instant.parse("2026-11-11T01:00:00Z")

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(periodNov))
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)

        val writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "pr12a-d1-w", maxPoolSize = 4)
        try {
            val writeGate = WriteGate(writerPool)
            val authService = T1AuthAndRecoveryService(writerPool)
            val deskEngine = ApprovalDeskEngine(writerPool, writeGate, authService)
            val staff = ActorRef(ActorKind.HUMAN, "human:staff_d1", "SEAT_STAFF", "pers_staff_d1", "pkey_staff_d1")
            val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_d1", "SEAT_CFO", "pers_cfo_d1", "pkey_cfo_d1", hw2faVerified = true)

            seedApprovalEntity(writerPool, entity, staff, cfo)

            val cfoKp = generateP256KeyPair()
            val cfoEnrollCh = authService.issueWebAuthnEnrollmentChallenge(entity, "approval.os.kr", cfo, nowUtc = now)
            val cfoEnrollClientData = CanonicalJson.serialize(
                mapOf("type" to "webauthn.create", "challenge" to cfoEnrollCh.challengeB64, "origin" to "https://approval.os.kr"),
            )
            val cfoEnrollAuthData = T1AuthAndRecoveryService.buildAuthenticatorData("approval.os.kr", 0x05, 0L)
            val cfoEnrollSig = Signature.getInstance("SHA256withECDSA").apply {
                initSign(cfoKp.private)
                update(cfoEnrollAuthData + CanonicalJson.sha256Bytes(cfoEnrollClientData.toByteArray(StandardCharsets.UTF_8)))
            }.sign()
            authService.registerWebAuthnPasskey(
                entity,
                "cred_cfo_d1",
                cfo.personTokenId!!,
                cfo.principalKeyId!!,
                "approval.os.kr",
                Base64.getEncoder().encodeToString(cfoKp.public.encoded),
                caller = cfo,
                nowUtc = now,
                enrollmentProof = WebAuthnEnrollmentProof(
                    challengeId = cfoEnrollCh.challengeId,
                    clientDataJson = cfoEnrollClientData,
                    authenticatorData = cfoEnrollAuthData,
                    signatureDer = cfoEnrollSig,
                    expectedOrigin = "https://approval.os.kr",
                    tlsVersion = "TLSv1.3",
                ),
            )

            val staged = writeGate.submit(
                SubmitBundle(
                    entityId = entity,
                    actor = staff,
                    packId = "vendor.finance.v1",
                    moduleId = "FN-01",
                    recordType = "fin.ap_voucher",
                    occurredOn = LocalDate.of(2026, 11, 11),
                    attributedPeriod = periodNov,
                    compartmentId = "FINANCE",
                    stageAsProposal = true,
                    uiLaneLabel = "5D",
                    requires2fa = true,
                    exposureMinor = 5_000_000L,
                    payload = mapOf("invoice_no" to "INV-D1-001", "vendor_code" to "VENDOR_D1"),
                    legs = listOf(
                        LedgerLegInput(
                            compartmentId = "FINANCE",
                            accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE,
                            amount = MinorAmount(5_000_000L, "KRW", 0),
                            partyId = "VENDOR_D1",
                        ),
                        LedgerLegInput(
                            compartmentId = "FINANCE",
                            accountOrBinId = KoreanAccounts.AP_TRADE,
                            amount = MinorAmount(-5_000_000L, "KRW", 0),
                            partyId = "VENDOR_D1",
                        ),
                    ),
                    nowUtc = now,
                ),
            )
            val pid = staged.stagedProposalId!!
            val propSha = staged.contentSha256!!
            val acks = HighRiskConfirmations()
            val expectedSaw = CanonicalJson.serialize(
                linkedMapOf<String, Any?>(
                    "schema" to "SignerSawCanonicalDoc_V1",
                    "entity_id" to entity.value,
                    "proposal_id" to pid.toString(),
                    "proposal_content_sha256" to propSha,
                    "edited_payload_sha256" to null,
                    "card_pattern" to CardPattern.STANDARD.sanitizerType,
                    "exposure_minor" to 5_000_000L,
                    "currency_code" to "KRW",
                    "high_risk_confirmations" to acks.toCanonicalMap(),
                    "rationale_code" to null,
                    "precedent_rule_ko" to null,
                    "precedent_valid_to_kst" to null,
                ),
            )
            val assertion = buildValidWebAuthnAssertion("cred_cfo_d1", cfoKp, CanonicalJson.sha256Tagged(expectedSaw), 1L)
            val signed = deskEngine.signSingleItemCard(
                SingleItemSignRequest(
                    entityId = entity,
                    proposalId = pid,
                    actor = cfo,
                    expectedContentSha256 = propSha,
                    attributedPeriod = periodNov,
                    workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                    highRiskConfirmations = acks,
                    passkeyAssertion = assertion,
                    nowUtc = now.plusSeconds(10),
                ),
            )

            // Balanced commit persisted and passes :core-layer0 WriteGate audit.
            val audit = writeGate.verifyEntityAudit(entity)
            assertEquals(0, audit.t3ChainBreaks, "T3 chain must remain unbroken after approval-desk sign")
            assertEquals(0, audit.missingB1EventRefs)
            assertEquals(0, audit.wysiwysViolations)
            assertEquals(0, audit.zkLeafBreaks)
            assertEquals(0L, audit.trialBalanceDriftMinor, "Committed legs must balance to exact ₩0")

            // Duplicate T3AtomicHelper must not even exist on the compiled runtime classpath,
            // and the committed SIGN act must carry the hardened :core-layer0 WriteGate V2 seal.
            assertFailsWith<ClassNotFoundException>(
                "Defect #1: kr.ai.os.approval.T3AtomicHelper must be removed from compiled :approval-desk",
            ) {
                Class.forName("kr.ai.os.approval.T3AtomicHelper")
            }

            writerPool.connection.use { conn ->
                conn.autoCommit = true
                val sigAlg = conn.prepareStatement("SELECT sig_alg FROM t3.sealed_act WHERE act_id = ?").use { ps ->
                    ps.setObject(1, signed.t3ActId)
                    ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
                }
                assertEquals(
                    CpaVerifierModule.HARDENED_SIG_ALG,
                    sigAlg,
                    "Defect #1: approval-desk signing must commit through hardened :core-layer0 WriteGate",
                )
            }
        } finally {
            writerPool.close()
        }
    }

    // ========================================================================
    // Defect #2 — Single Real 2026 Entity E2E -> Close -> 9-File Pack -> SW01 CLI (Exit 0)
    // ========================================================================

    @Test
    fun test02a_defect2_zero2025StandInSeederInVerticalSliceTests() {
        val rootDir = findRepoRoot()
        val forbiddenStandInSymbol = "seedMinimal" + "HardenedSw01Ledger"
        val testDir = File(rootDir, "vertical-slice/src/test")
        val offendingFiles = testDir.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .filter { it.readText(StandardCharsets.UTF_8).contains(forbiddenStandInSymbol) }
            .map { it.relativeTo(rootDir).path }
            .toList()
        assertTrue(
            offendingFiles.isEmpty(),
            "Defect #2: raw-SQL 2025 stand-in seeder ($forbiddenStandInSymbol) must be absent from :vertical-slice tests; found=$offendingFiles",
        )

        val cpaBuild = File(rootDir, "cpa-verifier/build.gradle.kts").readText(StandardCharsets.UTF_8)
        assertTrue(
            cpaBuild.contains("verifySw01Bundle") && cpaBuild.contains("kr.ai.os.cpa.Sw01VerifierCliMain"),
            "Defect #2: cpa-verifier/build.gradle.kts must register :cpa-verifier:verifySw01Bundle JavaExec task",
        )
    }

    @Test
    fun test02b_defect2_single2026EntityWriteGateToCloseTo9FilePbcToOfflineVerifier() {
        val dbName = createFreshDatabase("os_pr12a_defect2")
        val cfg = adminSeedCfg.copy(database = dbName)
        val cpaCfg = CpaAuditorPgConfig(base = cfg)
        val entity2026 = EntityId("ENT_PR12_SINGLE_2026")
        val periodJan = PeriodId("2026-01")
        val periodOct = PeriodId("2026-10")
        val periodNov = PeriodId("2026-11")

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(
            cfg,
            (1..12).map { PeriodId(String.format("2026-%02d", it)) } + PeriodId("2026-12-ADJ1"),
        )
        MemoryDatabaseBootstrap.bootstrapMemorySchema(cfg, resetMemorySchemas = false)
        Layer1AccountingSchema.bootstrap(cfg, resetLayer1 = false)
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        val writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "pr12a-d2-w", maxPoolSize = 4)
        val auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "pr12a-d2-a", maxPoolSize = 2)
        try {
            val writeGate = WriteGate(writerPool)
            val coreService = KoreanAccountingCoreService(writerPool, writeGate)

            val finMgr = ActorRef(ActorKind.HUMAN, "human:fin_mgr_2026", "SEAT_FIN_MGR", "pers_fin_mgr_2026", "pkey_fin_mgr_2026")
            val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_2026", "SEAT_CFO", "pers_cfo_2026", "pkey_cfo_2026", hw2faVerified = true)
            val t0 = Instant.parse("2026-01-01T00:00:00Z")

            // Seed T1 masters and record exact 1:1 T3 governance events strictly through real WriteGate.submit
            // (zero raw-SQL stand-in entity seeding).
            seedSingle2026EntityWithWriteGateGovernance(writerPool, writeGate, entity2026, finMgr, cfo, periodJan, t0)

            // 1. Real 2026-01-01 RP06A opening balance committed via WriteGate.submit.
            val obRes = writeGate.submit(
                SubmitBundle(
                    entityId = entity2026,
                    actor = cfo,
                    packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                    moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                    recordType = "gl.opening_balance_rp06a",
                    occurredOn = LocalDate.of(2026, 1, 1),
                    attributedPeriod = periodJan,
                    compartmentId = "FINANCE",
                    uiLaneLabel = "DIRECT",
                    payload = mapOf("opening" to "RP06A_2026"),
                    legs = listOf(
                        LedgerLegInput(
                            compartmentId = "FINANCE",
                            accountOrBinId = KoreanAccounts.CASH_BANK,
                            amount = MinorAmount(10_000_000L, "KRW", 0),
                            isCashLeg = true,
                        ),
                        LedgerLegInput(
                            compartmentId = "FINANCE",
                            accountOrBinId = "3110",
                            amount = MinorAmount(-10_000_000L, "KRW", 0),
                        ),
                    ),
                    nowUtc = t0.plusSeconds(600),
                ),
            )
            assertEquals("COMMITTED", obRes.outcome)

            // 2. Configure D3 commercial parameters anchored to CFO 5D WriteGate act.
            val policyAct = writeGate.submit(
                SubmitBundle(
                    entityId = entity2026,
                    actor = cfo,
                    packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                    moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                    recordType = "sys.d3_policy_bootstrap",
                    occurredOn = LocalDate.of(2026, 10, 5),
                    attributedPeriod = periodOct,
                    compartmentId = "FINANCE",
                    uiLaneLabel = "5D",
                    payload = mapOf("policy_init" to "PR12_SINGLE_2026"),
                    nowUtc = Instant.parse("2026-10-05T02:00:00Z"),
                ),
            )
            writerPool.connection.use { conn ->
                conn.autoCommit = false
                Layer1PolicyStore.configureEntityParam(conn, entity2026, CommercialParamKey.AP_PRICE_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100L), policyAct.t3ActId, 1L)
                Layer1PolicyStore.configureEntityParam(conn, entity2026, CommercialParamKey.AP_QTY_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100L), policyAct.t3ActId, 1L)
                Layer1PolicyStore.configureEntityParam(conn, entity2026, CommercialParamKey.DEFAULT_PAYMENT_TERMS_DAYS, mapOf("days" to 30L), policyAct.t3ActId, 1L)
                Layer1PolicyStore.configureEntityParam(conn, entity2026, CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR, mapOf("amount_minor" to 50_000_000L), policyAct.t3ActId, 1L, "KRW", 0)
                Layer1PolicyStore.configureEntityParam(conn, entity2026, CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR, mapOf("amount_minor" to 100_000_000L), policyAct.t3ActId, 1L, "KRW", 0)
                Layer1PolicyStore.configureEntityParam(conn, entity2026, CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR, mapOf("amount_minor" to 200_000_000L), policyAct.t3ActId, 1L, "KRW", 0)
                Layer1PolicyStore.configureEntityParam(conn, entity2026, CommercialParamKey.AR_CREDIT_LIMIT_MINOR, mapOf("amount_minor" to 100_000_000L), policyAct.t3ActId, 1L, "KRW", 0)
                Layer1PolicyStore.configureEntityParam(conn, entity2026, CommercialParamKey.SALES_MARGIN_FLOOR_BPS, mapOf("bps" to 500L), policyAct.t3ActId, 1L)
                conn.commit()
            }

            // 3. Real 2026-10 AP voucher + AR sales invoice posted via Layer-1 -> WriteGate.
            val octNow = Instant.parse("2026-10-10T03:00:00Z")
            val apPost = coreService.postApVoucher(
                ApVoucherRequest(
                    entityId = entity2026,
                    actor = finMgr,
                    occurredOn = LocalDate.of(2026, 10, 10),
                    attributedPeriod = periodOct,
                    counterpartyId = "VENDOR_2026_01",
                    contractId = "CTR_2026_01",
                    supplyAmountKrw = 3_000_000L,
                    expenseAccountId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE,
                    threeWayMatch = ThreeWayMatchInput(300_000L, 10L, 10L, 300_000L, 10L),
                    nowUtc = octNow,
                ),
            )
            assertEquals(3_300_000L, apPost.totalPayableKrw)

            val arPost = coreService.postArSalesInvoice(
                ArSalesInvoiceRequest(
                    entityId = entity2026,
                    actor = finMgr,
                    occurredOn = LocalDate.of(2026, 10, 15),
                    attributedPeriod = periodOct,
                    counterpartyId = "CUST_2026_01",
                    supplyAmountKrw = 5_000_000L,
                    nowUtc = octNow.plusSeconds(60),
                ),
            )
            assertEquals("TAX_INVOICE_DRAFT_XML", arPost.outboxChannel)

            // 4. Record PII read-access event & seal UTC hour via WriteGate.
            val readTs = Instant.parse("2026-10-31T08:05:00Z")
            val hourBucket = utcHourFmt.format(readTs)
            writerPool.connection.use { conn ->
                conn.autoCommit = false
                PiiVault.recordReadAccess(
                    conn = conn,
                    entityId = entity2026,
                    actor = cfo,
                    targetKind = "PERSON_PII",
                    targetIds = listOf("pii_audit_probe_2026"),
                    piiVaultRefs = listOf("pii_audit_probe_2026"),
                    accessAction = "VIEW",
                    reasonCode = "CLOSE_AUDIT",
                    nowUtc = readTs,
                )
                conn.commit()
            }
            writeGate.sealReadAccessHour(entity2026, hourBucket)

            // 5. Real period close (2026-10 -> CLOSED_CORRECTION_WINDOW) + 2026-11 open-period reversal.
            coreService.transitionPeriodState(
                entity2026,
                "STATUTORY",
                periodOct,
                "CLOSED_CORRECTION_WINDOW",
                cfo,
                Instant.parse("2026-10-31T09:00:00Z"),
            )
            val (novRevEvId, _) = coreService.postJournalEntry(
                JournalEntryRequest(
                    entityId = entity2026,
                    actor = cfo,
                    occurredOn = LocalDate.of(2026, 11, 2),
                    attributedPeriod = periodNov,
                    legs = listOf(
                        LedgerLegInput(
                            compartmentId = "FINANCE",
                            accountOrBinId = KoreanAccounts.AP_TRADE,
                            amount = MinorAmount(100_000L, "KRW", 0),
                            partyId = "VENDOR_2026_01",
                        ),
                        LedgerLegInput(
                            compartmentId = "FINANCE",
                            accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE,
                            amount = MinorAmount(-100_000L, "KRW", 0),
                            partyId = "VENDOR_2026_01",
                        ),
                    ),
                    payload = mapOf("is_reversal" to true, "reason" to "PR12_OPEN_PERIOD_REVERSAL"),
                    reversesClosedPeriod = periodOct,
                    reversesClosedEventId = apPost.eventId,
                    nowUtc = Instant.parse("2026-11-02T01:00:00Z"),
                ),
            )
            assertNotNull(novRevEvId)

            // 6. l0_auditor_readonly: 9-file TX-05a PBC pack -> SW01 export -> offline CLI PASS (exit 0).
            val pbcDir = workDir.resolve("pr12_2026_pbc")
            val sw01Dir = workDir.resolve("pr12_2026_sw01")
            auditorPool.connection.use { aConn ->
                val pbc = Tx05aPbcPackager.generatePackage(aConn, entity2026, 2026, pbcDir)
                assertEquals(9, pbc.files.size, "TX-05a PBC must produce exactly 9 files")
                assertTrue(pbc.allTieOutsZero(), "TX-05a PBC must tie out with exact ₩0 drift")
                for (relName in pbc.files.keys) {
                    assertTrue(Files.exists(pbcDir.resolve(relName)), "Missing PBC file $relName")
                }

                val summary = Sw01BundleExporter.exportBundle(aConn, entity2026, 2026, sw01Dir)
                assertTrue(summary.manifestSha256.startsWith("sha256:"))
                assertEquals(17, summary.fileCount)
            }

            // Optional founder hand-check export hook (OS_SW01_HANDCHECK_OUT_DIR).
            val handcheckOut = System.getenv("OS_SW01_HANDCHECK_OUT_DIR")?.trim()
            if (!handcheckOut.isNullOrEmpty()) {
                val outPath = Path.of(handcheckOut)
                if (Files.exists(outPath)) outPath.toFile().deleteRecursively()
                copyDirectory(sw01Dir, outPath)
            }

            val (passExit, passOut) = runSw01CliSubprocess(sw01Dir)
            assertEquals(0, passExit, "Offline Sw01VerifierCliMain must exit 0 on real 2026 bundle; out=$passOut")
            assertTrue(passOut.contains("\"verdict\":\"PASS\""), "Expected verdict PASS; out=$passOut")

            // Mandatory Negative Control #1: 1-byte tamper (+1 won in b1_ledger_legs.jsonl).
            val tamperDir = workDir.resolve("pr12_2026_sw01_tamper_1won")
            copyDirectory(sw01Dir, tamperDir)
            val tamperLegsPath = tamperDir.resolve("b1_ledger_legs.jsonl")
            val origLegLines = Files.readAllLines(tamperLegsPath, StandardCharsets.UTF_8).filter { it.isNotBlank() }
            assertTrue(origLegLines.size >= 2, "Expected >=2 ledger legs in real 2026 bundle")
            val mutatedFirst = origLegLines[0].replace(Regex("\"functional_amount\":(-?[0-9]+)")) { m ->
                "\"functional_amount\":${m.groupValues[1].toLong() + 1L}"
            }
            assertFalse(mutatedFirst == origLegLines[0], "1-won tamper must mutate functional_amount")
            Files.write(tamperLegsPath, listOf(mutatedFirst) + origLegLines.drop(1), StandardCharsets.UTF_8)

            val (tamperExit, tamperOut) = runSw01CliSubprocess(tamperDir)
            assertEquals(1, tamperExit, "1-byte (+1 won) tamper must exit 1; out=$tamperOut")
            assertTrue(tamperOut.contains("\"verdict\":\"FAIL\""), "1-byte tamper must report verdict FAIL; out=$tamperOut")

            // Mandatory Negative Control #2: Shortened pack (delete last line of b1_ledger_legs.jsonl).
            val shortDir = workDir.resolve("pr12_2026_sw01_shortened")
            copyDirectory(sw01Dir, shortDir)
            val shortLegsPath = shortDir.resolve("b1_ledger_legs.jsonl")
            val shortLines = Files.readAllLines(shortLegsPath, StandardCharsets.UTF_8).filter { it.isNotBlank() }
            Files.write(shortLegsPath, shortLines.dropLast(1), StandardCharsets.UTF_8)

            val (shortExit, shortOut) = runSw01CliSubprocess(shortDir)
            assertEquals(1, shortExit, "Shortened pack (last ledger leg deleted) must exit 1; out=$shortOut")
            assertTrue(shortOut.contains("\"verdict\":\"FAIL\""), "Shortened pack must report verdict FAIL; out=$shortOut")

            // Confirm an unhardened legacy SHA256_CHAIN seal STILL fails closed with ERR_UNHARDENED_T3_SIG_ALG.
            val legacyEntity = EntityId("ENT_PR12_LEGACY_V1")
            writerPool.connection.use { conn ->
                conn.autoCommit = false
                conn.prepareStatement(
                    "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
                ).use { ps -> ps.setString(1, legacyEntity.value); ps.executeUpdate() }
                conn.prepareStatement(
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
                    val sha = CanonicalJson.sha256Tagged("legacy_v1_probe")
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, legacyEntity.value)
                    ps.setObject(3, UUID.randomUUID())
                    ps.setString(4, sha)
                    ps.setString(5, sha)
                    ps.setString(6, Sw01CanonicalHash.GENESIS_HASH)
                    ps.setString(7, sha)
                    ps.setTimestamp(8, Timestamp.from(t0))
                    ps.executeUpdate()
                }
                conn.commit()
            }
            auditorPool.connection.use { aConn ->
                val legacyErr = assertFailsWith<CpaVerifierError>(
                    "Unhardened legacy SHA256_CHAIN seal must fail closed",
                ) {
                    Sw01BundleExporter.exportBundle(aConn, legacyEntity, 2026, workDir.resolve("pr12_legacy_fail"))
                }
                assertEquals("ERR_UNHARDENED_T3_SIG_ALG", legacyErr.code)
            }
        } finally {
            auditorPool.close()
            writerPool.close()
        }
    }

    // ========================================================================
    // Defect #3 — PG 18.7 3-DB Load-Order & Upgrade Privilege Invariance + Zero Legacy Delete Allowlist
    // ========================================================================

    @Test
    fun test03a_defect3_threeDatabasesLoadOrderAndUpgradePrivilegeInvariance() {
        val periodsBase = listOf(PeriodId("2026-10"), PeriodId("2026-11"))
        val dbOrderA = createFreshDatabase("os_pr12a_db_order_a")
        val dbOrderB = createFreshDatabase("os_pr12a_db_order_b")
        val dbUpgrade = createFreshDatabase("os_pr12a_db_upgrade")

        val cfgA = adminSeedCfg.copy(database = dbOrderA)
        val cfgB = adminSeedCfg.copy(database = dbOrderB)
        val cfgU = adminSeedCfg.copy(database = dbUpgrade)

        // 1. db_order_a: Canonical schema load order.
        DatabasePool.bootstrapSchemaAndRoles(cfgA, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfgA, periodsBase)
        MemoryDatabaseBootstrap.bootstrapMemorySchema(cfgA, resetMemorySchemas = false)
        Layer1AccountingSchema.bootstrap(cfgA, resetLayer1 = false)
        ApprovalDeskSchemaBootstrap.bootstrap(cfgA, resetApprovalSchema = false)
        GatewayDatabaseBootstrap.bootstrapGatewaySchema(cfgA, resetGatewaySchema = false)
        CpaAuditSchemaBootstrap.applyMigration(CpaAuditorPgConfig(base = cfgA))

        // 2. db_order_b: Permuted load order (CPA lock applied BEFORE memory-engine/pg_trgm/approval-desk/gateway,
        //    followed by core-layer0 privilege lock replay).
        DatabasePool.bootstrapSchemaAndRoles(cfgB, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfgB, periodsBase)
        CpaAuditSchemaBootstrap.applyMigration(CpaAuditorPgConfig(base = cfgB))
        ApprovalDeskSchemaBootstrap.bootstrap(cfgB, resetApprovalSchema = false)
        GatewayDatabaseBootstrap.bootstrapGatewaySchema(cfgB, resetGatewaySchema = false)
        Layer1AccountingSchema.bootstrap(cfgB, resetLayer1 = false)
        MemoryDatabaseBootstrap.bootstrapMemorySchema(cfgB, resetMemorySchemas = false)
        DatabasePool.bootstrapSchemaAndRoles(cfgB, resetSchemas = false)

        // 3. db_upgrade: Populated DB upgraded in-place (existing rows + new modules + pg_trgm + new partition).
        DatabasePool.bootstrapSchemaAndRoles(cfgU, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfgU, periodsBase)
        Layer1AccountingSchema.bootstrap(cfgU, resetLayer1 = false)
        CpaAuditSchemaBootstrap.applyMigration(CpaAuditorPgConfig(base = cfgU))
        val preUpgradeEntity = EntityId("ENT_PR12_UPGRADE_PRE")
        DatabasePool.createPool(cfgU, cfgU.writerRole, cfgU.writerPassword, "pr12a-u-pre", maxPoolSize = 2).use { prePool ->
            val preWg = WriteGate(prePool)
            val preActor = ActorRef(ActorKind.HUMAN, "human:up_pre", "SEAT_CFO", "pers_up_pre", "pkey_up_pre", hw2faVerified = true)
            seedMinimalCoreEntity(prePool, preUpgradeEntity, preActor)
            val preRes = preWg.submit(
                SubmitBundle(
                    entityId = preUpgradeEntity,
                    actor = preActor,
                    packId = "sys.core",
                    moduleId = "CORE",
                    recordType = "sys.upgrade_pre_seed",
                    occurredOn = LocalDate.of(2026, 10, 10),
                    attributedPeriod = PeriodId("2026-10"),
                    compartmentId = "FINANCE",
                    payload = mapOf("stage" to "PRE_UPGRADE"),
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "1010", amount = MinorAmount(100_000L)),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "3110", amount = MinorAmount(-100_000L)),
                    ),
                    nowUtc = Instant.parse("2026-10-10T00:00:00Z"),
                ),
            )
            assertEquals("COMMITTED", preRes.outcome)
        }
        // Apply in-place upgrade onto populated DB.
        MemoryDatabaseBootstrap.bootstrapMemorySchema(cfgU, resetMemorySchemas = false)
        ApprovalDeskSchemaBootstrap.bootstrap(cfgU, resetApprovalSchema = false)
        GatewayDatabaseBootstrap.bootstrapGatewaySchema(cfgU, resetGatewaySchema = false)
        DatabasePool.bootstrapSchemaAndRoles(cfgU, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfgU, listOf(PeriodId("2026-12")))
        Layer1AccountingSchema.bootstrap(cfgU, resetLayer1 = false)

        // Verify identical role enforcement across ALL 3 live PG 18.7 databases.
        val allViolations = mutableListOf<String>()
        for ((label, dbCfg) in listOf("db_order_a" to cfgA, "db_order_b" to cfgB, "db_upgrade" to cfgU)) {
            val probeEntity = EntityId("ENT_PR12_PRIV_$label")
            val probeActor = ActorRef(ActorKind.HUMAN, "human:priv_$label", "SEAT_CFO", "pers_priv_$label", "pkey_priv_$label", hw2faVerified = true)
            val targetPeriod = if (label == "db_upgrade") PeriodId("2026-12") else PeriodId("2026-11")

            // Populate & ANALYZE as admin so pg_stats is non-empty on protected schemas.
            DatabasePool.createPool(dbCfg, dbCfg.writerRole, dbCfg.writerPassword, "pr12a-priv-w-$label", maxPoolSize = 2).use { wPool ->
                seedMinimalCoreEntity(wPool, probeEntity, probeActor)
                val wg = WriteGate(wPool)
                val res = wg.submit(
                    SubmitBundle(
                        entityId = probeEntity,
                        actor = probeActor,
                        packId = "sys.core",
                        moduleId = "CORE",
                        recordType = "sys.priv_probe",
                        occurredOn = LocalDate.of(2026, if (label == "db_upgrade") 12 else 11, 5),
                        attributedPeriod = targetPeriod,
                        compartmentId = "FINANCE",
                        payload = mapOf("db" to label),
                        legs = listOf(
                            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "1010", amount = MinorAmount(50_000L)),
                            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "3110", amount = MinorAmount(-50_000L)),
                        ),
                        nowUtc = Instant.parse("2026-11-05T00:00:00Z"),
                    ),
                )
                if (res.outcome != "COMMITTED") {
                    allViolations.add("$label:l0_core_writer:WriteGate.submit expected COMMITTED got ${res.outcome}")
                }
            }
            DriverManager.getConnection(dbCfg.jdbcUrl(), dbCfg.superUser, dbCfg.superPassword).use { adminConn ->
                adminConn.autoCommit = true
                adminConn.createStatement().use { it.execute("ANALYZE") }
                val adminStatsCount = queryInt(
                    adminConn,
                    "SELECT COUNT(*) FROM pg_stats WHERE schemaname IN ('public','t3','pii_vault','core_memory','brain','l1_acct','approval_desk','gateway')",
                )
                assertTrue(adminStatsCount > 0, "$label: expected non-empty pg_stats after ANALYZE")
            }

            // Role 1: Direct login as l0_pack_reader
            DriverManager.getConnection(dbCfg.jdbcUrl(), dbCfg.readerRole, dbCfg.readerPassword).use { rConn ->
                rConn.autoCommit = true
                assertSqlDenied(rConn, "SELECT public.similarity('선급금', '선급')", setOf("42501"), "$label:l0_pack_reader:public.similarity", allViolations)

                val readerAllowed = listOf(
                    "SELECT COUNT(*) FROM public.record_head",
                    "SELECT COUNT(*) FROM public.balance_current",
                    "SELECT COUNT(*) FROM public.balance_period",
                    "SELECT COUNT(*) FROM public.record_link",
                    "SELECT COUNT(*) FROM public.v_pack_compartment_records",
                ) + ApprovalDeskModule.M4_SCOREBOARD_VIEWS.map { "SELECT COUNT(*) FROM $it" }
                for (q in readerAllowed) {
                    try {
                        rConn.createStatement().use { st -> st.executeQuery(q).use { assertTrue(it.next()) } }
                    } catch (e: SQLException) {
                        allViolations.add("$label:l0_pack_reader:ALLOWED_FAILED:$q -> ${e.sqlState}:${e.message}")
                    }
                }

                val readerDenied = listOf(
                    "SELECT * FROM public.event LIMIT 1",
                    "SELECT * FROM public.ledger_leg LIMIT 1",
                    "SELECT * FROM t3.sealed_act LIMIT 1",
                    "SELECT * FROM pii_vault.person_pii LIMIT 1",
                    "SELECT * FROM audit_ro.v_statutory_events LIMIT 1",
                    "SELECT * FROM gateway.box1_enclave_trace LIMIT 1",
                    "SELECT * FROM core_memory.b3b_playbook_card LIMIT 1",
                )
                for (q in readerDenied) {
                    assertSqlDenied(rConn, q, setOf("42501"), "$label:l0_pack_reader:$q", allViolations)
                }
            }

            // Role 2: Direct login as l0_auditor_readonly
            val auditorCfg = CpaAuditorPgConfig(base = dbCfg)
            DriverManager.getConnection(dbCfg.jdbcUrl(), auditorCfg.auditorRole, auditorCfg.auditorPassword).use { aConn ->
                aConn.autoCommit = true
                assertSqlDenied(aConn, "SELECT public.similarity('a', 'b')", setOf("42501"), "$label:l0_auditor_readonly:public.similarity", allViolations)
                try {
                    aConn.createStatement().use { st ->
                        st.executeQuery("SELECT COUNT(*) FROM audit_ro.v_statutory_events").use { assertTrue(it.next()) }
                    }
                } catch (e: SQLException) {
                    allViolations.add("$label:l0_auditor_readonly:ALLOWED_FAILED:audit_ro.v_statutory_events -> ${e.sqlState}:${e.message}")
                }
                assertSqlDenied(aConn, "CREATE TEMP TABLE hostile_auditor_tmp (x INT)", setOf("42501", "25006"), "$label:l0_auditor_readonly:CREATE_TEMP", allViolations)
                assertSqlDenied(aConn, "SELECT pg_advisory_lock(1)", setOf("42501"), "$label:l0_auditor_readonly:pg_advisory_lock", allViolations)
                assertSqlDenied(aConn, "SELECT * FROM public.event LIMIT 1", setOf("42501"), "$label:l0_auditor_readonly:public.event", allViolations)
                assertSqlDenied(
                    aConn,
                    "INSERT INTO public.record_head (entity_id, record_type, record_id, head_event_id, head_attributed_period, version_no, status, compartment_id, content_sha256, payload_json, updated_at_seq) VALUES ('X','t',gen_random_uuid(),gen_random_uuid(),'2026-10',1,'POSTED','FIN','sha256:0','{}'::jsonb,1)",
                    setOf("42501", "25006"),
                    "$label:l0_auditor_readonly:INSERT",
                    allViolations,
                )
                assertSqlDenied(aConn, "UPDATE public.record_head SET status = 'X'", setOf("42501", "25006"), "$label:l0_auditor_readonly:UPDATE", allViolations)
                assertSqlDenied(aConn, "DELETE FROM public.record_head", setOf("42501", "25006"), "$label:l0_auditor_readonly:DELETE", allViolations)
                assertSqlDenied(aConn, "DELETE FROM audit_ro.v_statutory_events", setOf("42501", "25006"), "$label:l0_auditor_readonly:DELETE_VIEW", allViolations)

                // pg_stats must either fail with 42501 OR expose 0 rows on all protected schemas.
                try {
                    val leakedStats = queryInt(
                        aConn,
                        "SELECT COUNT(*) FROM pg_stats WHERE schemaname IN ('public','t3','pii_vault','core_memory','brain','l1_acct','approval_desk','gateway')",
                    )
                    if (leakedStats > 0) {
                        allViolations.add("$label:l0_auditor_readonly:pg_stats leaked $leakedStats protected-schema rows")
                    }
                } catch (e: SQLException) {
                    if (e.sqlState != "42501") {
                        allViolations.add("$label:l0_auditor_readonly:pg_stats unexpected sqlState=${e.sqlState}")
                    }
                }
            }

            // Role 3: Direct login as l0_core_writer
            DriverManager.getConnection(dbCfg.jdbcUrl(), dbCfg.writerRole, dbCfg.writerPassword).use { wConn ->
                wConn.autoCommit = true
                assertSqlDenied(wConn, "SELECT public.fn_ensure_period_partitions('2099-01')", setOf("42501"), "$label:l0_core_writer:fn_ensure_period_partitions", allViolations)
                assertSqlDenied(wConn, "DROP TABLE public.record_head", setOf("42501"), "$label:l0_core_writer:DROP_TABLE", allViolations)
                assertSqlDenied(wConn, "TRUNCATE TABLE public.record_head", setOf("42501"), "$label:l0_core_writer:TRUNCATE", allViolations)
            }
        }

        assertTrue(
            allViolations.isEmpty(),
            "Defect #3: 3-DB privilege invariance violations across (db_order_a, db_order_b, db_upgrade):\n${allViolations.joinToString("\n")}",
        )
    }

    @Test
    fun test03b_defect3_zeroLegacyDeleteGrantAllowlistInVerificationGradle() {
        val rootDir = findRepoRoot()
        val verificationText = File(rootDir, "gradle/verification.gradle.kts").readText(StandardCharsets.UTF_8)
        val allowlistMarker = "KNOWN_DEFECT_2_" + "REMOVE_IN_PR12"
        assertFalse(
            verificationText.contains(allowlistMarker),
            "Defect #3: gradle/verification.gradle.kts must contain zero $allowlistMarker legacy DELETE grant allowlist entries",
        )
        assertFalse(
            verificationText.contains("knownLegacyDeleteGrants"),
            "Defect #3: gradle/verification.gradle.kts must remove knownLegacyDeleteGrants bypass set",
        )
    }

    // ========================================================================
    // Defect #4 — WriteGate.submit Retry Fingerprint (bundleSha) Binds Payee, Lot & Mutable Fields
    // ========================================================================

    @Test
    fun test04a_defect4_writeGateSubmitBundleShaBindsPayee() {
        val dbName = createFreshDatabase("os_pr12a_defect4a")
        val cfg = adminSeedCfg.copy(database = dbName)
        val entity = EntityId("ENT_PR12_DEF4A")
        val periodNov = PeriodId("2026-11")
        val now = Instant.parse("2026-11-12T04:00:00Z")

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(periodNov))

        val writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "pr12a-d4a-w", maxPoolSize = 4)
        try {
            val writeGate = WriteGate(writerPool)
            val actor = ActorRef(ActorKind.HUMAN, "human:cfo_d4a", "SEAT_CFO", "pers_cfo_d4a", "pkey_cfo_d4a", hw2faVerified = true)
            seedMinimalCoreEntity(writerPool, entity, actor)

            // B1: Balanced AP bundle with partyId = "VENDOR_A"
            val uAp = UUID.randomUUID()
            val apRecordId = UUID.randomUUID()
            fun buildB1(partyId: String): SubmitBundle = SubmitBundle(
                bundleId = uAp,
                entityId = entity,
                actor = actor,
                packId = "sys.core",
                moduleId = "CORE",
                recordType = "sys.ap_idempotency_test",
                recordId = apRecordId,
                occurredOn = LocalDate.of(2026, 11, 12),
                attributedPeriod = periodNov,
                bookId = "STATUTORY",
                compartmentId = "FINANCE",
                payload = mapOf("doc_no" to "AP-B1-001"),
                legs = listOf(
                    LedgerLegInput(
                        bookId = "STATUTORY",
                        compartmentId = "FINANCE",
                        accountOrBinId = "61100_CONTRACTOR_SERVICE_EXPENSE",
                        amount = MinorAmount(1_000_000L, "KRW", 0),
                        functionalCurrency = "KRW",
                        functionalAmount = 1_000_000L,
                        partyId = partyId,
                    ),
                    LedgerLegInput(
                        bookId = "STATUTORY",
                        compartmentId = "FINANCE",
                        accountOrBinId = "25100_AP_TRADE",
                        amount = MinorAmount(-1_000_000L, "KRW", 0),
                        functionalCurrency = "KRW",
                        functionalAmount = -1_000_000L,
                        partyId = partyId,
                    ),
                ),
                nowUtc = now,
            )

            val b1Res = writeGate.submit(buildB1(partyId = "VENDOR_A"))
            assertEquals("COMMITTED", b1Res.outcome)

            // Identical retry must return IDEMPOTENT_REPLAY matching original eventId/t3ActId.
            val b1Replay = writeGate.submit(buildB1(partyId = "VENDOR_A"))
            assertEquals("IDEMPOTENT_REPLAY", b1Replay.outcome)
            assertEquals(b1Res.eventId, b1Replay.eventId)
            assertEquals(b1Res.t3ActId, b1Replay.t3ActId)

            // Mutating ONLY partyId (VENDOR_A -> VENDOR_B) with same bundleId MUST fail ERR_IDEMPOTENCY_CONFLICT.
            val b1Conflict = assertFailsWith<Layer0Error>(
                "Defect #4: retrying B1 with changed partyId (VENDOR_A -> VENDOR_B) must fail ERR_IDEMPOTENCY_CONFLICT",
            ) {
                writeGate.submit(buildB1(partyId = "VENDOR_B"))
            }
            assertEquals("ERR_IDEMPOTENCY_CONFLICT", b1Conflict.code)

            writerPool.connection.use { conn ->
                conn.autoCommit = true
                val evCount = conn.prepareStatement("SELECT COUNT(*) FROM public.event WHERE entity_id = ? AND event_id = ?").use { ps ->
                    ps.setString(1, entity.value)
                    ps.setObject(2, b1Res.eventId!!)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                val t3Count = conn.prepareStatement("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ? AND bundle_id = ?").use { ps ->
                    ps.setString(1, entity.value)
                    ps.setObject(2, uAp)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(1, evCount, "B1 must have COUNT(*)=1 in public.event")
                assertEquals(1, t3Count, "B1 must have COUNT(*)=1 in t3.sealed_act")
            }
        } finally {
            writerPool.close()
        }
    }

    @Test
    fun test04b_defect4_writeGateSubmitBundleShaBindsInventoryLotAndAllMutableFields() {
        val dbName = createFreshDatabase("os_pr12a_defect4b")
        val cfg = adminSeedCfg.copy(database = dbName)
        val entity = EntityId("ENT_PR12_DEF4B")
        val periodNov = PeriodId("2026-11")
        val now = Instant.parse("2026-11-12T04:05:00Z")

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(periodNov))

        val writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "pr12a-d4b-w", maxPoolSize = 4)
        try {
            val writeGate = WriteGate(writerPool)
            val actor = ActorRef(ActorKind.HUMAN, "human:cfo_d4b", "SEAT_CFO", "pers_cfo_d4b", "pkey_cfo_d4b", hw2faVerified = true)
            seedMinimalCoreEntity(writerPool, entity, actor)

            val (blobKey1, blobKey2) = writerPool.connection.use { conn ->
                conn.autoCommit = false
                val k1 = PiiVault.registerBlobKey(conn, entity).first
                val k2 = PiiVault.registerBlobKey(conn, entity).first
                conn.commit()
                k1 to k2
            }

            // B2: Balanced physical inventory bundle with lotId, itemId, stockStatus, compartmentId,
            //     functionalCurrency, evidence refs, and freeTextSlots.
            val uInv = UUID.randomUUID()
            val invRecordId = UUID.randomUUID()
            val ev1 = EvidenceInput(
                evidenceId = UUID.randomUUID(),
                compartmentId = "PLANT",
                sourceChannel = "MANUAL_FORM",
                plaintextSha256 = CanonicalJson.sha256Tagged("inv-lot-01-plain"),
                ciphertextSha256 = CanonicalJson.sha256Tagged("inv-lot-01-cipher"),
                storageUri = "s3://os-seoul-archive/2026/11/inv-lot-01.enc",
                encryptionKeyTokenId = blobKey1,
            )
            val ev2 = EvidenceInput(
                evidenceId = UUID.randomUUID(),
                compartmentId = "PLANT",
                sourceChannel = "MANUAL_FORM",
                plaintextSha256 = CanonicalJson.sha256Tagged("inv-lot-02-plain"),
                ciphertextSha256 = CanonicalJson.sha256Tagged("inv-lot-02-cipher"),
                storageUri = "s3://os-seoul-archive/2026/11/inv-lot-02.enc",
                encryptionKeyTokenId = blobKey2,
            )

            fun buildB2(
                lotId: String = "LOT_01",
                itemId: String = "SKU_01",
                stockStatus: String = "AVAILABLE",
                compartmentId: String = "PLANT",
                functionalCurrency: String = "KRW",
                evidence: List<EvidenceInput> = listOf(ev1),
                freeTextSlots: Map<String, String> = mapOf("lot_memo" to "Synthetic QC receipt note LOT_01"),
            ): SubmitBundle = SubmitBundle(
                bundleId = uInv,
                entityId = entity,
                actor = actor,
                packId = "sys.core",
                moduleId = "CORE",
                recordType = "sys.inv_idempotency_test",
                recordId = invRecordId,
                occurredOn = LocalDate.of(2026, 11, 12),
                attributedPeriod = periodNov,
                bookId = "PHYSICAL",
                compartmentId = compartmentId,
                payload = mapOf("slip_no" to "INV-B2-001"),
                freeTextSlots = freeTextSlots,
                evidence = evidence,
                legs = listOf(
                    LedgerLegInput(
                        bookId = "PHYSICAL",
                        compartmentId = compartmentId,
                        resourceClass = "INVENTORY_LOT",
                        itemId = itemId,
                        lotId = lotId,
                        accountOrBinId = "WH_MAIN",
                        stockStatus = stockStatus,
                        amount = MinorAmount(10L, "EA", 0),
                        functionalCurrency = functionalCurrency,
                        functionalAmount = 0L,
                        allowNegativeBin = false,
                    ),
                    LedgerLegInput(
                        bookId = "PHYSICAL",
                        compartmentId = compartmentId,
                        resourceClass = "INVENTORY_LOT",
                        itemId = itemId,
                        lotId = lotId,
                        accountOrBinId = "V_VENDOR_SUPPLY_CLEARING",
                        stockStatus = stockStatus,
                        amount = MinorAmount(-10L, "EA", 0),
                        functionalCurrency = functionalCurrency,
                        functionalAmount = 0L,
                        allowNegativeBin = true,
                    ),
                ),
                nowUtc = now,
            )

            val b2Res = writeGate.submit(buildB2())
            assertEquals("COMMITTED", b2Res.outcome)

            // 100% identical retry must return IDEMPOTENT_REPLAY matching original eventId/t3ActId.
            val b2Replay = writeGate.submit(buildB2())
            assertEquals("IDEMPOTENT_REPLAY", b2Replay.outcome)
            assertEquals(b2Res.eventId, b2Replay.eventId)
            assertEquals(b2Res.t3ActId, b2Replay.t3ActId)

            val b2Mutations: List<Pair<String, SubmitBundle>> = listOf(
                "lotId" to buildB2(lotId = "LOT_02"),
                "itemId" to buildB2(itemId = "SKU_02"),
                "stockStatus" to buildB2(stockStatus = "QUARANTINED"),
                "compartmentId" to buildB2(compartmentId = "PLANT_ALT"),
                "functionalCurrency" to buildB2(functionalCurrency = "USD"),
                "evidence" to buildB2(evidence = listOf(ev2)),
                "freeTextSlots" to buildB2(freeTextSlots = mapOf("lot_memo" to "Mutated QC receipt note LOT_01")),
            )
            for ((fieldName, mutatedBundle) in b2Mutations) {
                val conflict = assertFailsWith<Layer0Error>(
                    "Defect #4: retrying B2 with mutated $fieldName must fail ERR_IDEMPOTENCY_CONFLICT",
                ) {
                    writeGate.submit(mutatedBundle)
                }
                assertEquals("ERR_IDEMPOTENCY_CONFLICT", conflict.code, "Wrong error code for mutated $fieldName")
            }

            writerPool.connection.use { conn ->
                conn.autoCommit = true
                val evCount = conn.prepareStatement("SELECT COUNT(*) FROM public.event WHERE entity_id = ? AND event_id = ?").use { ps ->
                    ps.setString(1, entity.value)
                    ps.setObject(2, b2Res.eventId!!)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                val t3Count = conn.prepareStatement("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ? AND bundle_id = ?").use { ps ->
                    ps.setString(1, entity.value)
                    ps.setObject(2, uInv)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(1, evCount, "B2 must have COUNT(*)=1 in public.event")
                assertEquals(1, t3Count, "B2 must have COUNT(*)=1 in t3.sealed_act")
            }
        } finally {
            writerPool.close()
        }
    }

    // ========================================================================
    // Defect #5 — Autonomy Gate Distinct Economic Event DB Uniqueness (199 + Retry Fails 200)
    // ========================================================================

    @Test
    fun test05a_defect5_crutchSettledOutcomeEventIdNotNullAndUniqueConstraint() {
        val dbName = createFreshDatabase("os_pr12a_defect5_ddl")
        val cfg = adminSeedCfg.copy(database = dbName)

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-11")))
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = false

            // 1. Catalog assertion: event_id MUST be NOT NULL.
            val isNotNull = conn.prepareStatement(
                """
                SELECT a.attnotnull
                FROM pg_attribute a
                JOIN pg_class c ON c.oid = a.attrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'approval_desk'
                  AND c.relname = 'crutch_settled_outcome'
                  AND a.attname = 'event_id'
                  AND NOT a.attisdropped
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getBoolean(1) }
            }
            assertTrue(isNotNull, "Defect #5: approval_desk.crutch_settled_outcome.event_id must be NOT NULL")

            // 2. Catalog assertion: UNIQUE (entity_id, module_id, action_spec, event_id) must exist.
            val hasUniqueConstraint = conn.prepareStatement(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM pg_index i
                    JOIN pg_class c ON c.oid = i.indrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'approval_desk'
                      AND c.relname = 'crutch_settled_outcome'
                      AND i.indisunique = TRUE
                      AND i.indpred IS NULL
                      AND (
                          SELECT array_agg(a.attname::text ORDER BY a.attname)
                          FROM unnest(i.indkey) AS k(attnum)
                          JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum
                      ) = ARRAY['action_spec', 'entity_id', 'event_id', 'module_id']::TEXT[]
                )
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs -> rs.next(); rs.getBoolean(1) }
            }
            assertTrue(
                hasUniqueConstraint,
                "Defect #5: approval_desk.crutch_settled_outcome must enforce UNIQUE (entity_id, module_id, action_spec, event_id)",
            )

            // 3. Runtime SQL probe: NULL event_id must fail with SQLState 23502.
            val nullEx = assertFailsWith<SQLException>("NULL event_id must violate NOT NULL (23502)") {
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.crutch_settled_outcome
                        (outcome_id, entity_id, module_id, action_spec, event_id, diversity_key, exposure_minor, settled_on)
                    VALUES (?, 'ENT_NULL_PROBE', 'MF-01', 'mf01.internal_wo_resequence', NULL, 'DIV_0', 1500000, DATE '2026-11-01')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.executeUpdate()
                }
            }
            assertEquals("23502", nullEx.sqlState)
            conn.rollback()

            // 4. Runtime SQL probe: duplicate (entity_id, module_id, action_spec, event_id) must fail with SQLState 23505.
            val dupEventId = UUID.randomUUID()
            conn.prepareStatement(
                """
                INSERT INTO approval_desk.crutch_settled_outcome
                    (outcome_id, entity_id, module_id, action_spec, event_id, diversity_key, exposure_minor, settled_on)
                VALUES (?, 'ENT_DUP_PROBE', 'MF-01', 'mf01.internal_wo_resequence', ?, 'DIV_1', 1500000, DATE '2026-11-01')
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setObject(2, dupEventId)
                ps.executeUpdate()
            }
            val dupEx = assertFailsWith<SQLException>("Duplicate event_id must violate UNIQUE (23505)") {
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.crutch_settled_outcome
                        (outcome_id, entity_id, module_id, action_spec, event_id, diversity_key, exposure_minor, settled_on)
                    VALUES (?, 'ENT_DUP_PROBE', 'MF-01', 'mf01.internal_wo_resequence', ?, 'DIV_1', 1500000, DATE '2026-11-01')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setObject(2, dupEventId)
                    ps.executeUpdate()
                }
            }
            assertEquals("23505", dupEx.sqlState)
            conn.rollback()
        }
    }

    @Test
    fun test05b_defect5_199PlusRetryFails200AndWindowBounds59vs60vs61Days() {
        val dbName = createFreshDatabase("os_pr12a_defect5_behavior")
        val cfg = adminSeedCfg.copy(database = dbName)
        val periodNov = PeriodId("2026-11")
        val now = Instant.parse("2026-11-20T03:00:00Z")
        val baseDate = now.atZone(kst).toLocalDate()

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(periodNov))
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)

        val writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "pr12a-d5-w", maxPoolSize = 4)
        try {
            val authService = T1AuthAndRecoveryService(writerPool)
            val a04Engine = A04AutonomyEngine(writerPool, authService)
            val qaLead = ActorRef(ActorKind.HUMAN, "human:qa_d5", "SEAT_QA_LEAD", "pers_qa_d5", "pkey_qa_d5")
            val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_d5", "SEAT_CFO", "pers_cfo_d5", "pkey_cfo_d5", hw2faVerified = true)
            val cfoKpByEntity = mutableMapOf<EntityId, KeyPair>()
            val qaKpByEntity = mutableMapOf<EntityId, KeyPair>()

            fun seedA04Tenant(entity: EntityId) {
                seedA04CrutchEntity(writerPool, entity, qaLead, cfo)
                fun enrollOwnerOrCfo(actor: ActorRef, credId: String, enrollTs: Instant): KeyPair {
                    val kp = generateP256KeyPair()
                    val ch = authService.issueWebAuthnEnrollmentChallenge(entity, "approval.os.kr", actor, nowUtc = enrollTs)
                    val cd = CanonicalJson.serialize(
                        mapOf("type" to "webauthn.create", "challenge" to ch.challengeB64, "origin" to "https://approval.os.kr"),
                    )
                    val ad = T1AuthAndRecoveryService.buildAuthenticatorData("approval.os.kr", 0x05, 0L)
                    val sig = Signature.getInstance("SHA256withECDSA").apply {
                        initSign(kp.private)
                        update(ad + CanonicalJson.sha256Bytes(cd.toByteArray(StandardCharsets.UTF_8)))
                    }.sign()
                    authService.registerWebAuthnPasskey(
                        entity,
                        credId,
                        actor.personTokenId!!,
                        actor.principalKeyId!!,
                        "approval.os.kr",
                        Base64.getEncoder().encodeToString(kp.public.encoded),
                        caller = actor,
                        nowUtc = enrollTs.plusSeconds(10),
                        enrollmentProof = WebAuthnEnrollmentProof(
                            challengeId = ch.challengeId,
                            clientDataJson = cd,
                            authenticatorData = ad,
                            signatureDer = sig,
                            expectedOrigin = "https://approval.os.kr",
                            tlsVersion = "TLSv1.3",
                        ),
                    )
                    return kp
                }
                cfoKpByEntity[entity] = enrollOwnerOrCfo(cfo, "cred_cfo_d5_${entity.value}", now.minusSeconds(7200))
                qaKpByEntity[entity] = enrollOwnerOrCfo(qaLead, "cred_qa_d5_${entity.value}", now.minusSeconds(7100))
                a04Engine.recordReplayCertificate(
                    entityId = entity,
                    moduleId = "MF-01",
                    actionSpec = "mf01.internal_wo_resequence",
                    certKind = "TWELVE_MONTH_REPLAY",
                    certificateSha256 = CanonicalJson.sha256Tagged("12m-replay:${entity.value}:MF-01"),
                    mandateId = "MND_5D_MF01",
                    certifier = cfo,
                    nowUtc = now.minusSeconds(5400),
                )
                a04Engine.recordReplayCertificate(
                    entityId = entity,
                    moduleId = "MF-01",
                    actionSpec = "mf01.internal_wo_resequence",
                    certKind = "R2D_UNDO_REPLAY",
                    certificateSha256 = CanonicalJson.sha256Tagged("r2d-replay:${entity.value}:MF-01"),
                    mandateId = "MND_5D_MF01",
                    certifier = cfo,
                    nowUtc = now.minusSeconds(5300),
                )
                a04Engine.recordBlindCheck(
                    entityId = entity,
                    moduleId = "MF-01",
                    actionSpec = "mf01.internal_wo_resequence",
                    sampleSize = 15,
                    defectCount = 0,
                    trapSuiteSize = 50,
                    trapSuitePassed = true,
                    passed = true,
                    checkedAtUtc = now.minusSeconds(3600),
                    reviewerSeatId = "SEAT_CFO",
                )
            }

            fun recordDistinctOutcomes(entity: EntityId, count: Int, spanDays: Long): List<UUID> {
                val ids = List(count) { UUID.randomUUID() }
                for (i in 0 until count) {
                    val settledOn = when (i) {
                        0 -> baseDate.minusDays(spanDays)
                        count - 1 -> baseDate
                        else -> baseDate.minusDays(spanDays - ((i.toLong() * spanDays) / (count - 1).toLong()))
                    }
                    val exposure = if (i % 5 == 0) 1_500_000L else 400_000L
                    a04Engine.recordSettledOutcome(
                        entityId = entity,
                        moduleId = "MF-01",
                        actionSpec = "mf01.internal_wo_resequence",
                        diversityKey = "DIV_${i % 12}",
                        exposureMinor = exposure,
                        settledOn = settledOn,
                        hadReversal = false,
                        reversalWonMinor = 0L,
                        isStatutoryOrSafetyBreach = false,
                        eventId = ids[i],
                    )
                }
                return ids
            }

            fun gradReq(entity: EntityId): A04GraduationRequest {
                val base = A04GraduationRequest(
                    entityId = entity,
                    moduleId = "MF-01",
                    actionSpec = "mf01.internal_wo_resequence",
                    mandateId = "MND_5D_MF01",
                    ownerActor = qaLead,
                    cfoActor = cfo,
                    attributedPeriod = periodNov,
                    r2dUndoReplayPassed = true,
                    twelveMonthReplayPassed = true,
                    nowUtc = now,
                )
                val (_, docSha) = a04Engine.previewGraduationWysiwysDoc(base)
                val kp = cfoKpByEntity.getValue(entity)
                val qaKp = qaKpByEntity.getValue(entity)
                return base.copy(
                    cfoPasskeyAssertion = buildValidWebAuthnAssertion("cred_cfo_d5_${entity.value}", kp, docSha, 1L),
                    ownerPasskeyAssertion = buildValidWebAuthnAssertion("cred_qa_d5_${entity.value}", qaKp, docSha, 1L),
                )
            }

            // Case 2 (control): 200 distinct event_ids across 59 days -> MUST FAIL (ERR_A04_GRADUATION_BAR_UNMET).
            val ent59d = EntityId("ENT_A04_200_59D")
            seedA04Tenant(ent59d)
            recordDistinctOutcomes(ent59d, count = 200, spanDays = 59L)
            val err59d = assertFailsWith<Layer0Error>("200 outcomes across 59 days must fail graduation") {
                a04Engine.graduateActionSpec(gradReq(ent59d))
            }
            assertEquals("ERR_A04_GRADUATION_BAR_UNMET", err59d.code)

            // Case 3 (control): 200 distinct event_ids across 60 days -> MUST PASS.
            val ent60d = EntityId("ENT_A04_200_60D")
            seedA04Tenant(ent60d)
            recordDistinctOutcomes(ent60d, count = 200, spanDays = 60L)
            assertNotNull(a04Engine.graduateActionSpec(gradReq(ent60d)), "200 distinct outcomes across 60 days must pass")

            // Case 4 (control): 201 distinct event_ids across 61 days -> MUST PASS.
            val ent61d = EntityId("ENT_A04_201_61D")
            seedA04Tenant(ent61d)
            recordDistinctOutcomes(ent61d, count = 201, spanDays = 61L)
            assertNotNull(a04Engine.graduateActionSpec(gradReq(ent61d)), "201 distinct outcomes across 61 days must pass")

            // Case 1 (Defect #5 RED): 199 distinct event_ids across 60 days + 1 duplicate callback retry -> MUST FAIL!
            val ent199Dup = EntityId("ENT_A04_199_DUP")
            seedA04Tenant(ent199Dup)
            val ids199 = recordDistinctOutcomes(ent199Dup, count = 199, spanDays = 60L)

            // Duplicate callback retry reusing ids199[0]: may either throw 23505/Layer0Error OR deduplicate idempotently,
            // but MUST NEVER create a 2nd row or allow graduation!
            try {
                a04Engine.recordSettledOutcome(
                    entityId = ent199Dup,
                    moduleId = "MF-01",
                    actionSpec = "mf01.internal_wo_resequence",
                    diversityKey = "DIV_0",
                    exposureMinor = 1_500_000L,
                    settledOn = baseDate,
                    eventId = ids199[0],
                )
            } catch (e: SQLException) {
                assertEquals("23505", e.sqlState, "Duplicate retry SQL error must be unique_violation 23505")
            } catch (_: Layer0Error) {
                // Allowed: domain duplicate-event rejection.
            }

            val rows199 = writerPool.connection.use { conn ->
                conn.autoCommit = false
                try {
                    kr.ai.os.approval.ApprovalDeskRls.setEntityContextInTx(conn, ent199Dup)
                    conn.prepareStatement(
                        "SELECT COUNT(*) FROM approval_desk.crutch_settled_outcome WHERE entity_id = ? AND module_id = 'MF-01'",
                    ).use { ps ->
                        ps.setString(1, ent199Dup.value)
                        ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                    }
                } finally {
                    conn.rollback()
                    conn.autoCommit = true
                }
            }
            assertEquals(199, rows199, "Defect #5: duplicate callback retry must NOT create a 200th row")

            val dupGradErr = assertFailsWith<Layer0Error>(
                "Defect #5: 199 distinct event_ids + 1 duplicate retry must FAIL graduation with ERR_A04_GRADUATION_BAR_UNMET",
            ) {
                a04Engine.graduateActionSpec(gradReq(ent199Dup))
            }
            assertEquals("ERR_A04_GRADUATION_BAR_UNMET", dupGradErr.code)
        } finally {
            writerPool.close()
        }
    }

    // ========================================================================
    // BT-06 — 10-Year Statutory Document-Link Column in :core-layer0 (0 auditCorePurity Violations)
    // ========================================================================

    @Test
    fun test06_bt06_tenYearDocumentLinkColumnPurityAndEndToEndPreservation() {
        val rootDir = findRepoRoot()

        // 1. Verify :core-layer0 F-01 purity matching canonical build.gradle.kts `auditCorePurity`
        //    (0/52 FORBIDDEN_TOKENS + 0/8 case-insensitive extra domain guards across core-layer0/src,
        //    plus zero Korean Hangul inside schema_v52.sql).
        val forbidden52 = listOf(
            "finance.v1", "plant_qa.v1", "commercial.v1", "rd_eco.v1", "msa_legal.v1", "kr_statutory.v1", "epc_trade.v1",
            "AP_TRADE", "AR_TRADE", "VAT_OUTPUT", "VAT_INPUT", "GRNI_CLEARING", "UNBILLED_SHIPPED",
            "APInvoiceClear", "APInvoicePost", "SEAT_AP_LEAD", "SEAT_SCM_LEAD", "SEAT_CFO", "SEAT_CEO",
            "LotQuarantine", "ShipmentRelease", "EngineeringChangeOrder", "SubcontractToolingPO", "MSAContract", "SKU-", "한빛정밀",
            "COMM_ACT_398", "comm398", "TAX_ACT_52", "KIFRS_1024", "TWO_THIRDS_TOTAL",
            "TAX_NTBA_5", "CIVIL_ACT_161", "BANK_KFTC", "HOMETAX", "ALIMTALK", "HWP_UPLOAD",
            "PIPA", "PIPA17", "pipa17", "PIPA27", "pipa27", "판매장려금", "가단가", "수정세금계산서", "에누리", "상계", "하도급", "상법",
            "BOOK_10Y", "SLIP_5Y", "SUBCONTRACT_3Y",
        )
        val extraDomainGuards = listOf(
            "fin.ap_voucher", "FIN-AP", "FINANCE_APPROVER", "인사발령", "popbill", "barobill", "douzone", "modusign",
        )
        val hangulRx = Regex("""[\uac00-\ud7a3]""")
        val purityHits = mutableListOf<String>()
        File(rootDir, "core-layer0/src").walkTopDown().filter { it.isFile }.forEach { f ->
            val rel = f.relativeTo(rootDir).path
            val text = f.readText(StandardCharsets.UTF_8)
            for (tok in forbidden52) {
                if (text.contains(tok)) purityHits.add("$rel:FORBIDDEN_52:$tok")
            }
            val lower = text.lowercase()
            for (tok in extraDomainGuards) {
                if (lower.contains(tok.lowercase())) purityHits.add("$rel:EXTRA_DOMAIN:$tok")
            }
            if (f.extension == "sql" && hangulRx.containsMatchIn(text)) {
                purityHits.add("$rel:HANGUL_FORBIDDEN_IN_CORE_SQL")
            }
        }
        assertTrue(purityHits.isEmpty(), "BT-06: :core-layer0 must keep 0 auditCorePurity violations; hits=$purityHits")

        // 2. Boot live PG 18.7 DB with core-layer0 + cpa-verifier & assert exact 41 base tables + BT-06 columns.
        val dbName = createFreshDatabase("os_pr12a_bt06")
        val cfg = adminSeedCfg.copy(database = dbName)
        val cpaCfg = CpaAuditorPgConfig(base = cfg)
        val entity = EntityId("ENT_PR12_BT06_2026")
        val periodOct = PeriodId("2026-10")
        val occurredOn = LocalDate.of(2026, 10, 15)
        val expectedRetentionUntil = occurredOn.plusYears(10) // 2036-10-15 (>= 3650d)

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(periodOct))
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        val writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "pr12a-bt06-w", maxPoolSize = 4)
        val auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "pr12a-bt06-a", maxPoolSize = 2)
        try {
            val baseCounts = DatabasePool.countBaseTables(writerPool)
            assertEquals(2, baseCounts["t3"])
            assertEquals(6, baseCounts["pii_vault"])
            assertEquals(33, baseCounts["public"])
            assertEquals(41, baseCounts.values.sum(), "BT-06 must preserve exact 41 Layer-0 base tables")

            // Assert schema_v52.sql adds domain-agnostic document_link_uri (text) and retention_until_on (date)
            // on public.evidence_object, and audit_ro.v_statutory_evidence_manifest exposes both.
            DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
                adminConn.autoCommit = true
                val evCols = loadColumnTypes(adminConn, "public", "evidence_object")
                assertEquals(
                    "text",
                    evCols["document_link_uri"],
                    "BT-06: public.evidence_object must define domain-agnostic document_link_uri TEXT column; cols=${evCols.keys}",
                )
                assertEquals(
                    "date",
                    evCols["retention_until_on"],
                    "BT-06: public.evidence_object must define domain-agnostic retention_until_on DATE column; cols=${evCols.keys}",
                )

                val viewCols = loadColumnTypes(adminConn, "audit_ro", "v_statutory_evidence_manifest")
                assertEquals(
                    "text",
                    viewCols["document_link_uri"],
                    "BT-06: audit_ro.v_statutory_evidence_manifest must expose document_link_uri",
                )
                assertEquals(
                    "date",
                    viewCols["retention_until_on"],
                    "BT-06: audit_ro.v_statutory_evidence_manifest must expose retention_until_on",
                )
            }

            // 3. Persist real EvidenceInput through WriteGate.submit and verify end-to-end preservation.
            val writeGate = WriteGate(writerPool)
            val actor = ActorRef(ActorKind.HUMAN, "human:cfo_bt06", "SEAT_CFO", "pers_cfo_bt06", "pkey_cfo_bt06", hw2faVerified = true)
            seedMinimalCoreEntity(writerPool, entity, actor)

            val blobKeyTok = writerPool.connection.use { conn ->
                conn.autoCommit = false
                val tok = PiiVault.registerBlobKey(conn, entity).first
                conn.commit()
                tok
            }
            val evidenceId = UUID.randomUUID()
            val expectedDocLinkUri = "s3://os-seoul-archive/2026/10/bt06-voucher-$evidenceId.enc"
            val subRes = writeGate.submit(
                SubmitBundle(
                    entityId = entity,
                    actor = actor,
                    packId = "sys.core",
                    moduleId = "CORE",
                    recordType = "sys.bt06_evidence_commit",
                    occurredOn = occurredOn,
                    attributedPeriod = periodOct,
                    compartmentId = "FINANCE",
                    payload = mapOf("voucher_ref" to "BT06-2026-001"),
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "1010", amount = MinorAmount(250_000L)),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "4010", amount = MinorAmount(-250_000L)),
                    ),
                    evidence = listOf(
                        EvidenceInput(
                            evidenceId = evidenceId,
                            compartmentId = "FINANCE",
                            sourceChannel = "TAX_FEED",
                            plaintextSha256 = CanonicalJson.sha256Tagged("bt06-voucher-plaintext"),
                            ciphertextSha256 = CanonicalJson.sha256Tagged("bt06-voucher-ciphertext"),
                            storageUri = expectedDocLinkUri,
                            encryptionKeyTokenId = blobKeyTok,
                        ),
                    ),
                    nowUtc = Instant.parse("2026-10-15T06:00:00Z"),
                ),
            )
            assertEquals("COMMITTED", subRes.outcome)

            // Verify persisted values in public.evidence_object and append-only immutability.
            writerPool.connection.use { conn ->
                conn.autoCommit = false
                conn.prepareStatement(
                    "SELECT document_link_uri, retention_until_on FROM public.evidence_object WHERE evidence_id = ?",
                ).use { ps ->
                    ps.setObject(1, evidenceId)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next(), "Evidence row must exist in public.evidence_object")
                        val docLink = rs.getString("document_link_uri")
                        val retUntil = rs.getObject("retention_until_on", LocalDate::class.java)
                        assertEquals(expectedDocLinkUri, docLink, "WriteGate must persist document_link_uri without mutation")
                        assertNotNull(retUntil, "WriteGate must persist 10-year retention_until_on")
                        assertEquals(expectedRetentionUntil, retUntil, "retention_until_on must equal occurredOn.plusYears(10)")
                        assertTrue(
                            ChronoUnit.DAYS.between(occurredOn, retUntil) >= 3650L,
                            "10-year retention boundary must be >= 3650 days from occurred_on",
                        )
                    }
                }
                val mutDocEx = assertFailsWith<SQLException>("document_link_uri must be immutable under trg_eobj_immutable") {
                    conn.prepareStatement("UPDATE public.evidence_object SET document_link_uri = 's3://tampered' WHERE evidence_id = ?").use { ps ->
                        ps.setObject(1, evidenceId)
                        ps.executeUpdate()
                    }
                }
                assertTrue(mutDocEx.message?.contains("ERR_APPEND_ONLY_IMMUTABLE") == true)
                conn.rollback()

                val mutRetEx = assertFailsWith<SQLException>("retention_until_on must be immutable under trg_eobj_immutable") {
                    conn.prepareStatement("UPDATE public.evidence_object SET retention_until_on = DATE '2027-01-01' WHERE evidence_id = ?").use { ps ->
                        ps.setObject(1, evidenceId)
                        ps.executeUpdate()
                    }
                }
                assertTrue(mutRetEx.message?.contains("ERR_APPEND_ONLY_IMMUTABLE") == true)
                conn.rollback()
            }

            // Verify audit_ro.v_statutory_evidence_manifest & Sw01BundleExporter preserve both fields untouched.
            val bt06Sw01Dir = workDir.resolve("pr12_bt06_sw01")
            auditorPool.connection.use { aConn ->
                aConn.prepareStatement(
                    "SELECT document_link_uri, retention_until_on FROM audit_ro.v_statutory_evidence_manifest WHERE evidence_id = ?",
                ).use { ps ->
                    ps.setObject(1, evidenceId)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next(), "Evidence row must be visible in audit_ro.v_statutory_evidence_manifest")
                        assertEquals(expectedDocLinkUri, rs.getString("document_link_uri"))
                        assertEquals(expectedRetentionUntil, rs.getObject("retention_until_on", LocalDate::class.java))
                    }
                }

                Sw01BundleExporter.exportBundle(aConn, entity, 2026, bt06Sw01Dir)
            }

            val exportedEvidence = Files.readAllLines(bt06Sw01Dir.resolve("b1_evidence_objects.jsonl"), StandardCharsets.UTF_8)
                .filter { it.isNotBlank() }
                .map { Sw01CanonicalHash.parseJsonStrictNoFloats(it, "b1_evidence_objects.jsonl") }
            val matchedRow: JsonNode = exportedEvidence.firstOrNull { it.get("evidence_id")?.asText() == evidenceId.toString() }
                ?: error("Exported b1_evidence_objects.jsonl missing evidence_id=$evidenceId")
            assertEquals(expectedDocLinkUri, matchedRow.get("document_link_uri")?.asText())
            assertEquals(expectedRetentionUntil.toString(), matchedRow.get("retention_until_on")?.asText())

            val exportedBlobManifest = Files.readAllLines(bt06Sw01Dir.resolve("raw_voucher_blobs/blob_archive_manifest.jsonl"), StandardCharsets.UTF_8)
                .filter { it.isNotBlank() }
                .map { Sw01CanonicalHash.parseJsonStrictNoFloats(it, "blob_archive_manifest.jsonl") }
            val matchedBlob = exportedBlobManifest.firstOrNull { it.get("evidence_id")?.asText() == evidenceId.toString() }
                ?: error("Exported blob_archive_manifest.jsonl missing evidence_id=$evidenceId")
            assertEquals(expectedDocLinkUri, matchedBlob.get("document_link_uri")?.asText())
            assertEquals(expectedRetentionUntil.toString(), matchedBlob.get("retention_until_on")?.asText())
        } finally {
            auditorPool.close()
            writerPool.close()
        }
    }

    // ========================================================================
    // Shared Helpers (Isolated DB Lifecycle, Seeders, Subprocess CLI & Static Scanners)
    // ========================================================================

    private fun createFreshDatabase(dbName: String): String {
        DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { adminConn ->
            adminConn.autoCommit = true
            adminConn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                st.execute("CREATE DATABASE $dbName")
            }
        }
        createdDatabases.add(dbName)
        return dbName
    }

    private fun dropDatabaseQuietly(dbName: String) {
        runCatching {
            DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { adminConn ->
                adminConn.autoCommit = true
                adminConn.createStatement().use { st ->
                    st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                }
            }
        }
    }

    private fun findRepoRoot(): File {
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null) {
            if (File(dir, "settings.gradle.kts").exists() && File(dir, "build.gradle.kts").exists()) {
                return dir
            }
            dir = dir.parentFile
        }
        error("Could not locate OS repository root from user.dir=${System.getProperty("user.dir")}")
    }

    private fun loadColumnTypes(conn: Connection, schema: String, tableOrView: String): Map<String, String> {
        val out = linkedMapOf<String, String>()
        conn.prepareStatement(
            """
            SELECT column_name, data_type
            FROM information_schema.columns
            WHERE table_schema = ? AND table_name = ?
            ORDER BY ordinal_position
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, schema)
            ps.setString(2, tableOrView)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out[rs.getString("column_name")] = rs.getString("data_type")
                }
            }
        }
        return out
    }

    private fun assertSqlDenied(
        conn: Connection,
        sql: String,
        allowedSqlStates: Set<String>,
        label: String,
        violations: MutableList<String>,
    ) {
        try {
            conn.createStatement().use { st ->
                val hasRs = st.execute(sql)
                if (hasRs) st.resultSet?.use { it.next() }
            }
            violations.add("$label:EXPECTED_DENIAL_BUT_SUCCEEDED:$sql")
        } catch (e: SQLException) {
            if (e.sqlState !in allowedSqlStates) {
                violations.add("$label:UNEXPECTED_SQLSTATE(${e.sqlState} not in $allowedSqlStates):${e.message}")
            }
        }
    }

    private fun queryInt(conn: Connection, sql: String): Int =
        conn.createStatement().use { st ->
            st.executeQuery(sql).use { rs ->
                rs.next()
                rs.getInt(1)
            }
        }

    private fun seedMinimalCoreEntity(pool: HikariDataSource, entityId: EntityId, actor: ActorRef) {
        pool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['sys.core'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,'CFO','INDIVIDUAL_SEAT',ARRAY['FINANCE','PLANT','PLANT_ALT','GOV'],ARRAY['CFO'],'ACTIVE',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, actor.seatId!!)
                ps.setString(3, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, actor.personTokenId!!)
                ps.setString(4, actor.principalKeyId!!)
                ps.setString(5, "hw_${actor.personTokenId}")
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY','2026-01-01T00:00:00Z',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, "hold_${entityId.value}_${actor.seatId}")
                ps.setString(3, entityId.value)
                ps.setString(4, actor.seatId!!)
                ps.setString(5, actor.personTokenId!!)
                ps.setString(6, actor.principalKeyId!!)
                ps.executeUpdate()
            }
            conn.commit()
        }
    }

    private fun seedApprovalEntity(pool: HikariDataSource, entityId: EntityId, staff: ActorRef, cfo: ActorRef) {
        pool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.finance.v1'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }

            for ((actor, code, tags) in listOf(
                Triple(staff, "STAFF", emptyArray<String>()),
                Triple(cfo, "CFO", arrayOf("CFO")),
            )) {
                conn.prepareStatement(
                    "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',ARRAY['FINANCE','OPS','GOV'],?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, actor.seatId!!)
                    ps.setString(3, entityId.value)
                    ps.setString(4, code)
                    ps.setArray(5, conn.createArrayOf("text", tags))
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, actor.personTokenId!!)
                    ps.setString(4, actor.principalKeyId!!)
                    ps.setString(5, "hw_${actor.personTokenId}")
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY','2026-01-01T00:00:00Z',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, "hold_${entityId.value}_${actor.seatId}")
                    ps.setString(3, entityId.value)
                    ps.setString(4, actor.seatId!!)
                    ps.setString(5, actor.personTokenId!!)
                    ps.setString(6, actor.principalKeyId!!)
                    ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                """
                INSERT INTO entitlement_module
                    (row_id, entity_id, module_id, pack_id, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                VALUES (?,?,'FN-01','vendor.finance.v1','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO b3a_authority_matrix
                    (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq)
                VALUES (?,?,'SEAT_CFO','vendor.finance.v1','fin.ap_voucher',500000000,1000000000,'KRW',0,0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.commit()
        }
    }

    private fun seedA04CrutchEntity(pool: HikariDataSource, entityId: EntityId, qaLead: ActorRef, cfo: ActorRef) {
        pool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vert.plant_qa.v1'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }

            for ((actor, code, tags) in listOf(
                Triple(qaLead, "QA_LEAD", emptyArray<String>()),
                Triple(cfo, "CFO", arrayOf("CFO")),
            )) {
                conn.prepareStatement(
                    "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',ARRAY['PLANT_QA','GOV'],?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, actor.seatId!!)
                    ps.setString(3, entityId.value)
                    ps.setString(4, code)
                    ps.setArray(5, conn.createArrayOf("text", tags))
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, actor.personTokenId!!)
                    ps.setString(4, actor.principalKeyId!!)
                    ps.setString(5, "hw_${actor.personTokenId}")
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY','2026-01-01T00:00:00Z',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, "hold_${entityId.value}_${actor.seatId}")
                    ps.setString(3, entityId.value)
                    ps.setString(4, actor.seatId!!)
                    ps.setString(5, actor.personTokenId!!)
                    ps.setString(6, actor.principalKeyId!!)
                    ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                """
                INSERT INTO entitlement_module
                    (row_id, entity_id, module_id, pack_id, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                VALUES (?,?,'MF-01','vert.plant_qa.v1','SEAT_QA_LEAD','LIVE','EXPERT_SAMPLED','RUNG_2_DRAFT','OUTCOME_GATED_CRUTCH',TRUE,0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO b3a_authority_matrix
                    (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq)
                VALUES (?,?,'SEAT_CFO','vert.plant_qa.v1','qa.spc_hold',50000000,200000000,'KRW',0,0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, per_tx_cap_minor, rolling_cap_minor, currency_code, minor_unit_scale, valid_from_seq)
                VALUES (?,'MND_5D_MF01',?,'vert.plant_qa.v1','MF-01','qa.spc_hold','INTERNAL',ARRAY['PLANT_LINE_A'],2000000,20000000,'KRW',0,0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.commit()
        }
    }

    private fun seedSingle2026EntityWithWriteGateGovernance(
        pool: HikariDataSource,
        writeGate: WriteGate,
        entityId: EntityId,
        finMgr: ActorRef,
        cfo: ActorRef,
        periodJan: PeriodId,
        baseTs: Instant,
    ) {
        val eid = entityId.value
        val leRowId = UUID.randomUUID()
        val leExt = mapOf("biz_reg_no" to "110-81-20261")
        val leAttr = mapOf("company_name_ko" to "(주)웨이브원2026")
        val reqPacks = listOf(Layer1AccountingModule.PACK_ID_STATUTORY, Layer1AccountingModule.PACK_ID_FINANCE)

        val seatFinRowId = UUID.randomUUID()
        val seatCfoRowId = UUID.randomUUID()
        val holdFinRowId = UUID.randomUUID()
        val holdCfoRowId = UUID.randomUUID()
        val holdIso = "2026-01-01T00:00:00Z"

        val cpVendorRowId = UUID.randomUUID()
        val cpCustRowId = UUID.randomUUID()
        val cpAttr = mapOf("is_related_party" to false, "relationship_kind" to "THIRD_PARTY")
        val itemRowId = UUID.randomUUID()
        val itemAttr = mapOf("inventory_account" to KoreanAccounts.INVENTORY, "cogs_account" to KoreanAccounts.COGS, "valuation_method" to "MOVING_AVG")

        pool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, eid); ps.executeUpdate() }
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

            val seats = listOf(
                Triple(seatFinRowId, finMgr.seatId!!, Pair("FIN_MGR", arrayOf("FINANCE"))),
                Triple(seatCfoRowId, cfo.seatId!!, Pair("CFO", arrayOf("FINANCE", "GOV"))),
            )
            for ((rid, sid, meta) in seats) {
                conn.prepareStatement(
                    "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',?,ARRAY[]::TEXT[],'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, rid)
                    ps.setString(2, sid)
                    ps.setString(3, eid)
                    ps.setString(4, meta.first)
                    ps.setArray(5, conn.createArrayOf("text", meta.second))
                    ps.executeUpdate()
                }
            }
            val holdings = listOf(
                Triple(holdFinRowId, "hold_${eid}_FIN_MGR", finMgr),
                Triple(holdCfoRowId, "hold_${eid}_CFO", cfo),
            )
            for ((rid, hid, act) in holdings) {
                conn.prepareStatement(
                    "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, eid)
                    ps.setString(3, act.personTokenId!!)
                    ps.setString(4, act.principalKeyId!!)
                    ps.setString(5, "hw_${act.personTokenId}")
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY',?,0)",
                ).use { ps ->
                    ps.setObject(1, rid)
                    ps.setString(2, hid)
                    ps.setString(3, eid)
                    ps.setString(4, act.seatId!!)
                    ps.setString(5, act.personTokenId!!)
                    ps.setString(6, act.principalKeyId!!)
                    ps.setTimestamp(7, Timestamp.from(Instant.parse(holdIso)))
                    ps.executeUpdate()
                }
            }

            val counterparties = listOf(
                Triple(cpVendorRowId, "VENDOR_2026_01", Triple("(주)공급사2026", mapOf("biz_reg_no" to "110-81-30001"), "BANK-V-2026")),
                Triple(cpCustRowId, "CUST_2026_01", Triple("(주)고객사2026", mapOf("biz_reg_no" to "220-81-30002"), "BANK-C-2026")),
            )
            for ((rid, pid, meta) in counterparties) {
                conn.prepareStatement(
                    "INSERT INTO t1_counterparty (row_id, party_id, entity_id, external_reg_ids_json, canonical_name, alias_names, party_roles, bank_master_ref, attributes_json, valid_from_seq) VALUES (?,?,?,?::jsonb,?,ARRAY[]::TEXT[],ARRAY['VENDOR','CUSTOMER'],?,?::jsonb,0)",
                ).use { ps ->
                    ps.setObject(1, rid)
                    ps.setString(2, pid)
                    ps.setString(3, eid)
                    ps.setString(4, CanonicalJson.serialize(meta.second))
                    ps.setString(5, meta.first)
                    ps.setString(6, meta.third)
                    ps.setString(7, CanonicalJson.serialize(cpAttr))
                    ps.executeUpdate()
                }
            }

            conn.prepareStatement(
                "INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (?,'SKU_2026_01',?,'SKU-2026-01','EA',0,?::jsonb,0)",
            ).use { ps ->
                ps.setObject(1, itemRowId)
                ps.setString(2, eid)
                ps.setString(3, CanonicalJson.serialize(itemAttr))
                ps.executeUpdate()
            }

            val modules = listOf(
                Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                Layer1AccountingModule.MOD_TX02_VAT,
                Layer1AccountingModule.MOD_FN01_AP,
                Layer1AccountingModule.MOD_SL03_AR_SALES,
            )
            for (mod in modules) {
                conn.prepareStatement(
                    """
                    INSERT INTO entitlement_module
                        (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                         activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                    VALUES (?,?,?,'vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)
                    """.trimIndent(),
                ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.setString(3, mod); ps.executeUpdate() }
            }
            for (rt in listOf("fin.ap_voucher", "ar.sales_invoice")) {
                conn.prepareStatement(
                    """
                    INSERT INTO b3a_authority_matrix
                        (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq)
                    VALUES (?,?,'SEAT_FIN_MGR','vendor.finance.v1',?,50000000,100000000,'KRW',0,0)
                    """.trimIndent(),
                ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.setString(3, rt); ps.executeUpdate() }
            }
            conn.commit()
        }

        // Record exact 1:1 T3 governance events via real WriteGate.submit for SW01 CHK-09 T1 reconciliation.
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
                    nowUtc = baseTs.plusSeconds(step),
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
        commitGov(
            "sys.org_seat",
            mapOf(
                "row_id" to seatFinRowId.toString(),
                "seat_id" to finMgr.seatId!!,
                "seat_code" to "FIN_MGR",
                "seat_kind" to "INDIVIDUAL_SEAT",
                "compartment_ids" to listOf("FINANCE"),
                "role_tags" to emptyList<String>(),
                "status" to "ACTIVE",
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        commitGov(
            "sys.org_seat",
            mapOf(
                "row_id" to seatCfoRowId.toString(),
                "seat_id" to cfo.seatId!!,
                "seat_code" to "CFO",
                "seat_kind" to "INDIVIDUAL_SEAT",
                "compartment_ids" to listOf("FINANCE", "GOV"),
                "role_tags" to emptyList<String>(),
                "status" to "ACTIVE",
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        commitGov(
            "sys.org_seat_holding",
            mapOf(
                "row_id" to holdFinRowId.toString(),
                "holding_id" to "hold_${eid}_FIN_MGR",
                "seat_id" to finMgr.seatId!!,
                "person_token_id" to finMgr.personTokenId!!,
                "principal_key_id" to finMgr.principalKeyId!!,
                "holding_type" to "PRIMARY",
                "effective_from_utc" to holdIso,
                "valid_to_utc" to null,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        commitGov(
            "sys.org_seat_holding",
            mapOf(
                "row_id" to holdCfoRowId.toString(),
                "holding_id" to "hold_${eid}_CFO",
                "seat_id" to cfo.seatId!!,
                "person_token_id" to cfo.personTokenId!!,
                "principal_key_id" to cfo.principalKeyId!!,
                "holding_type" to "PRIMARY",
                "effective_from_utc" to holdIso,
                "valid_to_utc" to null,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        commitGov(
            "sys.counterparty",
            mapOf(
                "row_id" to cpVendorRowId.toString(),
                "party_id" to "VENDOR_2026_01",
                "external_reg_ids_json" to mapOf("biz_reg_no" to "110-81-30001"),
                "canonical_name" to "(주)공급사2026",
                "alias_names" to emptyList<String>(),
                "party_roles" to listOf("VENDOR", "CUSTOMER"),
                "bank_master_ref" to "BANK-V-2026",
                "attributes_json" to cpAttr,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        commitGov(
            "sys.counterparty",
            mapOf(
                "row_id" to cpCustRowId.toString(),
                "party_id" to "CUST_2026_01",
                "external_reg_ids_json" to mapOf("biz_reg_no" to "220-81-30002"),
                "canonical_name" to "(주)고객사2026",
                "alias_names" to emptyList<String>(),
                "party_roles" to listOf("VENDOR", "CUSTOMER"),
                "bank_master_ref" to "BANK-C-2026",
                "attributes_json" to cpAttr,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        commitGov(
            "sys.item",
            mapOf(
                "row_id" to itemRowId.toString(),
                "item_id" to "SKU_2026_01",
                "sku_code" to "SKU-2026-01",
                "unit_of_measure" to "EA",
                "unit_scale" to 0L,
                "attributes_json" to itemAttr,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
    }

    private fun generateP256KeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        return kpg.generateKeyPair()
    }

    private fun buildValidWebAuthnAssertion(
        credentialId: String,
        kp: KeyPair,
        wysiwysSha256: String,
        nextSignCount: Long,
    ): WebAuthnAssertion {
        val challenge = T1AuthAndRecoveryService.buildWebAuthnChallengeB64Url(wysiwysSha256)
        val clientData = CanonicalJson.serialize(
            mapOf("type" to "webauthn.get", "challenge" to challenge, "origin" to "https://approval.os.kr"),
        )
        val authData = T1AuthAndRecoveryService.buildAuthenticatorData("approval.os.kr", 0x05, nextSignCount)
        val cdHash = CanonicalJson.sha256Bytes(clientData.toByteArray(StandardCharsets.UTF_8))
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(kp.private)
        sig.update(authData + cdHash)
        return WebAuthnAssertion(credentialId, clientData, authData, sig.sign(), 6144)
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
        var cl: ClassLoader? = Wave1Pr12CoreRedTests::class.java.classLoader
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
                val target = dst.resolve(src.relativize(p))
                if (Files.isDirectory(p)) {
                    Files.createDirectories(target)
                } else {
                    Files.createDirectories(target.parent)
                    Files.copy(p, target)
                }
            }
        }
    }

    private fun stripComments(text: String, isSql: Boolean): String {
        val out = StringBuilder(text.length)
        var i = 0
        val n = text.length
        while (i < n) {
            val c = text[i]
            if (isSql) {
                if (i + 1 < n && c == '-' && text[i + 1] == '-') {
                    while (i < n && text[i] != '\n') { out.append(' '); i++ }
                } else if (i + 1 < n && c == '/' && text[i + 1] == '*') {
                    out.append("  "); i += 2
                    while (i < n && !(i + 1 < n && text[i] == '*' && text[i + 1] == '/')) {
                        out.append(if (text[i] == '\n') '\n' else ' '); i++
                    }
                    if (i < n) { out.append("  "); i += 2 }
                } else {
                    out.append(c); i++
                }
            } else {
                if (i + 1 < n && c == '/' && text[i + 1] == '/') {
                    while (i < n && text[i] != '\n') { out.append(' '); i++ }
                } else if (i + 1 < n && c == '/' && text[i + 1] == '*') {
                    var depth = 1; out.append("  "); i += 2
                    while (i < n && depth > 0) {
                        if (i + 1 < n && text[i] == '/' && text[i + 1] == '*') { depth++; out.append("  "); i += 2 }
                        else if (i + 1 < n && text[i] == '*' && text[i + 1] == '/') { depth--; out.append("  "); i += 2 }
                        else { out.append(if (text[i] == '\n') '\n' else ' '); i++ }
                    }
                } else if (i + 2 < n && c == '"' && text[i + 1] == '"' && text[i + 2] == '"') {
                    out.append("\"\"\""); i += 3
                    while (i < n && !(i + 2 < n && text[i] == '"' && text[i + 1] == '"' && text[i + 2] == '"')) { out.append(text[i]); i++ }
                    if (i < n) { out.append("\"\"\""); i += 3 }
                } else if (c == '"') {
                    out.append('"'); i++
                    while (i < n && text[i] != '"') {
                        if (text[i] == '\\' && i + 1 < n) { out.append(text[i]).append(text[i + 1]); i += 2 }
                        else { out.append(text[i]); i++ }
                    }
                    if (i < n) { out.append('"'); i++ }
                } else {
                    out.append(c); i++
                }
            }
        }
        return out.toString()
    }
}
