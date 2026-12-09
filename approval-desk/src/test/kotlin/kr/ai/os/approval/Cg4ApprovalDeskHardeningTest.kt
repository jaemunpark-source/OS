package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.BatchItemDecision
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MemoryDeskPort
import kr.ai.os.core.MemoryDeskPortLoader
import kr.ai.os.core.MemoryDeskTestSupportLoader
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginSurface
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PiiVault
import kr.ai.os.core.SparseMerkleTree256
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.core.WriteGate
import kr.ai.os.cpa.CpaAuditSchemaBootstrap
import kr.ai.os.cpa.CpaAuditorPgConfig
import kr.ai.os.cpa.Sw01BundleExporter
import kr.ai.os.cpa.Sw01CanonicalHash
import kr.ai.os.cpa.Sw01OfflineVerifier
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.sql.DriverManager
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Clock
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Brand-new (`status A`) Core Gate Hardening Regression Suite for Lane H1:
 * - Live PG 18.7 `DEF-04` cross-module `:approval-desk` -> `Sw01BundleExporter` (`l0_auditor_readonly`) -> `Sw01OfflineVerifier` (`9/9 CHK-03 PASS`).
 * - Complete adversarial proofs closing ALL 14 Verified Blockers (`CG4-AD-B01`..`B14`), ALL 9 Verified Majors (`M1`..`M9`), and `Minor 1`.
 */
class Cg4ApprovalDeskHardeningTest {
    private lateinit var adminCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var isolatedDbName: String
    private lateinit var workDir: Path

    private lateinit var writerPool: HikariDataSource
    private lateinit var readerPool: HikariDataSource
    private lateinit var auditorPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var authService: T1AuthAndRecoveryService
    private lateinit var a04Engine: A04AutonomyEngine
    private lateinit var deskEngine: ApprovalDeskEngine
    private lateinit var m4Scoreboard: M4CfoScoreboardService

    private val kst = ZoneId.of("Asia/Seoul")
    private val rpId = "approval.os.kr"
    private val originUrl = "https://approval.os.kr"
    private val periodOct = PeriodId("2026-10")
    private val periodNov = PeriodId("2026-11")
    private val periodDec = PeriodId("2026-12")

    @BeforeClass
    fun setUp() {
        adminCfg = PgConfig()
        isolatedDbName = "os_cg4_ad_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        workDir = Files.createTempDirectory("cg4_ad_hardening_")
        DriverManager.getConnection(adminCfg.copy(database = "postgres").jdbcUrl(), adminCfg.superUser, adminCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st -> st.execute("CREATE DATABASE \"$isolatedDbName\"") }
        }
        cfg = adminCfg.copy(database = isolatedDbName)
        cpaCfg = CpaAuditorPgConfig(base = cfg)

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(
            cfg,
            (1..12).map { PeriodId(String.format("2026-%02d", it)) } + PeriodId("2026-12-ADJ1"),
        )
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)
        MemoryDeskTestSupportLoader.load().bootstrapMemorySchema(cfg, resetSchemas = false)
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "cg4-ad-writer", maxPoolSize = 10)
        readerPool = DatabasePool.createPool(cfg, cfg.readerRole, cfg.readerPassword, "cg4-ad-reader", maxPoolSize = 4, autoCommit = true)
        auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "cg4-ad-auditor", maxPoolSize = 2)
        writeGate = WriteGate(writerPool)
        authService = T1AuthAndRecoveryService(writerPool)
        a04Engine = A04AutonomyEngine(writerPool, authService, writeGate)
        deskEngine = ApprovalDeskEngine(writerPool, writeGate, authService)
        m4Scoreboard = M4CfoScoreboardService(readerPool, writerPool)
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::auditorPool.isInitialized) auditorPool.close()
        if (::readerPool.isInitialized) readerPool.close()
        if (::writerPool.isInitialized) writerPool.close()
        if (::workDir.isInitialized) workDir.toFile().deleteRecursively()
        if (::isolatedDbName.isInitialized && ::adminCfg.isInitialized) {
            DriverManager.getConnection(adminCfg.copy(database = "postgres").jdbcUrl(), adminCfg.superUser, adminCfg.superPassword).use { conn ->
                conn.autoCommit = true
                conn.createStatement().use { st ->
                    st.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$isolatedDbName' AND pid <> pg_backend_pid()")
                    st.execute("DROP DATABASE IF EXISTS \"$isolatedDbName\"")
                }
            }
        }
    }

    // =========================================================================
    // Test 1: Live Cross-Module DEF-04 (:approval-desk -> SW01 Exporter -> Verifier 9/9 PASS)
    // =========================================================================

    @Test
    fun test01_cg3Def04_liveApprovalDeskPolicyEpochAndAuthorityBasesPassSw01OfflineVerifier9Of9() {
        val ent = EntityId("ENT_CG4_DEF04_SW01")
        val actors = seedTenant(ent, "def04", forSw01 = true)
        val kpCfo = genP256()
        val kpCeo = genP256()
        val kpDir = genP256()
        val kpOps = genP256()
        val kpIdp = genP256()
        var cfoCnt = 0L
        var ceoCnt = 0L
        var dirCnt = 0L
        var opsCnt = 0L
        val t0 = Instant.parse("2026-10-05T01:00:00Z")

        // Record exact 1:1 T1 governance acts + RP06A opening balance via WriteGate so CHK-04/CHK-09 pass cleanly.
        seedSw01CleanBaseline(ent, actors, Instant.parse("2026-01-02T00:00:00Z"))

        enrollSelf(ent, "cred_def04_cfo", actors.cfo, kpCfo, t0)
        enrollSelf(ent, "cred_def04_ceo", actors.ceo, kpCeo, t0.plusSeconds(1))
        enrollSelf(ent, "cred_def04_dir", actors.dir, kpDir, t0.plusSeconds(2))
        enrollSelf(ent, "cred_def04_ops", actors.opsLead, kpOps, t0.plusSeconds(3))

        // 1. BT03_BT05_SHADOW_POLICY (+1 policy_epoch)
        deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, bt03DiffReviewEnabled = true, caller = actors.cfo, nowUtc = t0.plusSeconds(10))
        // 2. FB13_SPLITTING_POLICY (+1 policy_epoch)
        deskEngine.configureEntitySplittingCapPolicy(ent, 100_000_000L, 300_000_000L, caller = actors.cfo, nowUtc = t0.plusSeconds(11))
        // 3. M4_COA_CLASSIFICATION (0 policy_epoch bump)
        deskEngine.configureEntityCoaClassification(ent, "4199_CUSTOM_REV", CoaAccountClass.REVENUE, actors.cfo, nowUtc = t0.plusSeconds(12))
        // 4. BT03_SHADOW_DIFF_REVIEW (0 policy_epoch bump)
        deskEngine.recordBt03DiffReview(
            Bt03DiffReviewRequest(
                entityId = ent, attributedPeriod = periodNov, reviewKind = "ERP_DIFF_REVIEW",
                erpReferenceId = "ERP-DEF04-1", diffWonMinor = 0L, exceptionCode = "NONE",
                reviewer = actors.cfo, nowUtc = t0.plusSeconds(13),
            ),
        )
        // 5. T1_SSO_CONFIG (+1 policy_epoch)
        authService.configureEntitySso(
            entityId = ent, oidcIssuer = "https://idp.def04.internal", oidcAudience = "kr.ai.os",
            oidcJwksPubkeySpkiB64 = b64(kpIdp), caller = actors.cfo, nowUtc = t0.plusSeconds(14),
        )
        // 6. C4_LANE_5B_VELOCITY (unlock via sealed replay cert + CFO 5D passkey + commit Lane 5B reversible internal)
        val def04CertSha = CanonicalJson.sha256Tagged("def04_replay_cert")
        a04Engine.recordReplayCertificate(ent, "FN-01", "ap.internal_reclass", "R2D_UNDO_REPLAY", def04CertSha, certifier = actors.cfo, nowUtc = t0.plusSeconds(19))
        val unlockStaged = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "sys.core", moduleId = "FN-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 5),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("module_id" to "FN-01", "rollout_week" to 5, "replay_certificate_sha256" to def04CertSha.removePrefix("sha256:")),
                nowUtc = t0.plusSeconds(20),
            ),
        )
        val unlockSign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = unlockStaged.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = unlockStaged.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(ent, unlockStaged.stagedProposalId!!, unlockStaged.contentSha256!!, "cred_def04_cfo", kpCfo, ++cfoCnt),
                nowUtc = t0.plusSeconds(21),
            ),
        )
        deskEngine.configureLane5bRolloutGate(ent, "FN-01", 5, true, def04CertSha, unlockSign.t3ActId, true, t0.plusSeconds(22))
        writeGate.withEntityChainTx(ent, requestedNowUtc = t0.plusSeconds(23)) { tx ->
            tx.registerLifetimeQuotaPolicy("LANE_5B_VELOCITY", "FN-01", 20_000_000L, "KRW", 0, "STAGE", null, null, 1L, "SLIDING_24H")
        }
        val revRes = deskEngine.commitLane5bReversibleAction(
            entityId = ent, actor = actors.agent,
            actionSpec = ActionSpecMeta("vendor.finance.v1", "FN-01", "ap.internal_reclass", "fin.ap_voucher", WorkflowCategory.ACCOUNTING_WORKFLOW, isReversibleInternal = true, isBinding = false),
            attributedPeriod = periodNov, amount = MinorAmount(500_000L, "KRW"), compartmentId = "FINANCE",
            counterpartyId = "VENDOR_DEF04",
            legs = listOf(
                LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(500_000L), functionalAmount = 500_000L, partyId = "VENDOR_DEF04"),
                LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-500_000L), functionalAmount = -500_000L, partyId = "VENDOR_DEF04"),
            ),
            nowUtc = t0.plusSeconds(24),
        )
        assertEquals(ApprovalLane.COMMIT_5B, revRes.lane)

        // 7. A04_OUTCOME_GATED_GRADUATION (+1 policy_epoch) + A04_SELF_BRAKING_FALLBACK (+1 policy_epoch)
        val gradBase = LocalDate.of(2026, 11, 10)
        val gradNow = Instant.parse("2026-11-10T03:00:00Z")
        for (i in 0 until 200) {
            val settledOn = gradBase.minusDays(65L - (i.toLong() * 65L) / 200L)
            a04Engine.recordSettledOutcome(ent, "MF-01", "mf01.internal_wo_resequence", "DIV_${i % 12}", if (i % 5 == 0) 1_500_000L else 400_000L, settledOn)
        }
        a04Engine.recordReplayCertificate(ent, "MF-01", "mf01.internal_wo_resequence", "TWELVE_MONTH_REPLAY", CanonicalJson.sha256Tagged("12m-def04"), "MND_DEF04_MF01", actors.cfo, gradNow.minusSeconds(120))
        a04Engine.recordReplayCertificate(ent, "MF-01", "mf01.internal_wo_resequence", "R2D_UNDO_REPLAY", CanonicalJson.sha256Tagged("r2d-def04"), "MND_DEF04_MF01", actors.cfo, gradNow.minusSeconds(60))
        a04Engine.recordBlindCheck(ent, "MF-01", "mf01.internal_wo_resequence", sampleSize = 15, defectCount = 0, trapSuiteSize = 50, trapSuitePassed = true, passed = true, checkedAtUtc = gradNow.minusSeconds(30), reviewerSeatId = "SEAT_CFO")
        val gradBaseReq = A04GraduationRequest(ent, "MF-01", "mf01.internal_wo_resequence", "MND_DEF04_MF01", actors.opsLead, actors.cfo, periodNov, r2dUndoReplayPassed = true, twelveMonthReplayPassed = true, nowUtc = gradNow)
        val (_, gradSha) = a04Engine.previewGraduationWysiwysDoc(gradBaseReq)
        a04Engine.graduateActionSpec(
            gradBaseReq.copy(
                cfoPasskeyAssertion = buildAssertion("cred_def04_cfo", kpCfo, gradSha, ++cfoCnt),
                ownerPasskeyAssertion = buildAssertion("cred_def04_ops", kpOps, gradSha, ++opsCnt),
            ),
        )
        val fbRes = a04Engine.evaluateAndEnforceAutoFallback(ent, "MF-01", "mf01.internal_wo_resequence", periodNov, unreplayedUpgradeDetected = true, nowUtc = gradNow.plusSeconds(10))
        assertTrue(fbRes.triggered)

        // 8. T1_EMERGENCY_FREEZE (+1 policy_epoch) + 2-of-3 APPLICATION_FREEZE_LIFT (+1 policy_epoch)
        val freezeNow = Instant.now().plusSeconds(10)
        authService.freezeEntityApplication(ent, "DEF04_FREEZE_DRILL", actors.cfo, nowUtc = freezeNow)
        val liftReq = authService.initiateRecoveryRequest(ent, "REC_CG4_2OF3", "SEAT_CFO", "APPLICATION_FREEZE_LIFT", "DEF04_LIFT", actors.cfo, freezeNow.plusSeconds(1))
        val voteSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryVoteWysiwysDoc(ent, liftReq))
        authService.castRecoveryVote(ent, liftReq.requestId, actors.cfo, buildAssertion("cred_def04_cfo", kpCfo, voteSha, ++cfoCnt), rpId, originUrl, "TLSv1.3", freezeNow.plusSeconds(2))
        val liftReady = authService.castRecoveryVote(ent, liftReq.requestId, actors.ceo, buildAssertion("cred_def04_ceo", kpCeo, voteSha, ++ceoCnt), rpId, originUrl, "TLSv1.3", freezeNow.plusSeconds(3))
        val execSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(ent, liftReq))
        val postLiftAuth = T1AuthAndRecoveryService(
            writerPool,
            authorityClock = java.time.Clock.fixed(liftReady.executableAfterUtc!!.plusSeconds(3600), java.time.ZoneOffset.UTC),
        )
        postLiftAuth.executeRecoveryAfterTimelock(
            ent, liftReq.requestId, actors.dir, periodDec,
            buildAssertion("cred_def04_dir", kpDir, execSha, ++dirCnt),
            tlsVersion = "TLSv1.3",
            nowUtc = freezeNow.plusSeconds(25L * 3600L),
        )

        // Verify live policy_epoch advanced >= 7 on head, then export via l0_auditor_readonly & run Sw01OfflineVerifier!
        val headEpoch = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT policy_epoch FROM t3.entity_chain_head WHERE entity_id = ? AND chain_id = 'default'").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
        }
        assertTrue(headEpoch >= 8L, "Expected policy_epoch >= 8 (initial 1 + 7 bumps), got $headEpoch")

        val sw01Dir = workDir.resolve("def04_live_sw01")
        auditorPool.connection.use { aConn ->
            Sw01BundleExporter.exportBundle(aConn, ent, 2026, sw01Dir)
        }
        val report = Sw01OfflineVerifier.verifyBundle(sw01Dir)
        assertEquals("PASS", report.verdict, "Live :approval-desk -> SW01 export must PASS 9/9 checks! Defects: ${report.defects}")
        assertEquals(9, report.checksPassed)
        assertEquals(9, report.checksTotal)
        assertTrue(report.defects.isEmpty(), "Expected 0 SW01 defects, got: ${report.defects}")
        assertTrue(report.checks.first { it.checkId == "CHK-03" }.passed, "CHK-03 must PASS with live :approval-desk authority bases & policy_epoch bumps")
    }

    // =========================================================================
    // Test 2: CG4-AD-B01, B02, B03, Majors #1 & #2 (SSO Auth, Passkey PoP/Recovery, Clock, P-256 & TLS 1.3)
    // =========================================================================

    @Test
    fun test02_b01_b02_b03_m1_m2_ssoAuthPasskeyPopRecoveryKeyFingerprintClockIntegrityAndP256Strictness() {
        val ent = EntityId("ENT_CG4_B01_B03")
        val actors = seedTenant(ent, "b01")
        val kpCfo = genP256()
        val kpCeo = genP256()
        val kpDir = genP256()
        val kpFinNew = genP256()
        val kpFinWrong = genP256()
        val kpIdp = genP256()
        val t0 = Instant.now().minusSeconds(60)

        // B01: Unauthenticated & non-admin configureEntitySso rejected; CFO admin succeeds and seals T3 act!
        @Suppress("DEPRECATION")
        assertEquals(
            "ERR_SSO_CALLER_REQUIRED",
            assertFailsWith<Layer0Error> {
                authService.configureEntitySso(ent, "https://evil.idp", "aud", b64(kpIdp))
            }.code,
        )
        assertEquals(
            "ERR_SSO_CONFIG_UNAUTHORIZED",
            assertFailsWith<Layer0Error> {
                authService.configureEntitySso(ent, "https://evil.idp", "aud", b64(kpIdp), caller = actors.staff, nowUtc = t0)
            }.code,
        )
        authService.configureEntitySso(
            ent, "https://idp.b01.internal", "kr.ai.os", b64(kpIdp), caller = actors.cfo,
            samlBridgeOptIn = true, samlIdpEntityId = "urn:idp:b01", samlSpAudience = "urn:sp:b01", samlIdpPubkeySpkiB64 = b64(kpIdp),
            nowUtc = t0.plusSeconds(1),
        )
        val ssoActs = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ? AND act_kind = 'SYS:SSO_CONFIG_UPDATE' AND authority_basis = 'T1_SSO_CONFIG'").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
        }
        assertEquals(1, ssoActs, "B01: configureEntitySso must seal an immutable T3 audit act")

        // M1: Non-P-256 curve (secp384r1) & unsupported keyAlg rejected at registration!
        val kpP384 = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair()
        assertEquals(
            "ERR_INVALID_PUBLIC_KEY",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(ent, "cred_p384", actors.cfo.personTokenId!!, actors.cfo.principalKeyId!!, rpId, b64(kpP384), caller = actors.cfo, nowUtc = t0.plusSeconds(2))
            }.code,
        )
        assertEquals(
            "ERR_WEBAUTHN_UNSUPPORTED_ALG",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(ent, "cred_rs256", actors.cfo.personTokenId!!, actors.cfo.principalKeyId!!, rpId, b64(kpCfo), caller = actors.cfo, keyAlg = "RS256", nowUtc = t0.plusSeconds(2))
            }.code,
        )

        // B02: Self-enrollment without PoP rejected; single-admin cross-executive enrollment without executed recovery rejected!
        assertEquals(
            "ERR_WEBAUTHN_POP_REQUIRED",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(ent, "cred_no_pop", actors.cfo.personTokenId!!, actors.cfo.principalKeyId!!, rpId, b64(kpCfo), caller = actors.cfo, nowUtc = t0.plusSeconds(3))
            }.code,
        )
        enrollSelf(ent, "cred_b01_cfo", actors.cfo, kpCfo, t0.plusSeconds(4))
        enrollSelf(ent, "cred_b01_ceo", actors.ceo, kpCeo, t0.plusSeconds(5))
        enrollSelf(ent, "cred_b01_dir", actors.dir, kpDir, t0.plusSeconds(6))
        assertEquals(
            "ERR_WEBAUTHN_RECOVERY_QUORUM_REQUIRED",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(ent, "cred_hijack_ceo", actors.ceo.personTokenId!!, actors.ceo.principalKeyId!!, rpId, b64(kpFinWrong), caller = actors.cfo, nowUtc = t0.plusSeconds(7))
            }.code,
        )

        // M1: Public JDBC verifyWebAuthnWysiwysInTx rejects autoCommit=true connection!
        val docSha = CanonicalJson.sha256Tagged("m1-autocommit-test")
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            assertEquals(
                "ERR_WEBAUTHN_TX_REQUIRED",
                assertFailsWith<Layer0Error> {
                    authService.verifyWebAuthnWysiwysInTx(
                        conn, ent, actors.cfo, actors.cfo.principalKeyId!!, docSha,
                        buildAssertion("cred_b01_cfo", kpCfo, docSha, 1L), rpId, originUrl, "TLSv1.3",
                    )
                }.code,
            )
        }

        // B02 positive + fingerprint binding: 2-of-3 CREDENTIAL_RESET with targetPasskeySpkiSha256 pinned!
        val expectedSpkiSha = CanonicalJson.sha256Tagged(b64(kpFinNew))
        val recReq = authService.initiateRecoveryRequest(
            ent, "REC_CG4_2OF3", "SEAT_FIN_MGR", "CREDENTIAL_RESET", "LOST_KEY_B02", actors.cfo, t0.plusSeconds(10),
            targetPasskeySpkiSha256 = expectedSpkiSha,
        )
        val vSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryVoteWysiwysDoc(ent, recReq))
        authService.castRecoveryVote(ent, recReq.requestId, actors.cfo, buildAssertion("cred_b01_cfo", kpCfo, vSha, 1L), rpId, originUrl, "TLSv1.3", t0.plusSeconds(12))
        val recReady = authService.castRecoveryVote(ent, recReq.requestId, actors.ceo, buildAssertion("cred_b01_ceo", kpCeo, vSha, 1L), rpId, originUrl, "TLSv1.3", t0.plusSeconds(13))
        val eSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(ent, recReq))
        val postRecAuth = T1AuthAndRecoveryService(
            writerPool,
            authorityClock = java.time.Clock.fixed(recReady.executableAfterUtc!!.plusSeconds(3600), java.time.ZoneOffset.UTC),
        )
        postRecAuth.executeRecoveryAfterTimelock(
            ent, recReq.requestId, actors.dir, periodNov,
            buildAssertion("cred_b01_dir", kpDir, eSha, 1L), tlsVersion = "TLSv1.3", nowUtc = t0.plusSeconds(25L * 3600L),
        )
        // Re-activate core credential for finMgr post-reset before enrolling replacement passkey
        reactivateCredential(ent, actors.finMgr)
        // Mismatched SPKI key fails ERR_WEBAUTHN_RECOVERY_KEY_FINGERPRINT_MISMATCH!
        assertEquals(
            "ERR_WEBAUTHN_RECOVERY_KEY_FINGERPRINT_MISMATCH",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(
                    ent, "cred_fin_wrong", actors.finMgr.personTokenId!!, actors.finMgr.principalKeyId!!, rpId, b64(kpFinWrong),
                    caller = actors.cfo, recoveryRequestId = recReq.requestId, nowUtc = t0.plusSeconds(25L * 3600L + 10),
                )
            }.code,
        )
        // Matching pinned SPKI succeeds!
        assertNotNull(
            authService.registerWebAuthnPasskey(
                ent, "cred_fin_recovered", actors.finMgr.personTokenId!!, actors.finMgr.principalKeyId!!, rpId, b64(kpFinNew),
                caller = actors.cfo, recoveryRequestId = recReq.requestId, nowUtc = t0.plusSeconds(25L * 3600L + 20),
            ),
        )

        // B03 + M2: Expired OIDC & SAML assertions fail against DB clock_timestamp() EVEN with backdated req.nowUtc!
        val expiredTime = Instant.now().minusSeconds(600)
        val urlEnc = Base64.getUrlEncoder().withoutPadding()
        val jwtHdr = urlEnc.encodeToString(CanonicalJson.serialize(mapOf("alg" to "ES256", "typ" to "JWT")).toByteArray(StandardCharsets.UTF_8))
        val jwtBody = urlEnc.encodeToString(
            CanonicalJson.serialize(
                mapOf(
                    "iss" to "https://idp.b01.internal", "aud" to "kr.ai.os", "sub" to "sub-cfo",
                    "person_token_id" to actors.cfo.personTokenId, "principal_key_id" to actors.cfo.principalKeyId,
                    "seat_id" to actors.cfo.seatId, "nonce" to "nonce-expired-b03",
                    "nbf" to expiredTime.minusSeconds(600).epochSecond, "exp" to expiredTime.epochSecond,
                ),
            ).toByteArray(StandardCharsets.UTF_8),
        )
        val jwtSig = urlEnc.encodeToString(signP256Der(kpIdp, "$jwtHdr.$jwtBody".toByteArray(StandardCharsets.US_ASCII)))
        assertEquals(
            "ERR_OIDC_EXPIRED",
            assertFailsWith<Layer0Error> {
                authService.validateOidcIdToken(OidcTokenValidationRequest(ent, "$jwtHdr.$jwtBody.$jwtSig", "nonce-expired-b03", "TLSv1.3", nowUtc = expiredTime.minusSeconds(30)))
            }.code,
        )
        assertEquals(
            "ERR_TLS13_REQUIRED",
            assertFailsWith<Layer0Error> {
                authService.validateOidcIdToken(OidcTokenValidationRequest(ent, "$jwtHdr.$jwtBody.$jwtSig", "nonce-expired-b03", tlsVersion = "", nowUtc = Instant.now()))
            }.code,
        )

        val expNotBefore = expiredTime.minusSeconds(600).toString()
        val expNotAfter = expiredTime.toString()
        val expSamlXml = """
            <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="saml-exp-b03">
              <saml:Issuer>urn:idp:b01</saml:Issuer>
              <saml:Subject><saml:NameID>urn:cfo</saml:NameID></saml:Subject>
              <saml:Conditions NotBefore="$expNotBefore" NotOnOrAfter="$expNotAfter">
                <saml:AudienceRestriction><saml:Audience>urn:sp:b01</saml:Audience></saml:AudienceRestriction>
              </saml:Conditions>
              <saml:AttributeStatement>
                <saml:Attribute Name="person_token_id"><saml:AttributeValue>${actors.cfo.personTokenId}</saml:AttributeValue></saml:Attribute>
                <saml:Attribute Name="principal_key_id"><saml:AttributeValue>${actors.cfo.principalKeyId}</saml:AttributeValue></saml:Attribute>
                <saml:Attribute Name="seat_id"><saml:AttributeValue>${actors.cfo.seatId}</saml:AttributeValue></saml:Attribute>
              </saml:AttributeStatement>
            </saml:Assertion>
        """.trimIndent()
        val expSamlSig = Base64.getEncoder().encodeToString(
            signP256Der(
                kpIdp,
                CanonicalJson.serialize(
                    mapOf(
                        "entity_id" to ent.value, "assertion_id" to "saml-exp-b03", "issuer" to "urn:idp:b01", "audience" to "urn:sp:b01",
                        "not_before" to expNotBefore, "not_on_or_after" to expNotAfter, "name_id" to "urn:cfo",
                        "person_token_id" to actors.cfo.personTokenId, "principal_key_id" to actors.cfo.principalKeyId,
                        "seat_id" to actors.cfo.seatId, "raw_xml_sha256" to CanonicalJson.sha256Tagged(expSamlXml),
                    ),
                ).toByteArray(StandardCharsets.UTF_8),
            ),
        )
        assertEquals(
            "ERR_SAML_EXPIRED",
            assertFailsWith<Layer0Error> {
                authService.validateIsolatedSamlAssertion(SamlBridgeValidationRequest(ent, expSamlXml, expSamlSig, "TLSv1.3", 2048, nowUtc = expiredTime.minusSeconds(30)))
            }.code,
        )
    }

    // =========================================================================
    // Test 3: CG4-AD-B04, B05, Majors #7 & #8 (Zero hw2faVerified Bypass, §398 Escalation/Recusal/Denominator, Proposal Hash & Overflow)
    // =========================================================================

    @Test
    fun test03_b04_b05_m7_m8_hw2faBypassClosed_comm398EscalationLateRecusalDenominatorAndOverflowSafety() {
        val ent = EntityId("ENT_CG4_B04_B05")
        val actors = seedTenant(ent, "b04")
        val kpCfo = genP256()
        val kpDir = genP256()
        var cfoCnt = 0L
        var dirCnt = 0L
        val t0 = Instant.parse("2026-11-10T01:00:00Z")

        enrollSelf(ent, "cred_b04_cfo", actors.cfo, kpCfo, t0)
        enrollSelf(ent, "cred_b04_dir", actors.dir, kpDir, t0.plusSeconds(1))
        deskEngine.configureEntitySplittingCapPolicy(ent, 200_000_000L, 600_000_000L, caller = actors.cfo, nowUtc = t0.plusSeconds(2))

        // B04: hw2faVerified=true with passkeyAssertion=null rejected on Card 1 (5D), Tier-A Plan, Options-First (5D), Board 398!
        val prop5d = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true, exposureMinor = 2_000_000L,
                payload = mapOf("counterparty_id" to "CP_NORMAL_B04"), nowUtc = t0.plusSeconds(3),
            ),
        )
        assertEquals(
            "ERR_2FA_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = prop5d.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = prop5d.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, passkeyAssertion = null, nowUtc = t0.plusSeconds(4),
                    ),
                )
            }.code,
        )
        val (planId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                ent, actors.staff, "OPS-01", PlanTier.TIER_A_MANDATE_CHILD, "B04 플랜", MinorAmount(5_000_000L), "MND_CG4_MRO",
                t0, t0.plusSeconds(86_400L), listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", "MRO-1", listOf("CP_MRO"), 2_000_000L, 100)),
                listOf("UNLISTED_COUNTERPARTY"), attributedPeriod = periodNov, nowUtc = t0.plusSeconds(5),
            ),
        )
        assertEquals(
            "ERR_2FA_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.approvePlanFirstCard(ent, planId, actors.cfo, periodNov, passkeyAssertion = null, nowUtc = t0.plusSeconds(6))
            }.code,
        )

        // B05 + M7 + M8: 65539.toShort()==3 blocked; denominator < active board roster blocked; exposure mismatch blocked; late recusal invalidates stored vote; in-tx §398 escalates 5C -> 5D+2FA!
        assertFalse(
            CommercialAct398Guard.isTwoThirdsQuorumMet(Int.MAX_VALUE / 2, Int.MAX_VALUE),
            "M8: 64-bit §398 quorum math must not overflow 32-bit Int",
        )
        deskEngine.registerRelatedParty(ent, "CP_RP_B05", "SEAT_CEO", actors.ceo.personTokenId!!, actors.ceo.principalKeyId!!, "CONTROLLED_CORP", caller = actors.cfo, nowUtc = t0.plusSeconds(7))
        // Stage as 5C (NOT 5D!) to prove in-tx §398 escalates to 5D+2FA!
        val rpProp5c = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", requires2fa = false, exposureMinor = 3_000_000L,
                payload = mapOf("counterparty_id" to "CP_RP_B05"), nowUtc = t0.plusSeconds(8),
            ),
        )
        assertEquals(
            "ERR_COMM398_INVALID_BOARD_SIZE",
            assertFailsWith<Layer0Error> {
                deskEngine.openComm398BoardResolution(ent, rpProp5c.stagedProposalId!!, "CP_RP_B05", 3_000_000L, totalBoardDirectors = 65539)
            }.code,
        )
        assertEquals(
            "ERR_COMM398_EXPOSURE_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.openComm398BoardResolution(ent, rpProp5c.stagedProposalId!!, "CP_RP_B05", 1_000_000L, totalBoardDirectors = 3)
            }.code,
        )
        val resId = deskEngine.openComm398BoardResolution(ent, rpProp5c.stagedProposalId!!, "CP_RP_B05", 3_000_000L, totalBoardDirectors = 3)
        val voteSha = CanonicalJson.sha256Tagged(
            ApprovalDeskEngine.buildComm398VoteWysiwysDoc(ent, resId, rpProp5c.stagedProposalId!!, rpProp5c.contentSha256!!, "CP_RP_B05", 3_000_000L, "KRW", 3),
        )
        // B04 on Board 398 vote
        assertEquals(
            "ERR_2FA_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.castComm398BoardVote(ent, resId, actors.cfo, passkeyAssertion = null, nowUtc = t0.plusSeconds(9))
            }.code,
        )
        // Vote #1 by Outside Director
        deskEngine.castComm398BoardVote(ent, resId, actors.dir, buildAssertion("cred_b04_dir", kpDir, voteSha, ++dirCnt), nowUtc = t0.plusSeconds(10))
        // Late recusal of Outside Director BEFORE Vote #2 -> stored vote from dir MUST be disqualified on live revalidation!
        deskEngine.registerRelatedParty(ent, "CP_RP_B05", "SEAT_DIR_IND", actors.dir.personTokenId!!, actors.dir.principalKeyId!!, "DIRECTOR_SPOUSE_OR_KIN", caller = actors.cfo, nowUtc = t0.plusSeconds(11))
        val vote2AfterLateRecusal = deskEngine.castComm398BoardVote(ent, resId, actors.cfo, buildAssertion("cred_b04_cfo", kpCfo, voteSha, ++cfoCnt), nowUtc = t0.plusSeconds(12))
        assertFalse(vote2AfterLateRecusal.quorumMet, "B05: Late recusal of earlier voter must invalidate stored vote so 1 valid disinterested vote != 2/3 quorum")
        assertEquals(1, vote2AfterLateRecusal.validDisinterestedApprovals)
        assertEquals("PENDING_BOARD_QUORUM", vote2AfterLateRecusal.status)

        // Fresh resolution where 2 truly disinterested directors approve -> prove 5C proposal escalates to 5D+2FA at sign time!
        val rpProp5cEsc = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", requires2fa = false, exposureMinor = 2_500_000L,
                payload = mapOf("counterparty_id" to "CP_RP_B05_ESC"), nowUtc = t0.plusSeconds(15),
            ),
        )
        deskEngine.registerRelatedParty(ent, "CP_RP_B05_ESC", "SEAT_CEO", actors.ceo.personTokenId!!, actors.ceo.principalKeyId!!, "CONTROLLED_CORP", caller = actors.cfo, nowUtc = t0.plusSeconds(16))
        val resEsc = deskEngine.openComm398BoardResolution(ent, rpProp5cEsc.stagedProposalId!!, "CP_RP_B05_ESC", 2_500_000L, totalBoardDirectors = 3)
        val voteEscSha = CanonicalJson.sha256Tagged(
            ApprovalDeskEngine.buildComm398VoteWysiwysDoc(ent, resEsc, rpProp5cEsc.stagedProposalId!!, rpProp5cEsc.contentSha256!!, "CP_RP_B05_ESC", 2_500_000L, "KRW", 3),
        )
        deskEngine.castComm398BoardVote(ent, resEsc, actors.cfo, buildAssertion("cred_b04_cfo", kpCfo, voteEscSha, ++cfoCnt), nowUtc = t0.plusSeconds(17))
        deskEngine.castComm398BoardVote(ent, resEsc, actors.dir, buildAssertion("cred_b04_dir", kpDir, voteEscSha, ++dirCnt), nowUtc = t0.plusSeconds(18))
        // Without passkey, even though proposal was staged as 5C, in-tx §398 escalates to 5D+2FA!
        assertEquals(
            "ERR_2FA_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = rpProp5cEsc.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = rpProp5cEsc.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, passkeyAssertion = null, nowUtc = t0.plusSeconds(19),
                    ),
                )
            }.code,
        )
        // With cryptographic CFO passkey -> commits with ui_lane_label == '5D'!
        val signedEsc = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = rpProp5cEsc.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = rpProp5cEsc.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                passkeyAssertion = buildCard1Assertion(ent, rpProp5cEsc.stagedProposalId!!, rpProp5cEsc.contentSha256!!, "cred_b04_cfo", kpCfo, ++cfoCnt, exposureMinor = 2_500_000L),
                nowUtc = t0.plusSeconds(20),
            ),
        )
        val committedLane = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT ui_lane_label FROM t3.sealed_act WHERE act_id = ?").use { ps ->
                ps.setObject(1, signedEsc.t3ActId); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
        }
        assertEquals("5D", committedLane, "B05: In-tx §398 related-party approval MUST seal with ui_lane_label='5D'")

        // M7: Card 3 parent mandate approved_item_ids containment enforcement
        val (badItemPlanErr) = listOf(
            assertFailsWith<Layer0Error> {
                deskEngine.stagePlanFirstCard(
                    PlanFirstRequest(
                        ent, actors.staff, "OPS-01", PlanTier.TIER_A_MANDATE_CHILD, "Unapproved Item Plan",
                        MinorAmount(3_000_000L), "MND_CG4_ITEM_LOCKED",
                        t0, t0.plusSeconds(86_400L),
                        listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", "MRO-1", listOf("CP_MRO"), 1_000_000L, 100, allowedItemIds = listOf("ITEM_UNAPPROVED_999"))),
                        listOf("UNLISTED_COUNTERPARTY"), attributedPeriod = periodNov, nowUtc = t0.plusSeconds(25),
                    ),
                )
            },
        )
        assertEquals("ERR_CHILD_TRANCHE_EXCEEDS_PARENT", badItemPlanErr.code)
    }

    // =========================================================================
    // Test 4: CG4-AD-B06, B07, B08, Majors #3 & #5, Minor #1
    // =========================================================================

    @Test
    fun test04_b06_b07_b08_m3_m5_minor1_fxLane5bBatchMultiTuplePlanUntaintedDisabledGatesAndC4Binding() {
        val ent = EntityId("ENT_CG4_B06_B08")
        val actors = seedTenant(ent, "b06")
        val kpCfo = genP256()
        var cfoCnt = 0L
        val t0 = Instant.parse("2026-11-11T01:00:00Z")

        enrollSelf(ent, "cred_b06_cfo", actors.cfo, kpCfo, t0)
        deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, caller = actors.cfo, nowUtc = t0.plusSeconds(1))

        // B08: Cannot strip mandatory DISABLED_VERIFIED gates via configureEntityShadowPolicy or emptySet!
        assertEquals(
            "ERR_DISABLED_VERIFIED_BRANCH",
            assertFailsWith<Layer0Error> {
                deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, caller = actors.cfo, disabledBranches = emptySet(), nowUtc = t0.plusSeconds(2))
            }.code,
        )
        assertNotNull(
            Bt05DisabledBranchGuard.detectDisabledBranch("FN-01", "fin.ap_voucher", mapOf("account_or_bin_id" to "20100_MACHINERY"), disabledBranches = emptySet()),
            "B08: Mandatory DISABLED_VERIFIED gates must remain enforced even if caller passes emptySet()",
        )
        // B08: Card 1 caller extraMetadata cannot shadow staged fixed-asset 20xx/8180 leg!
        val faStaged = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 11), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 1_000_000L,
                payload = mapOf("counterparty_id" to "CP_FA", "account_or_bin_id" to "20100_MACHINERY"),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "20100_MACHINERY", amount = MinorAmount(1_000_000L), functionalAmount = 1_000_000L),
                    LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-1_000_000L), functionalAmount = -1_000_000L),
                ),
                nowUtc = t0.plusSeconds(3),
            ),
        )
        assertEquals(
            "ERR_DISABLED_VERIFIED_BRANCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = faStaged.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = faStaged.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        extraMetadata = mapOf("account_or_bin_id" to "5010_SAFE_DECOY"), nowUtc = t0.plusSeconds(4),
                    ),
                )
            }.code,
        )

        // M5: Conflict upsert on configureEntitySplittingCapPolicy preserves & seals the original persisted policy_id!
        val polAct1 = deskEngine.configureEntitySplittingCapPolicy(ent, 10_000_000L, 30_000_000L, caller = actors.cfo, counterpartyId = "CP_M5", contractId = "__ANY__", nowUtc = t0.plusSeconds(5))
        val polAct2 = deskEngine.configureEntitySplittingCapPolicy(ent, 12_000_000L, 36_000_000L, caller = actors.cfo, counterpartyId = "CP_M5", contractId = "__ANY__", nowUtc = t0.plusSeconds(6))
        val (livePolId, act1PolId, act2PolId) = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val live = conn.prepareStatement("SELECT policy_id::text FROM approval_desk.entity_splitting_cap_policy WHERE entity_id = ? AND counterparty_id = 'CP_M5' AND contract_id = '__ANY__'").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
            val a1 = conn.prepareStatement("SELECT act_metadata_json->>'policy_id' FROM t3.sealed_act WHERE act_id = ?").use { ps ->
                ps.setObject(1, polAct1); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
            val a2 = conn.prepareStatement("SELECT act_metadata_json->>'policy_id' FROM t3.sealed_act WHERE act_id = ?").use { ps ->
                ps.setObject(1, polAct2); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
            conn.rollback(); Triple(live, a1, a2)
        }
        assertEquals(livePolId, act1PolId, "M5: First T3 act must bind persisted policy_id")
        assertEquals(livePolId, act2PolId, "M5: Conflict upsert T3 act MUST bind the exact persisted policy_id, not a phantom UUID")

        // M5: C4 unlock rejects wrong rollout_week or mismatched replay_certificate_sha256!
        val expectedCertM5Sha = CanonicalJson.sha256Tagged("expected_cert_m5")
        val wrongCertM5Sha = CanonicalJson.sha256Tagged("wrong_cert_m5")
        a04Engine.recordReplayCertificate(ent, "FN-01", "ap.fx_reclass", "R2D_UNDO_REPLAY", expectedCertM5Sha, certifier = actors.cfo, nowUtc = t0.plusSeconds(6))
        val c4Staged = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "sys.core", moduleId = "FN-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 11), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("module_id" to "FN-01", "rollout_week" to 5, "replay_certificate_sha256" to expectedCertM5Sha.removePrefix("sha256:")),
                nowUtc = t0.plusSeconds(7),
            ),
        )
        val c4Sign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = c4Staged.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = c4Staged.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(ent, c4Staged.stagedProposalId!!, c4Staged.contentSha256!!, "cred_b06_cfo", kpCfo, ++cfoCnt),
                nowUtc = t0.plusSeconds(8),
            ),
        )
        assertEquals(
            "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.configureLane5bRolloutGate(ent, "FN-01", 6, true, expectedCertM5Sha, c4Sign.t3ActId, true, t0.plusSeconds(9))
            }.code,
        )
        assertEquals(
            "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.configureLane5bRolloutGate(ent, "FN-01", 5, true, wrongCertM5Sha, c4Sign.t3ActId, true, t0.plusSeconds(9))
            }.code,
        )
        deskEngine.configureLane5bRolloutGate(ent, "FN-01", 5, true, expectedCertM5Sha, c4Sign.t3ActId, true, t0.plusSeconds(10))
        writeGate.withEntityChainTx(ent, requestedNowUtc = t0.plusSeconds(11)) { tx ->
            tx.registerLifetimeQuotaPolicy("LANE_5B_VELOCITY", "FN-01", 50_000_000L, "USD", 2, "STAGE", null, null, 1L, "SLIDING_24H")
        }

        // B06: Non-KRW Lane 5B without functional KRW legs fails closed; with KRW legs records authoritative functional KRW!
        val fxSpec = ActionSpecMeta("vendor.finance.v1", "FN-01", "ap.fx_reclass", "fin.ap_voucher", WorkflowCategory.ACCOUNTING_WORKFLOW, isReversibleInternal = true, isBinding = false)
        assertEquals(
            "ERR_FUNCTIONAL_KRW_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    ent, actors.agent, fxSpec, periodNov, MinorAmount(100_000L, "USD", 2), "FINANCE", counterpartyId = "CP_M5",
                    legs = emptyList(), nowUtc = t0.plusSeconds(12),
                )
            }.code,
        )
        val fxCommitted = deskEngine.commitLane5bReversibleAction(
            ent, actors.agent, fxSpec, periodNov, MinorAmount(100_000L, "USD", 2), "FINANCE", counterpartyId = "CP_M5",
            legs = listOf(
                LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(100_000L, "USD", 2), functionalCurrency = "KRW", functionalAmount = 1_400_000L, partyId = "CP_M5"),
                LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-100_000L, "USD", 2), functionalCurrency = "KRW", functionalAmount = -1_400_000L, partyId = "CP_M5"),
            ),
            nowUtc = t0.plusSeconds(13),
        )
        assertEquals(ApprovalLane.COMMIT_5B, fxCommitted.lane)
        val recordedKrw = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val v = conn.prepareStatement("SELECT functional_krw_minor FROM approval_desk.splitting_spend_ledger WHERE entity_id = ? AND event_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, fxCommitted.committedEventId); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            conn.rollback(); v
        }
        assertEquals(1_400_000L, recordedKrw, "B06: Non-KRW Lane 5B must record authoritative functional KRW (1,400,000), not native USD minor (100,000)")

        // B07: RUNG_1_READ rejected in Lane 5B; spoofed sys.fake_bypass rejected by closed CFO system allowlist; Tier-A plan child enforces UntaintedPayload even if requestedLane=STAGE_5C_DEPT!
        val readOnlySpec = ActionSpecMeta("vendor.finance.v1", "FN-01-RO", "ap.ro", "fin.ap_voucher", WorkflowCategory.ACCOUNTING_WORKFLOW, isReversibleInternal = true, isBinding = false)
        assertEquals(
            "ERR_RUNG1_READ_ONLY_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(ent, actors.agent, readOnlySpec, periodNov, MinorAmount(100_000L), "FINANCE", counterpartyId = "CP_M5", nowUtc = t0.plusSeconds(14))
            }.code,
        )
        val spoofSysProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "sys.core", moduleId = "FN-01",
                recordType = "sys.fake_unlisted_bypass", occurredOn = LocalDate.of(2026, 11, 11), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 1_000_000L,
                payload = mapOf("counterparty_id" to "CP_M5"), nowUtc = t0.plusSeconds(15),
            ),
        )
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = spoofSysProp.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = spoofSysProp.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS, nowUtc = t0.plusSeconds(16),
                    ),
                )
            }.code,
        )
        val (taintPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                ent, actors.staff, "OPS-01", PlanTier.TIER_A_MANDATE_CHILD, "B07 Plan Untainted", MinorAmount(5_000_000L), "MND_CG4_MRO",
                t0, t0.plusSeconds(86_400L), listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", "MRO-1", listOf("CP_MRO"), 2_000_000L, 100)),
                listOf("UNLISTED_COUNTERPARTY"), attributedPeriod = periodNov, nowUtc = t0.plusSeconds(17),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, taintPlanId, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, taintPlanId, PlanTier.TIER_A_MANDATE_CHILD, 5_000_000L, "cred_b06_cfo", kpCfo, ++cfoCnt, caller = actors.cfo),
            nowUtc = t0.plusSeconds(18),
        )
        // G2-B09(a): Tier-A plan MUST honor explicit STAGE_5C_DEPT (never silently promote to COMMIT_5A) & reject unsupported lanes!
        val stagedTierA = deskEngine.executePlanChildStep(
            entityId = ent, planId = taintPlanId, actor = actors.agent,
            requestedLane = ApprovalLane.STAGE_5C_DEPT,
            partyId = "CP_MRO", amountMinor = 500_000L, unitPriceDriftBps = 0,
            taint = TaintEnvelope(origin = OriginTaint.EXTERNAL_UNTRUSTED),
            attributedPeriod = periodNov, nowUtc = t0.plusSeconds(19),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, stagedTierA.lane, "G2-B09(a): Explicit STAGE_5C_DEPT on Tier-A must NOT promote to COMMIT_5A")
        assertEquals(
            "ERR_PLAN_UNSUPPORTED_LANE",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = taintPlanId, actor = actors.agent,
                    requestedLane = ApprovalLane.COMMIT_5B,
                    partyId = "CP_MRO", amountMinor = 100_000L, unitPriceDriftBps = 0,
                    attributedPeriod = periodNov, nowUtc = t0.plusSeconds(19),
                )
            }.code,
        )
        // CG4-AD-B07: COMMIT_5A on Tier-A plan MUST wrap payload in UntaintedPayload and reject EXTERNAL_UNTRUSTED!
        assertEquals(
            "ERR_UNTAINTED_PAYLOAD_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = taintPlanId, actor = actors.agent,
                    requestedLane = ApprovalLane.COMMIT_5A,
                    partyId = "CP_MRO", amountMinor = 500_000L, unitPriceDriftBps = 0,
                    taint = TaintEnvelope(origin = OriginTaint.EXTERNAL_UNTRUSTED),
                    attributedPeriod = periodNov, nowUtc = t0.plusSeconds(19),
                )
            }.code,
        )

        // Minor #1: Tier-B Plan-First binding external contract routes CardPattern.STANDARD (NEVER SIGN_BATCH)!
        val (tierBPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                ent, actors.staff, "OPS-01", PlanTier.TIER_B_DEPT_FRAMING, "Minor1 Tier-B Plan", MinorAmount(4_000_000L), null,
                t0, t0.plusSeconds(86_400L), listOf(PlanAllowedStep("commercial.v1", "ops.external_bind", null, listOf("CP_M5"), 1_000_000L, 100)),
                listOf("UNLISTED_COUNTERPARTY"), attributedPeriod = periodNov, nowUtc = t0.plusSeconds(20),
            ),
        )
        deskEngine.approvePlanFirstCard(ent, tierBPlanId, actors.opsLead, periodNov, nowUtc = t0.plusSeconds(21))
        val bindingPlanRoute = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = ent, actor = actors.agent,
                actionSpec = ActionSpecMeta(
                    "commercial.v1", "OPS-01", "ops.external_bind", "ops.external_bind",
                    WorkflowCategory.NON_STATUTORY_TEAM_OPS, isBinding = true, isReversibleInternal = false,
                    isBindingExternalContract = true,
                ),
                attributedPeriod = periodNov, amount = MinorAmount(500_000L),
                counterpartyId = "CP_M5", executionPlanId = tierBPlanId,
                nowUtc = t0.plusSeconds(22),
            ),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, bindingPlanRoute.lane)
        assertEquals(CardPattern.STANDARD, bindingPlanRoute.cardPattern, "Minor #1: Binding external contract on Tier-B plan must never route SIGN_BATCH")
    }

    // =========================================================================
    // Test 5: CG4-AD-B09, B10, B11, Majors #4, #8 & #9
    // =========================================================================

    @Test
    fun test05_b09_b10_b11_m4_m8_m9_m4VerifiedCfoContextDbImmutabilityCompositeFksRecoveryPinsAndMath() {
        val entA = EntityId("ENT_CG4_B09_A")
        val entB = EntityId("ENT_CG4_B09_B")
        val actorsA = seedTenant(entA, "b09a")
        val actorsB = seedTenant(entB, "b09b")
        val kpCfoA = genP256()
        val kpCeoA = genP256()
        val kpDirA = genP256()
        var cfoCnt = 0L
        var ceoCnt = 0L
        var dirCnt = 0L
        val t0 = Instant.now().minusSeconds(60)

        enrollSelf(entA, "cred_b09_cfo", actorsA.cfo, kpCfoA, t0)
        enrollSelf(entA, "cred_b09_ceo", actorsA.ceo, kpCeoA, t0.plusSeconds(1))
        enrollSelf(entA, "cred_b09_dir", actorsA.dir, kpDirA, t0.plusSeconds(2))

        // Seed revenue=300, cost=100 so margin=200 => exact truncated bps = DIV(200*10000, 300) = 6666 (NOT 6667!)
        writeGate.submit(
            SubmitBundle(
                entityId = entA, actor = actorsA.finMgr, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.sales_invoice", occurredOn = LocalDate.of(2026, 11, 12), attributedPeriod = periodNov,
                compartmentId = "FINANCE", payload = mapOf("m4_div" to true),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "1030_BANK", amount = MinorAmount(300L), functionalAmount = 300L, isCashLeg = true),
                    LedgerLegInput(accountOrBinId = "4010_SALES", amount = MinorAmount(-300L), functionalAmount = -300L),
                ),
                nowUtc = t0.plusSeconds(3),
            ),
        )
        writeGate.submit(
            SubmitBundle(
                entityId = entA, actor = actorsA.finMgr, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.cogs", occurredOn = LocalDate.of(2026, 11, 12), attributedPeriod = periodNov,
                compartmentId = "FINANCE", payload = mapOf("m4_div_cost" to true),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(100L), functionalAmount = 100L),
                    LedgerLegInput(accountOrBinId = "1030_BANK", amount = MinorAmount(-100L), functionalAmount = -100L, isCashLeg = true),
                ),
                nowUtc = t0.plusSeconds(4),
            ),
        )

        // M4: Validated coa_pack_id rejects unknown pack!
        assertEquals(
            "ERR_SHADOW_POLICY_UNKNOWN_COA_PACK",
            assertFailsWith<Layer0Error> {
                deskEngine.configureEntityShadowPolicy(entA, shadowYear5aSimulate = false, coaPackId = "nonexistent_pack_999", caller = actorsA.cfo, nowUtc = t0.plusSeconds(5))
            }.code,
        )
        // M4: Exact integer truncation in View 1 via authorized CFO M4CfoScoreboardService!
        val v1 = m4Scoreboard.queryRealizedMarginCashTimeline(entA, caller = actorsA.cfo, nowUtc = t0.plusSeconds(6))
        val nov = v1.first { it.attributedPeriod == "2026-11" }
        assertEquals(6666L, nov.realizedMarginBps, "M4: DIV(200 * 10000, 300) MUST truncate to 6666, not round to 6667")

        // B09: Direct l0_pack_reader query on ALL 5 M4 views returns strictly 0 rows (and m4_cfo_read_grant denied 42501)!
        readerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, entA)
            for (view in ApprovalDeskModule.M4_SCOREBOARD_VIEWS) {
                val cnt = conn.prepareStatement("SELECT COUNT(*) FROM $view").use { ps ->
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(0, cnt, "B09: Unverified l0_pack_reader MUST see 0 rows on $view even with app.current_entity_id set")
            }
            val ex = assertFailsWith<SQLException> {
                conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.m4_cfo_read_grant").use { it.executeQuery().close() }
            }
            assertEquals("42501", ex.sqlState)
            conn.rollback()
        }

        // B09: Agent CFO whose human sponsoring CFO seat holding has expired is REJECTED!
        val agentCfo = ActorRef(ActorKind.AGENT, "agent:cfo_b09b", agentId = "AGENT_CFO_B09B", sponsorSeatId = "SEAT_CFO")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.t1_agent_identity (row_id, entity_id, agent_id, module_id, sponsor_seat_id, max_auto_commit, status, valid_from_seq) VALUES (?,?,?,'FN-01','SEAT_CFO',FALSE,'ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entB.value); ps.setString(3, "AGENT_CFO_B09B"); ps.executeUpdate() }
            // Close human CFO seat holding on entB via valid temporal close (valid_to_seq = 1)!
            conn.prepareStatement(
                "UPDATE public.t1_seat_holding SET valid_to_seq = 1 WHERE entity_id = ? AND seat_id = 'SEAT_CFO' AND valid_to_seq IS NULL",
            ).use { ps -> ps.setString(1, entB.value); ps.executeUpdate() }
            conn.commit()
        }
        assertEquals(
            "ERR_M4_CFO_AUTHORITY_REQUIRED",
            assertFailsWith<Layer0Error> {
                m4Scoreboard.queryRealizedMarginCashTimeline(entB, caller = agentCfo, nowUtc = Instant.now())
            }.code,
        )

        // B10: Append-only sso_assertion_replay_guard, immutable passkey pubkey/sign_count/revoked, composite cross-tenant FK!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, entA)
            // sso_assertion_replay_guard UPDATE denied (42501 / trigger)
            val sp1 = conn.setSavepoint()
            assertFailsWith<SQLException>("B10: sso_assertion_replay_guard must forbid UPDATE") {
                conn.prepareStatement("UPDATE approval_desk.sso_assertion_replay_guard SET expires_at_utc = now()").use { it.executeUpdate() }
            }
            conn.rollback(sp1)
            // t1_webauthn_passkey pubkey swap denied
            val sp2 = conn.setSavepoint()
            assertFailsWith<SQLException>("B10: t1_webauthn_passkey pubkey swap must be blocked by trigger") {
                conn.prepareStatement("UPDATE approval_desk.t1_webauthn_passkey SET public_key_spki_b64 = 'FORGED' WHERE entity_id = ? AND credential_id = 'cred_b09_cfo'").use { ps ->
                    ps.setString(1, entA.value); ps.executeUpdate()
                }
            }
            conn.rollback(sp2)
            // Cross-tenant board_398_resolution referencing entB's proposal under entA blocked with 23503!
            conn.rollback()
        }
        val propB = writeGate.submit(
            SubmitBundle(
                entityId = entB, actor = actorsB.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 12), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D", exposureMinor = 1_000_000L,
                payload = mapOf("cp" to "X"), nowUtc = t0.plusSeconds(7),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, entA)
            val fkErr = assertFailsWith<SQLException>("B10: Cross-tenant board_398_resolution FK must fail 23503") {
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.board_398_resolution
                        (resolution_id, entity_id, proposal_id, proposal_content_sha256, counterparty_id, exposure_minor, currency_code, total_board_directors, status)
                    VALUES (?,?,?,?,?,?,?,?, 'PENDING_BOARD_QUORUM')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, entA.value); ps.setObject(3, propB.stagedProposalId!!)
                    ps.setString(4, "sha256:0"); ps.setString(5, "CP_X"); ps.setLong(6, 1_000_000L); ps.setString(7, "KRW"); ps.setShort(8, 3)
                    ps.executeUpdate()
                }
            }
            assertEquals("23503", fkErr.sqlState)
            conn.rollback()
        }

        // B11: Recovery freeze generation staleness + unvoted handoverEffectiveFromUtc mismatch + roster drift!
        val recNow = Instant.now().plusSeconds(10)
        authService.freezeEntityApplication(entA, "FREEZE_GEN_1", actorsA.cfo, nowUtc = recNow)
        val liftGen1 = authService.initiateRecoveryRequest(entA, "REC_CG4_2OF3", "SEAT_CFO", "APPLICATION_FREEZE_LIFT", "LIFT_GEN_1", actorsA.cfo, recNow.plusSeconds(1))
        val liftVSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryVoteWysiwysDoc(entA, liftGen1))
        authService.castRecoveryVote(entA, liftGen1.requestId, actorsA.cfo, buildAssertion("cred_b09_cfo", kpCfoA, liftVSha, ++cfoCnt), rpId, originUrl, "TLSv1.3", recNow.plusSeconds(2))
        val liftGen1Ready = authService.castRecoveryVote(entA, liftGen1.requestId, actorsA.ceo, buildAssertion("cred_b09_ceo", kpCeoA, liftVSha, ++ceoCnt), rpId, originUrl, "TLSv1.3", recNow.plusSeconds(3))
        // Trigger a NEWER freeze generation (gen 2) before executing liftGen1 -> MUST fail ERR_RECOVERY_FREEZE_GENERATION_STALE!
        authService.freezeEntityApplication(entA, "FREEZE_GEN_2_WORSE", actorsA.cfo, nowUtc = recNow.plusSeconds(4))
        val liftESha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(entA, liftGen1))
        val postLiftGen1Auth = T1AuthAndRecoveryService(
            writerPool,
            authorityClock = java.time.Clock.fixed(liftGen1Ready.executableAfterUtc!!.plusSeconds(3600), java.time.ZoneOffset.UTC),
        )
        assertEquals(
            "ERR_RECOVERY_FREEZE_GENERATION_STALE",
            assertFailsWith<Layer0Error> {
                postLiftGen1Auth.executeRecoveryAfterTimelock(
                    entA, liftGen1.requestId, actorsA.dir, periodNov,
                    buildAssertion("cred_b09_dir", kpDirA, liftESha, ++dirCnt), tlsVersion = "TLSv1.3", nowUtc = recNow.plusSeconds(25L * 3600L),
                )
            }.code,
        )

        // Unvoted handoverEffectiveFromUtc mismatch -> ERR_HANDOVER_EFFECTIVE_TIME_MISMATCH!
        val pinnedEff = recNow.plusSeconds(26L * 3600L)
        val hoReq = authService.initiateRecoveryRequest(
            entA, "REC_CG4_2OF3", "SEAT_OPS_LEAD", "EMERGENCY_SEAT_HANDOVER", "HO_B11", actorsA.cfo, recNow.plusSeconds(10),
            newHolderPersonTokenId = actorsA.finMgr.personTokenId!!, newHolderPrincipalKeyId = actorsA.finMgr.principalKeyId!!,
            handoverEffectiveFromUtc = pinnedEff,
        )
        val hoVSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryVoteWysiwysDoc(entA, hoReq))
        authService.castRecoveryVote(entA, hoReq.requestId, actorsA.cfo, buildAssertion("cred_b09_cfo", kpCfoA, hoVSha, ++cfoCnt), rpId, originUrl, "TLSv1.3", recNow.plusSeconds(12))
        val hoReady = authService.castRecoveryVote(entA, hoReq.requestId, actorsA.ceo, buildAssertion("cred_b09_ceo", kpCeoA, hoVSha, ++ceoCnt), rpId, originUrl, "TLSv1.3", recNow.plusSeconds(13))
        val hoESha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(entA, hoReq))
        val postHoAuth = T1AuthAndRecoveryService(
            writerPool,
            authorityClock = java.time.Clock.fixed(hoReady.executableAfterUtc!!.plusSeconds(3600), java.time.ZoneOffset.UTC),
        )
        assertEquals(
            "ERR_HANDOVER_EFFECTIVE_TIME_MISMATCH",
            assertFailsWith<Layer0Error> {
                postHoAuth.executeRecoveryAfterTimelock(
                    entA, hoReq.requestId, actorsA.dir, periodNov,
                    buildAssertion("cred_b09_dir", kpDirA, hoESha, ++dirCnt), tlsVersion = "TLSv1.3", nowUtc = recNow.plusSeconds(25L * 3600L + 60),
                    newHolderPersonTokenId = actorsA.finMgr.personTokenId!!, newHolderPrincipalKeyId = actorsA.finMgr.principalKeyId!!,
                    handoverEffectiveFromUtc = pinnedEff.plusSeconds(3600L), // altered!
                )
            }.code,
        )

        // M8: View 3 handles Long.MIN_VALUE safely via NUMERIC ABS without BIGINT overflow!
        val minValEv = writeGate.submit(
            SubmitBundle(
                entityId = entA, actor = actorsA.finMgr, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.minval_test", occurredOn = LocalDate.of(2026, 11, 12), attributedPeriod = periodNov,
                compartmentId = "FINANCE", payload = mapOf("k" to 1), nowUtc = t0.plusSeconds(20),
            ),
        )
        // Re-verify View 3 runs cleanly even on extreme won_delta_minor values (and idempotent ON CONFLICT DO NOTHING)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, entA)
            conn.prepareStatement(
                """
                INSERT INTO approval_desk.object_intervention_log
                    (log_id, entity_id, module_id, record_type, event_id, attributed_period, intervention_tag, rationale_code, won_delta_minor, currency_code, authority_act_id, recorded_at_utc)
                VALUES (?,?, 'FN-01', 'fin.minval_test', ?, '2026-11', 'HUMAN_EDITED_DRAFT', 'M8_TEST', ?, 'KRW', ?, now())
                ON CONFLICT (entity_id, event_id, intervention_tag, authority_act_id) DO NOTHING
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entA.value); ps.setObject(3, minValEv.eventId!!)
                ps.setLong(4, Long.MIN_VALUE); ps.setObject(5, minValEv.t3ActId); ps.executeUpdate()
            }
            conn.commit()
        }
        assertTrue(m4Scoreboard.queryObjectReversalEditRates(entA, caller = actorsA.cfo).any { it.recordType == "fin.minval_test" })
    }

    // =========================================================================
    // Test 6: CG4-AD-B12, B13, B14 & Major #6 (Card 5U Auth/Depth/VAT/Recall, Card 5T/Digest/Ignored, A-04 Frozen/Closed Fallback & Certs)
    // =========================================================================

    @Test
    fun test06_b12_b13_b14_m6_r2dUnwindAuthDepthDoubleNegationVat_card5tDigestIgnored_a04FrozenClosedFallbackAndCerts() {
        val ent = EntityId("ENT_CG4_B12_B14")
        val actors = seedTenant(ent, "b12")
        val kpCfo = genP256()
        val kpOps = genP256()
        var cfoCnt = 0L
        var opsCnt = 0L
        val t0 = Instant.parse("2026-11-15T01:00:00Z")
        enrollSelf(ent, "cred_b12_cfo", actors.cfo, kpCfo, t0)
        enrollSelf(ent, "cred_b12_ops", actors.opsLead, kpOps, t0.plusSeconds(1))

        // B12a: Unauthorized caller (SEAT_OPS_LEAD on FINANCE event) fails BEFORE holding sibling proposal (0 held rows!)
        val finRoot = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.finMgr, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", payload = mapOf("root" to "B12_AUTH"),
                queueOutboxExportKey = "CMS_B12_AUTH", queueOutboxChannel = "CMS_BANK_FILE",
                nowUtc = t0.plusSeconds(1),
            ),
        )
        val sibProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.payment_draft", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 1_000_000L,
                payload = mapOf("sib" to "B12"), nowUtc = t0.plusSeconds(2),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("UPDATE public.staged_proposal SET linked_event_id = ? WHERE proposal_id = ?").use { ps ->
                ps.setObject(1, finRoot.eventId!!); ps.setObject(2, sibProp.stagedProposalId!!); ps.executeUpdate()
            }
            conn.commit()
        }
        assertEquals(
            "ERR_COMPARTMENT_ACCESS_DENIED",
            assertFailsWith<Layer0Error> {
                deskEngine.executeR2dUnwind(
                    R2dUnwindRequest(
                        entityId = ent, rootEventId = finRoot.eventId!!, actor = actors.opsLead,
                        originalOccurredOn = LocalDate.of(2026, 11, 15), originalAttributedPeriod = periodNov,
                        reasonCode = "UNAUTH_UNWIND", nowUtc = t0.plusSeconds(3),
                    ),
                )
            }.code,
        )
        val sibStatusAfterUnauth = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT status FROM public.staged_proposal WHERE proposal_id = ?").use { ps ->
                ps.setObject(1, sibProp.stagedProposalId!!); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
        }
        assertEquals("PENDING_APPROVAL", sibStatusAfterUnauth, "B12: Unauthorized unwind caller MUST NOT hold sibling proposals")

        // M6: Durable bank recall alert persisted on POST_CMS_RECOVERY_5D + pre-signable previewR2dUnwindWysiwysDoc!
        val claimed = writeGate.outboxClaim(ent, "w-b12")!!
        writeGate.outboxFinalize(claimed.outboxId, "w-b12", claimed.dispatchAttempts, "DISPATCHED", mapOf("ref" to "B12-CMS"))
        val recReqBase = R2dUnwindRequest(
            entityId = ent, rootEventId = finRoot.eventId!!, actor = actors.cfo,
            originalOccurredOn = LocalDate.of(2026, 11, 15), originalAttributedPeriod = periodNov,
            reasonCode = "B12_RECALL", forcePostCmsRecoveryMode = true, nowUtc = t0.plusSeconds(5),
        )
        val (_, recSha) = deskEngine.previewR2dUnwindWysiwysDoc(recReqBase)
        val recRes = deskEngine.executeR2dUnwind(recReqBase.copy(passkeyAssertion = buildAssertion("cred_b12_cfo", kpCfo, recSha, ++cfoCnt)))
        assertTrue(recRes.bankRecallAlertIssued)
        val alertRows = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val c = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.r2d_bank_recall_alert WHERE entity_id = ? AND root_ref = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, finRoot.eventId!!); ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            conn.rollback(); c
        }
        assertEquals(1, alertRows, "M6: POST_CMS_RECOVERY_5D must persist a durable row in approval_desk.r2d_bank_recall_alert")

        // B12b: Graph A depth > 10 fails closed with ERR_R2D_TRAVERSAL_BOUND_EXCEEDED!
        var prevEvId: UUID? = null
        lateinit var deepRootId: UUID
        for (depth in 0..11) {
            val evId = writeGate.withEntityChainTx(ent, requestedNowUtc = t0.plusSeconds(10L + depth)) { tx ->
                tx.commitEventWithAct(
                    actKind = "COMMIT:fin.ap_voucher", outcome = "COMMITTED", uiLaneLabel = "DIRECT",
                    authorityBasis = "DIRECT_COMMIT", actor = actors.finMgr,
                    occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov, bookId = "STATUTORY",
                    packId = "vendor.finance.v1", recordType = "fin.ap_voucher", recordId = UUID.randomUUID(),
                    status = "POSTED", compartmentId = "FINANCE",
                    parentEventId = prevEvId, causalRootEventId = if (depth == 0) null else deepRootId,
                    causalHopDepth = depth, payloadJson = CanonicalJson.serialize(mapOf("depth" to depth)),
                ).eventId
            }
            if (depth == 0) deepRootId = evId
            prevEvId = evId
        }
        assertEquals(
            "ERR_R2D_TRAVERSAL_BOUND_EXCEEDED",
            assertFailsWith<Layer0Error> {
                deskEngine.executeR2dUnwind(
                    R2dUnwindRequest(
                        entityId = ent, rootEventId = deepRootId, actor = actors.cfo,
                        originalOccurredOn = LocalDate.of(2026, 11, 15), originalAttributedPeriod = periodNov,
                        reasonCode = "DEEP_CHAIN_B12", nowUtc = t0.plusSeconds(30),
                    ),
                )
            }.code,
        )

        // B12d: VAT-bearing event (2550_VAT_OUTPUT) post-10th with vatAmendmentGround=null STILL enforces ERR_ETAX_BACKDATE_FORBIDDEN!
        val vatOctEv = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.finMgr, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.sales_vat", occurredOn = LocalDate.of(2026, 10, 15), attributedPeriod = periodOct,
                compartmentId = "FINANCE", payload = mapOf("vat" to true),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "1080_AR", amount = MinorAmount(1_100_000L), functionalAmount = 1_100_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "4010_SALES", amount = MinorAmount(-1_000_000L), functionalAmount = -1_000_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2550_VAT_OUTPUT", amount = MinorAmount(-100_000L), functionalAmount = -100_000L),
                ),
                nowUtc = t0.plusSeconds(35),
            ),
        )
        assertEquals(
            "ERR_ETAX_BACKDATE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.executeR2dUnwind(
                    R2dUnwindRequest(
                        entityId = ent, rootEventId = vatOctEv.eventId!!, actor = actors.finMgr,
                        originalOccurredOn = LocalDate.of(2026, 10, 15), originalAttributedPeriod = periodOct,
                        reasonCode = "OMIT_VAT_GROUND", vatAmendmentGround = null,
                        nowUtc = Instant.parse("2026-11-15T05:00:00Z"),
                    ),
                )
            }.code,
        )

        // B13: Card 5T rejects wrong-contract / non-5D amendment acts; buildKstDigestBatch & recordIgnoredCardsAggregate require auth + dedup!
        val badAmendProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "commercial.v1", moduleId = "OPS-01",
                recordType = "ops.contract_amend", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "OPS", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("contract_id" to "OTHER_CONTRACT", "party_id" to "OTHER_PARTY"),
                nowUtc = t0.plusSeconds(40),
            ),
        )
        val badAmendSign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = badAmendProp.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = badAmendProp.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(ent, badAmendProp.stagedProposalId!!, badAmendProp.contentSha256!!, "cred_b12_cfo", kpCfo, ++cfoCnt),
                nowUtc = t0.plusSeconds(41),
            ),
        )
        assertEquals(
            "ERR_5T_SIGNED_AMENDMENT_INVALID",
            assertFailsWith<Layer0Error> {
                deskEngine.recordTruthConflict5T(
                    ent, "OPS", "MSA-TARGET-5T", "CP-TARGET-5T", "MANUAL_FORM", OriginTaint.INTERNAL_TRUSTED,
                    10_000_000L, 9_500_000L, "잘못된 계약 참조 테스트", TruthConflictDisposition.HONOR_AS_SIGNED_AMENDMENT,
                    "BAD_AMEND_REF", actors.opsLead, signedAmendmentActId = badAmendSign.t3ActId, nowUtc = t0.plusSeconds(42),
                )
            }.code,
        )
        // B13 + G2-M11(a) positive path: matching 5D signed amendment with co-located (contract, party, amended_amount_minor) succeeds!
        val goodAmendProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "commercial.v1", moduleId = "OPS-01",
                recordType = "ops.contract_amend", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "OPS", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("contract_id" to "MSA-TARGET-5T", "party_id" to "CP-TARGET-5T", "amended_amount_minor" to 9_500_000L),
                nowUtc = t0.plusSeconds(42),
            ),
        )
        val goodAmendSign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = goodAmendProp.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = goodAmendProp.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(ent, goodAmendProp.stagedProposalId!!, goodAmendProp.contentSha256!!, "cred_b12_cfo", kpCfo, ++cfoCnt),
                nowUtc = t0.plusSeconds(42),
            ),
        )
        val goodConflictId = deskEngine.recordTruthConflict5T(
            ent, "OPS", "MSA-TARGET-5T", "CP-TARGET-5T", "MANUAL_FORM", OriginTaint.INTERNAL_TRUSTED,
            10_000_000L, 9_500_000L, "정상 변경계약서 반영", TruthConflictDisposition.HONOR_AS_SIGNED_AMENDMENT,
            "VALID_AMEND_REF", actors.opsLead, signedAmendmentActId = goodAmendSign.t3ActId, nowUtc = t0.plusSeconds(42),
        )
        val conflictWysiwys = writerPool.connection.use { conn ->
            conn.prepareStatement(
                "SELECT signer_saw_text FROM t3.sealed_act WHERE entity_id = ? AND act_kind = 'SIGN:TRUTH_CONFLICT_5T' AND ? = ANY(committed_ids) ORDER BY t3_seq DESC LIMIT 1",
            ).use { ps ->
                ps.setString(1, ent.value); ps.setString(2, goodConflictId.toString()); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
        }
        assertTrue(conflictWysiwys.contains(goodAmendSign.t3ActId.toString()), "B13: Card 5T WYSIWYS must cryptographically bind signed_amendment_act_id")
        // Digest auth + fabricated candidate UUID rejection
        assertEquals(
            "ERR_DIGEST_UNAUTHORIZED",
            assertFailsWith<Layer0Error> {
                deskEngine.buildKstDigestBatch(ent, "SEAT_FIN_MGR", caller = actors.opsLead, nowUtc = t0.plusSeconds(43))
            }.code,
        )
        val sched = ActorRef(ActorKind.SYSTEM_SCHEDULER, "scheduler:cg4", null, null, null)
        assertEquals(
            "ERR_DIGEST_CANDIDATE_UNAUTHORIZED",
            assertFailsWith<Layer0Error> {
                deskEngine.buildKstDigestBatch(ent, "SEAT_FIN_MGR", caller = sched, nowUtc = t0.plusSeconds(44), unverifiedCandidateIds = listOf(UUID.randomUUID()))
            }.code,
        )
        // Ignored-cards auth + idempotent deduplication!
        assertEquals(
            "ERR_IGNORED_CARDS_UNAUTHORIZED",
            assertFailsWith<Layer0Error> {
                deskEngine.recordIgnoredCardsAggregate(ent, LocalDate.of(2026, 11, 15), "FN-01", UrgencyTier.ROUTINE, CardPattern.STANDARD, 3, caller = actors.staff, dedupKey = "k-unauth")
            }.code,
        )
        assertTrue(deskEngine.recordIgnoredCardsAggregate(ent, LocalDate.of(2026, 11, 15), "FN-01", UrgencyTier.ROUTINE, CardPattern.STANDARD, 3, caller = sched, dedupKey = "dedup-b13-1"))
        assertFalse(deskEngine.recordIgnoredCardsAggregate(ent, LocalDate.of(2026, 11, 15), "FN-01", UrgencyTier.ROUTINE, CardPattern.STANDARD, 3, caller = sched, dedupKey = "dedup-b13-1"))

        // B14: Missing DB replay certificates reject C3 graduation; Auto-Fallback SUCCEEDS while FROZEN AND on FILED_LOCKED period!
        val baseDate = LocalDate.of(2026, 11, 15)
        for (i in 0 until 200) {
            val settledOn = baseDate.minusDays(65L - (i.toLong() * 65L) / 200L)
            a04Engine.recordSettledOutcome(ent, "MF-01", "mf01.internal_wo_resequence", "DIV_${i % 12}", if (i % 5 == 0) 1_500_000L else 400_000L, settledOn)
        }
        a04Engine.recordBlindCheck(ent, "MF-01", "mf01.internal_wo_resequence", sampleSize = 15, defectCount = 0, trapSuiteSize = 50, trapSuitePassed = true, passed = true, checkedAtUtc = t0.plusSeconds(45), reviewerSeatId = "SEAT_CFO")
        // Missing DB replay certificates -> MUST fail ERR_A04_GRADUATION_BAR_UNMET even when booleans=true!
        assertEquals(
            "ERR_A04_GRADUATION_BAR_UNMET",
            assertFailsWith<Layer0Error> {
                a04Engine.graduateActionSpec(
                    A04GraduationRequest(ent, "MF-01", "mf01.internal_wo_resequence", "MND_CG4_MF01", actors.opsLead, actors.cfo, periodNov, r2dUndoReplayPassed = true, twelveMonthReplayPassed = true, nowUtc = t0.plusSeconds(50)),
                )
            }.code,
        )
        // Seed real DB certs + graduate, then BOTH freeze entity AND lock periodNov as FILED_LOCKED -> auto-fallback MUST STILL SUCCEED!
        a04Engine.recordReplayCertificate(ent, "MF-01", "mf01.internal_wo_resequence", "TWELVE_MONTH_REPLAY", CanonicalJson.sha256Tagged("12m-b14"), "MND_CG4_MF01", actors.cfo, t0.plusSeconds(51))
        a04Engine.recordReplayCertificate(ent, "MF-01", "mf01.internal_wo_resequence", "R2D_UNDO_REPLAY", CanonicalJson.sha256Tagged("r2d-b14"), "MND_CG4_MF01", actors.cfo, t0.plusSeconds(52))
        val gBase = A04GraduationRequest(ent, "MF-01", "mf01.internal_wo_resequence", "MND_CG4_MF01", actors.opsLead, actors.cfo, periodNov, r2dUndoReplayPassed = true, twelveMonthReplayPassed = true, nowUtc = t0.plusSeconds(53))
        val (_, gSha) = a04Engine.previewGraduationWysiwysDoc(gBase)
        assertNotNull(
            a04Engine.graduateActionSpec(
                gBase.copy(
                    cfoPasskeyAssertion = buildAssertion("cred_b12_cfo", kpCfo, gSha, ++cfoCnt),
                    ownerPasskeyAssertion = buildAssertion("cred_b12_ops", kpOps, gSha, ++opsCnt),
                ),
            ),
        )
        // Now FREEZE entity AND lock ALL remaining periods to FILED_LOCKED!
        authService.freezeEntityApplication(ent, "B14_LOCKDOWN", actors.cfo, nowUtc = t0.plusSeconds(54))
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            for (m in 1..12) {
                val p = String.format("2026-%02d", m)
                conn.prepareStatement(
                    "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?, ?, 'STATUTORY', ?, ?::date, (?::date + interval '1 month - 1 day')::date, 'FILED_LOCKED', 999999) ON CONFLICT DO NOTHING",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, p)
                    ps.setString(4, "$p-01"); ps.setString(5, "$p-01"); ps.executeUpdate()
                }
            }
            conn.commit()
        }
        val fbWhileFrozenAndClosed = a04Engine.evaluateAndEnforceAutoFallback(
            ent, "MF-01", "mf01.internal_wo_resequence", periodNov, unreplayedUpgradeDetected = true, nowUtc = t0.plusSeconds(60),
        )
        assertTrue(fbWhileFrozenAndClosed.triggered, "B14: Safety auto-fallback MUST execute and demote while entity is FROZEN and periods are FILED_LOCKED")
        assertTrue(fbWhileFrozenAndClosed.suspendedMandateCount >= 1, "B14: Blanket mandate must be suspended even when frozen & closed")
    }

    // =========================================================================
    // Test 7: PR30-B02..B08, M01, M02, M05, M06 (Live PG 18.7 Regression Proofs)
    // =========================================================================

    @Test
    fun test07_pr30_b02_to_b08_m01_m02_m05_m06_livePg18RegressionProofs() {
        val ent = EntityId("ENT_PR30_P7")
        val actors = seedTenant(ent, "p7")
        val kpCfo = genP256()
        val kpCeo = genP256()
        val kpDir = genP256()
        val kpDir2 = genP256()
        val kpFin = genP256()
        var cfoCnt = 0L
        var ceoCnt = 0L
        var dirCnt = 0L
        val t0 = Instant.parse("2026-11-15T01:00:00Z")

        enrollSelf(ent, "cred_p7_cfo", actors.cfo, kpCfo, t0)
        enrollSelf(ent, "cred_p7_ceo", actors.ceo, kpCeo, t0.plusSeconds(1))
        enrollSelf(ent, "cred_p7_dir", actors.dir, kpDir, t0.plusSeconds(2))
        enrollSelf(ent, "cred_p7_fin", actors.finMgr, kpFin, t0.plusSeconds(3))

        // Seed extra board directors (including lowercase 'board_director' for PR30-B08) + CFO-sponsored Agent (PR30-B02)
        val dir2 = ActorRef(ActorKind.HUMAN, "human:dir2_p7", "SEAT_DIR_2", "pers_dir2_p7", "pkey_dir2_p7", hw2faVerified = true)
        val agentCfo = ActorRef(ActorKind.AGENT, "agent:cfo_p7", seatId = null, agentId = "AGENT_CFO_B02", sponsorSeatId = "SEAT_CFO")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            // Temporally close & supersede SEAT_CFO, SEAT_CEO, SEAT_DIR_IND with uppercase BOARD_DIRECTOR, and add SEAT_DIR_2 with lowercase 'board_director'!
            for ((sid, code, comps, tags) in listOf(
                listOf("SEAT_CFO", "CFO", arrayOf("FINANCE", "OPS", "GOV", "PLANT_QA"), arrayOf("CFO", "BOARD_DIRECTOR")),
                listOf("SEAT_CEO", "CEO", arrayOf("FINANCE", "OPS", "GOV"), arrayOf("BOARD_DIRECTOR")),
                listOf("SEAT_DIR_IND", "DIR_IND", arrayOf("GOV"), arrayOf("BOARD_DIRECTOR")),
            )) {
                conn.prepareStatement("UPDATE public.t1_org_seat SET valid_to_seq = 1 WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL").use { ps ->
                    ps.setString(1, ent.value); ps.setString(2, sid as String); ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',?,?,'ACTIVE',1)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, sid as String); ps.setString(3, ent.value)
                    ps.setString(4, code as String); ps.setArray(5, conn.createArrayOf("text", comps as Array<*>))
                    ps.setArray(6, conn.createArrayOf("text", tags as Array<*>)); ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,'SEAT_DIR_2',?,'DIR_2','INDIVIDUAL_SEAT',ARRAY['GOV'],ARRAY['board_director'],'ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, dir2.personTokenId!!)
                ps.setString(4, dir2.principalKeyId!!); ps.setString(5, "hw_dir2_p7"); ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY',?,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, "hold_${ent.value}_SEAT_DIR_2"); ps.setString(3, ent.value)
                ps.setString(4, "SEAT_DIR_2"); ps.setString(5, dir2.personTokenId!!); ps.setString(6, dir2.principalKeyId!!)
                ps.setTimestamp(7, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z"))); ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_agent_identity (row_id, entity_id, agent_id, module_id, sponsor_seat_id, max_auto_commit, status, valid_from_seq) VALUES (?,?,?,'FN-01','SEAT_CFO',FALSE,'ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, agentCfo.agentId!!); ps.executeUpdate() }
            // Authority matrix entries for USD and KRW tests
            for ((sid, pack, pair) in listOf(
                Triple("SEAT_CFO", "vendor.finance.v1", "fin.ap_voucher" to 500_000_000L),
                Triple("SEAT_FIN_MGR", "vendor.finance.v1", "fin.ap_voucher" to 500_000_000L),
            )) {
                conn.prepareStatement(
                    "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,?,?,?,?,?,'USD',2,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, sid); ps.setString(4, pack)
                    ps.setString(5, pair.first); ps.setLong(6, pair.second); ps.setLong(7, pair.second * 3L); ps.executeUpdate()
                }
            }
            conn.commit()
        }
        enrollSelf(ent, "cred_p7_dir2", dir2, kpDir2, t0.plusSeconds(4))

        // Seed data for ALL 5 M4 views + PR30-M01 (Long.MIN_VALUE reversal) + PR30-M05 (COUNT(DISTINCT event_id))
        deskEngine.configureEntityCoaClassification(ent, "4100_REV", CoaAccountClass.REVENUE, actors.cfo, nowUtc = t0.plusSeconds(5))
        deskEngine.configureEntityCoaClassification(ent, "1010_CASH", CoaAccountClass.CASH, actors.cfo, nowUtc = t0.plusSeconds(6))
        val revSub = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.finMgr, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.rev_b02", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", payload = mapOf("m4" to "rev"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "1010_CASH", amount = MinorAmount(5_000_000L), functionalAmount = 5_000_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "4100_REV", amount = MinorAmount(-5_000_000L), functionalAmount = -5_000_000L),
                ),
                nowUtc = t0.plusSeconds(7),
            ),
        )
        val pendingProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 1_500_000L,
                payload = mapOf("counterparty_id" to "CP_M4_PEND"), nowUtc = t0.plusSeconds(8),
            ),
        )
        val minValEventId = UUID.randomUUID()
        val multiTagEventId = UUID.randomUUID()
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            // PR30-M01: REVERSAL with Long.MIN_VALUE must NOT overflow ABS(...)::BIGINT!
            conn.prepareStatement(
                "INSERT INTO approval_desk.object_intervention_log (log_id, entity_id, module_id, record_type, event_id, attributed_period, intervention_tag, won_delta_minor, currency_code, authority_act_id, recorded_at_utc) VALUES (?,?,?,?,?,?,'REVERSAL',?,'KRW',?,?)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, "FN-01")
                ps.setString(4, "fin.minval_rev_m01"); ps.setObject(5, minValEventId); ps.setString(6, periodNov.value)
                ps.setLong(7, Long.MIN_VALUE); ps.setObject(8, revSub.t3ActId); ps.setTimestamp(9, Timestamp.from(t0.plusSeconds(9))); ps.executeUpdate()
            }
            // PR30-M05: Two rows for the SAME event_id -> COUNT(DISTINCT event_id) denominator MUST equal 1, not 2!
            for (tag in listOf("HUMAN_EDITED_DRAFT", "REVERSAL")) {
                conn.prepareStatement(
                    "INSERT INTO approval_desk.object_intervention_log (log_id, entity_id, module_id, record_type, event_id, attributed_period, intervention_tag, won_delta_minor, currency_code, authority_act_id, recorded_at_utc) VALUES (?,?,?,?,?,?,?,?,'KRW',?,?)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, "FN-01")
                    ps.setString(4, "fin.dedup_m05"); ps.setObject(5, multiTagEventId); ps.setString(6, periodNov.value)
                    ps.setString(7, tag); ps.setLong(8, 100_000L); ps.setObject(9, revSub.t3ActId); ps.setTimestamp(10, Timestamp.from(t0.plusSeconds(9))); ps.executeUpdate()
                }
            }
            conn.commit()
        }
        // Open a real Art. 398 resolution (also tests PR30-B08!)
        deskEngine.registerRelatedParty(ent, "CP_398_P7", "SEAT_CFO", actors.cfo.personTokenId!!, actors.cfo.principalKeyId!!, "CONTROLLED_CORP", caller = actors.ceo, nowUtc = t0.plusSeconds(10))
        val prop398 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                exposureMinor = 2_000_000L, payload = mapOf("counterparty_id" to "CP_398_P7"), nowUtc = t0.plusSeconds(11),
            ),
        )
        // PR30-B08: Lowercase 'board_director' is counted (total=4) -> passing 3 MUST fail ERR_COMM398_INVALID_BOARD_SIZE!
        assertEquals(
            "ERR_COMM398_INVALID_BOARD_SIZE",
            assertFailsWith<Layer0Error> {
                deskEngine.openComm398BoardResolution(ent, prop398.stagedProposalId!!, "CP_398_P7", 2_000_000L, totalBoardDirectors = 3)
            }.code,
        )
        // PR30-B08: Mismatched counterparty not on staged proposal MUST fail ERR_COMM398_COUNTERPARTY_MISMATCH!
        assertEquals(
            "ERR_COMM398_COUNTERPARTY_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.openComm398BoardResolution(ent, prop398.stagedProposalId!!, "CP_OTHER_UNSTAGED", 2_000_000L, totalBoardDirectors = 4)
            }.code,
        )
        val res398Id = deskEngine.openComm398BoardResolution(ent, prop398.stagedProposalId!!, "CP_398_P7", 2_000_000L, totalBoardDirectors = 4)

        // PR30-B02 + PR30-M02: CFO-sponsored ActorKind.AGENT (seatId=null, agentId='AGENT_CFO_B02') reads ALL 5 M4 views!
        val staffAiSession = StaffAiSessionContext(
            sessionId = "sess_b02_agent_cfo",
            entityId = ent,
            mode = StaffAiMode.READ_ONLY_QUERY,
            pinnedEntityIds = setOf(ent),
            workUnitIds = setOf("WU_M4_B02"),
            allowedCompartments = setOf("FINANCE", "OPS", "GOV"),
            isCfoCrossDepartmentRead = true,
        )
        val snap = m4Scoreboard.queryAllForStaffAiSession(staffAiSession, agentCfo, targetEntityId = ent, nowUtc = Instant.now())
        assertTrue(snap.marginCashTimeline.isNotEmpty(), "PR30-B02: CFO-sponsored Agent must see View 1 rows")
        assertTrue(snap.pendingPumeuiQueue.isNotEmpty(), "PR30-B02: CFO-sponsored Agent must see View 2 rows")
        assertTrue(snap.objectReversalEditRates.isNotEmpty(), "PR30-B02: CFO-sponsored Agent must see View 3 rows")
        assertTrue(snap.comm398PendingQueue.any { it.resolutionId == res398Id }, "PR30-B02: CFO-sponsored Agent must see View 4 rows")
        assertTrue(snap.a04ModuleRungStatus.isNotEmpty(), "PR30-B02: CFO-sponsored Agent must see View 5 rows")
        // PR30-M01: View 3 Long.MIN_VALUE reversal returns cleanly with Long.MAX_VALUE clamp (0 SQL 22003 overflow!)
        val minValRow = snap.objectReversalEditRates.first { it.recordType == "fin.minval_rev_m01" }
        assertEquals(Long.MAX_VALUE, minValRow.totalReversedWonMinor, "PR30-M01: ABS(Long.MIN_VALUE) must not throw 22003 and clamps to Long.MAX_VALUE")
        // PR30-M05: View 3 denominator uses COUNT(DISTINCT event_id) == 1 (10000 bps = 100%, never diluted to 5000 bps!)
        val dedupRow = snap.objectReversalEditRates.first { it.recordType == "fin.dedup_m05" }
        assertEquals(1, dedupRow.totalObjects, "PR30-M05: View 3 total_objects must use COUNT(DISTINCT event_id)")
        assertEquals(10_000L, dedupRow.reversalRateBps)

        // PR30-M05: Composite FK on board_398_vote blocks cross-tenant/orphan votes; resolution_id update blocked; alert_status ACKNOWLEDGED blocked!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, EntityId("ENT_OTHER_TENANT"))
            val fkErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    "INSERT INTO approval_desk.board_398_vote (vote_id, entity_id, resolution_id, voter_seat_id, voter_person_token_id, voter_principal_key_id, credential_id, wysiwys_sha256, sealed_vote_ref, voted_at_utc) VALUES (?,?,?,?,?,?,?,?,?,?)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, "ENT_OTHER_TENANT"); ps.setObject(3, res398Id)
                    ps.setString(4, "SEAT_CEO"); ps.setString(5, "pers_x"); ps.setString(6, "pkey_x")
                    ps.setString(7, "cred_x"); ps.setString(8, CanonicalJson.sha256Tagged("v"))
                    ps.setObject(9, UUID.randomUUID()); ps.setTimestamp(10, Timestamp.from(t0)); ps.executeUpdate()
                }
            }
            assertEquals("23503", fkErr.sqlState, "PR30-M05: Cross-tenant board_398_vote must violate composite FK fk_board398_vote_resolution_tenant")
            conn.rollback()

            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val immErr = assertFailsWith<SQLException> {
                conn.prepareStatement("UPDATE approval_desk.board_398_resolution SET resolution_id = ? WHERE entity_id = ? AND resolution_id = ?").use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setObject(3, res398Id); ps.executeUpdate()
                }
            }
            assertTrue(immErr.message?.contains("ERR_BOARD_398_HEADER_IMMUTABLE") == true, "PR30-M05: resolution_id update must be blocked (got ${immErr.message})")
            conn.rollback()
        }

        // PR30-B08 live roster re-check at vote time: adding a 5th active 'board_director' increases required 2/3 votes from 3 to 4!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,'SEAT_DIR_3',?,'DIR_3','INDIVIDUAL_SEAT',ARRAY['GOV'],ARRAY['board_director'],'ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.commit()
        }
        // G3-M09: Signing vote with stale denominator (4) after live roster grew to 5 MUST fail ERR_WYSIWYS_MISMATCH!
        val staleV398Sha = CanonicalJson.sha256Tagged(
            ApprovalDeskEngine.buildComm398VoteWysiwysDoc(ent, res398Id, prop398.stagedProposalId!!, prop398.contentSha256!!, "CP_398_P7", 2_000_000L, "KRW", 4),
        )
        assertEquals(
            "ERR_WYSIWYS_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.castComm398BoardVote(ent, res398Id, actors.ceo, buildAssertion("cred_p7_ceo", kpCeo, staleV398Sha, ++ceoCnt), nowUtc = t0.plusSeconds(11))
            }.code,
            "G3-M09: Art. 398 vote WYSIWYS must bind live board director count (5, not stale 4)",
        )
        val v398Doc = ApprovalDeskEngine.buildComm398VoteWysiwysDoc(ent, res398Id, prop398.stagedProposalId!!, prop398.contentSha256!!, "CP_398_P7", 2_000_000L, "KRW", 5)
        val v398Sha = CanonicalJson.sha256Tagged(v398Doc)
        val vote1 = deskEngine.castComm398BoardVote(ent, res398Id, actors.ceo, buildAssertion("cred_p7_ceo", kpCeo, v398Sha, ++ceoCnt), nowUtc = t0.plusSeconds(12))
        assertEquals(5, vote1.totalBoardDirectors, "PR30-B08: Live board roster growth (4 -> 5) must be re-checked at vote time")
        assertFalse(vote1.quorumMet)
        val vote2 = deskEngine.castComm398BoardVote(ent, res398Id, actors.dir, buildAssertion("cred_p7_dir", kpDir, v398Sha, ++dirCnt), nowUtc = t0.plusSeconds(13))
        assertFalse(vote2.quorumMet)
        val vote3 = deskEngine.castComm398BoardVote(ent, res398Id, dir2, buildAssertion("cred_p7_dir2", kpDir2, v398Sha, 1L), nowUtc = t0.plusSeconds(14))
        assertFalse(vote3.quorumMet, "PR30-B08: 3/5 votes must NOT satisfy 2/3 quorum (ceil(10/3)=4)")

        // PR30-B03: Lane 5B rejects sys.* record types AND mismatched currency legs (100 USD header concealing ₩50M KRW legs)!
        val unlockCertSha = CanonicalJson.sha256Tagged("cert_p7_b03")
        a04Engine.recordReplayCertificate(ent, "OPS-01", "ops.internal_tag", "R2D_UNDO_REPLAY", unlockCertSha, certifier = actors.cfo, nowUtc = t0.plusSeconds(14))
        val unlockProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "sys.core", moduleId = "OPS-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "GOV", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("module_id" to "OPS-01", "rollout_week" to 6, "replay_certificate_sha256" to unlockCertSha.removePrefix("sha256:")), nowUtc = t0.plusSeconds(15),
            ),
        )
        val unlockSign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = unlockProp.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = unlockProp.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.AUTHORITY_CAP_POLICY,
                passkeyAssertion = buildCard1Assertion(ent, unlockProp.stagedProposalId!!, unlockProp.contentSha256!!, "cred_p7_cfo", kpCfo, ++cfoCnt),
                nowUtc = t0.plusSeconds(16),
            ),
        )
        deskEngine.configureLane5bRolloutGate(ent, "OPS-01", rolloutWeek = 6, exactUndoReplayPassed = true, replayCertificateSha256 = unlockCertSha, cfoUnlockActId = unlockSign.t3ActId, enableLane5b = true, nowUtc = t0.plusSeconds(17))
        assertEquals(
            "ERR_LANE5B_SYSTEM_RECORD_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    entityId = ent, actor = actors.opsLead,
                    actionSpec = ActionSpecMeta("sys.core", "OPS-01", "sys.policy_epoch", "sys.policy_epoch", WorkflowCategory.NON_STATUTORY_TEAM_OPS, isReversibleInternal = true, isBinding = false),
                    attributedPeriod = periodNov, amount = MinorAmount(100L), nowUtc = t0.plusSeconds(18),
                )
            }.code,
        )
        assertEquals(
            "ERR_LANE5B_CURRENCY_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    entityId = ent, actor = actors.opsLead,
                    actionSpec = ActionSpecMeta("commercial.v1", "OPS-01", "mro_contract_calloff", "mro_contract_calloff", WorkflowCategory.NON_STATUTORY_TEAM_OPS, isReversibleInternal = true, isBinding = false),
                    attributedPeriod = periodNov, amount = MinorAmount(100L, "USD", 2), functionalKrwAmount = 140_000L,
                    legs = listOf(
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_MRO", amount = MinorAmount(50_000_000L, "KRW", 0), functionalAmount = 50_000_000L),
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "2100_AP", amount = MinorAmount(-50_000_000L, "KRW", 0), functionalAmount = -50_000_000L),
                    ),
                    nowUtc = t0.plusSeconds(19),
                )
            }.code,
        )

        // PR30-B04: $50,000 USD (5,000,000 cents -> ₩70M KRW functional) CANNOT slip past ₩10M KRW splitting cap on Card 1, Card 4, or Plan Child!
        deskEngine.configureEntitySplittingCapPolicy(ent, 10_000_000L, 30_000_000L, caller = actors.cfo, counterpartyId = "CP_FX_B04", contractId = "__ANY__", nowUtc = t0.plusSeconds(20))
        val usdLegs = listOf(
            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5200_FX_EXP", amount = MinorAmount(5_000_000L, "USD", 2), functionalAmount = 70_000_000L),
            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-5_000_000L, "USD", 2), functionalAmount = -70_000_000L),
        )
        val usdNoFxProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 5_000_000L, currencyCode = "USD",
                payload = mapOf("counterparty_id" to "CP_FX_B04"), nowUtc = t0.plusSeconds(21),
            ),
        )
        assertEquals(
            "ERR_FUNCTIONAL_KRW_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = usdNoFxProp.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = usdNoFxProp.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = t0.plusSeconds(22),
                    ),
                )
            }.code,
        )
        val usdCard1Prop = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 5_000_000L, currencyCode = "USD",
                payload = mapOf("counterparty_id" to "CP_FX_B04"), legs = usdLegs, nowUtc = t0.plusSeconds(23),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = usdCard1Prop.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = usdCard1Prop.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = t0.plusSeconds(24),
                    ),
                )
            }.code,
        )
        // Card 4 USD functional KRW splitting enforcement (staged with preflighted options per G3-M08)
        val usdCard4Prop = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 5_000_000L, currencyCode = "USD",
                payload = mapOf(
                    "counterparty_id" to "CP_FX_B04",
                    "options" to listOf(
                        mapOf(
                            "option_code" to "OPT_USD",
                            "won_impact_minor" to 5_000_000L,
                            "preflight_bundle_sha256" to "sha256:usd1",
                            "payload" to mapOf("counterparty_id" to "CP_FX_B04"),
                            "legs" to listOf(
                                mapOf("compartment_id" to "FINANCE", "account_or_bin_id" to "5200_FX_EXP", "txn_amount" to 5_000_000L, "unit_code" to "USD", "unit_scale" to 2, "functional_currency" to "KRW", "functional_amount" to 70_000_000L),
                                mapOf("compartment_id" to "FINANCE", "account_or_bin_id" to "2100_AP", "txn_amount" to -5_000_000L, "unit_code" to "USD", "unit_scale" to 2, "functional_currency" to "KRW", "functional_amount" to -70_000_000L),
                            ),
                        ),
                        mapOf(
                            "option_code" to "OPT_ALT",
                            "won_impact_minor" to 1_000_000L,
                            "preflight_bundle_sha256" to "sha256:usd2",
                            "payload" to mapOf("counterparty_id" to "CP_FX_B04"),
                        ),
                    ),
                ),
                nowUtc = t0.plusSeconds(24).plusMillis(500),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signOptionsFirstCard(
                    OptionsFirstSignRequest(
                        entityId = ent, proposalId = usdCard4Prop.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = usdCard4Prop.contentSha256!!, attributedPeriod = periodNov,
                        moduleId = "FN-01", packId = "vendor.finance.v1", recordType = "fin.ap_voucher", compartmentId = "FINANCE",
                        options = listOf(
                            OptionCandidate("OPT_USD", "USD 옵션", 5_000_000L, 0, 5, "REVERSIBLE", "FX", "sha256:usd1", legs = usdLegs, payload = mapOf("counterparty_id" to "CP_FX_B04")),
                            OptionCandidate("OPT_ALT", "대안", 1_000_000L, 0, 5, "REVERSIBLE", "low", "sha256:usd2", payload = mapOf("counterparty_id" to "CP_FX_B04")),
                        ),
                        chosenOptionCode = "OPT_USD", outcomeWatch = OutcomeWatchSpec("FX_WATCH", listOf("CP_FX_B04"), 30),
                        rationaleCode = "FX_SPLIT_TEST", nowUtc = t0.plusSeconds(25),
                    ),
                )
            }.code,
        )
        // Plan Child USD currency binding + functional KRW splitting enforcement
        val (usdPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.staff, moduleId = "FN-01", planTier = PlanTier.TIER_B_DEPT_FRAMING,
                planTitleKo = "USD 플랜 통화 바인딩 테스트", aggregateCap = MinorAmount(10_000_000L, "USD", 2),
                validFromUtc = t0, validToUtc = t0.plusSeconds(86_400L),
                allowedSteps = listOf(PlanAllowedStep("vendor.finance.v1", "fin.ap_voucher", null, listOf("CP_FX_B04"), 6_000_000L, 50)),
                interruptTriggers = listOf("FX_SPIKE"), attributedPeriod = periodNov, compartmentId = "FINANCE", nowUtc = t0.plusSeconds(26),
            ),
        )
        // PR30-M06: Approving Tier-B 5C plan with spoofed actor.hw2faVerified=true and passkeyAssertion=null seals hw2fa_verified=false!
        deskEngine.approvePlanFirstCard(ent, usdPlanId, actors.finMgr.copy(hw2faVerified = true), periodNov, passkeyAssertion = null, nowUtc = t0.plusSeconds(27))
        val planActHw2fa = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT (actor_ref_json->>'hw2fa_verified')::boolean FROM t3.sealed_act WHERE entity_id = ? AND act_kind = 'SIGN:PLAN_FIRST' ORDER BY t3_seq DESC LIMIT 1").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getBoolean(1) }
            }
        }
        assertFalse(planActHw2fa, "PR30-M06: Optional-2FA Plan-First commit without passkeyAssertion must seal hw2fa_verified=false")
        assertEquals(
            "ERR_PLAN_CURRENCY_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = usdPlanId, actor = actors.finMgr, requestedLane = ApprovalLane.STAGE_5C_DEPT,
                    partyId = "CP_FX_B04", amountMinor = 5_000_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov, compartmentId = "FINANCE",
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5200_FX_EXP", amount = MinorAmount(5_000_000L, "KRW", 0), functionalAmount = 5_000_000L),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-5_000_000L, "KRW", 0), functionalAmount = -5_000_000L),
                    ),
                    nowUtc = t0.plusSeconds(28),
                )
            }.code,
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = usdPlanId, actor = actors.finMgr, requestedLane = ApprovalLane.STAGE_5C_DEPT,
                    partyId = "CP_FX_B04", amountMinor = 5_000_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov, compartmentId = "FINANCE",
                    legs = usdLegs, nowUtc = t0.plusSeconds(29),
                )
            }.code,
        )

        // PR30-M06 also on Card 1 optional-2FA 5C commit!
        deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = pendingProp.stagedProposalId!!, actor = actors.finMgr.copy(hw2faVerified = true),
                expectedContentSha256 = pendingProp.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, passkeyAssertion = null, nowUtc = t0.plusSeconds(30),
            ),
        )
        val card1Hw2fa = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT (actor_ref_json->>'hw2fa_verified')::boolean FROM t3.sealed_act WHERE entity_id = ? AND staged_proposal_id = ? ORDER BY t3_seq DESC LIMIT 1").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, pendingProp.stagedProposalId!!); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getBoolean(1) }
            }
        }
        assertFalse(card1Hw2fa, "PR30-M06: Optional-2FA Card 1 commit without passkeyAssertion must seal hw2fa_verified=false")

        // PR30-B06: approvePlanFirstCard rejects REJECTED / HELD_BY_UNWIND staged proposals!
        val (rejPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.staff, moduleId = "FN-01", planTier = PlanTier.TIER_B_DEPT_FRAMING,
                planTitleKo = "반려된 제안 활성화 차단 테스트", aggregateCap = MinorAmount(2_000_000L),
                validFromUtc = t0, validToUtc = t0.plusSeconds(86_400L),
                allowedSteps = listOf(PlanAllowedStep("vendor.finance.v1", "fin.ap_voucher", null, listOf("CP_B06"), 1_000_000L, 10)),
                interruptTriggers = listOf("STOP"), attributedPeriod = periodNov, compartmentId = "FINANCE", nowUtc = t0.plusSeconds(31),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val spId = conn.prepareStatement("SELECT staged_proposal_id FROM approval_desk.execution_plan WHERE entity_id = ? AND plan_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, rejPlanId); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getObject(1) as UUID }
            }
            conn.prepareStatement("UPDATE public.staged_proposal SET status = 'REJECTED' WHERE proposal_id = ?").use { ps ->
                ps.setObject(1, spId); ps.executeUpdate()
            }
            conn.commit()
        }
        assertEquals(
            "ERR_PROPOSAL_NOT_PENDING",
            assertFailsWith<Layer0Error> {
                deskEngine.approvePlanFirstCard(ent, rejPlanId, actors.finMgr, periodNov, nowUtc = t0.plusSeconds(32))
            }.code,
        )

        // PR30-B07: Card 5T rejects blank contractId/partyId AND rejects substring match ('MSA-1' vs 'MSA-100')!
        val amend100Prop = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "commercial.v1", moduleId = "OPS-01",
                recordType = "ops.contract_amend", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "OPS", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("contract_id" to "MSA-100", "party_id" to "CP-100"), nowUtc = t0.plusSeconds(33),
            ),
        )
        val amend100Sign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = amend100Prop.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = amend100Prop.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(ent, amend100Prop.stagedProposalId!!, amend100Prop.contentSha256!!, "cred_p7_cfo", kpCfo, ++cfoCnt),
                nowUtc = t0.plusSeconds(34),
            ),
        )
        assertEquals(
            "ERR_5T_INVALID_SCOPE",
            assertFailsWith<Layer0Error> {
                deskEngine.recordTruthConflict5T(
                    ent, "OPS", "   ", "CP-100", "MANUAL_FORM", OriginTaint.INTERNAL_TRUSTED,
                    1_000_000L, 900_000L, "공백 계약 차단", TruthConflictDisposition.HONOR_AS_SIGNED_AMENDMENT,
                    "BLANK_CHECK", actors.opsLead, signedAmendmentActId = amend100Sign.t3ActId, nowUtc = t0.plusSeconds(35),
                )
            }.code,
        )
        assertEquals(
            "ERR_5T_SIGNED_AMENDMENT_INVALID",
            assertFailsWith<Layer0Error> {
                deskEngine.recordTruthConflict5T(
                    ent, "OPS", "MSA-1", "CP-100", "MANUAL_FORM", OriginTaint.INTERNAL_TRUSTED,
                    1_000_000L, 900_000L, "부분 문자열 매칭 차단", TruthConflictDisposition.HONOR_AS_SIGNED_AMENDMENT,
                    "PREFIX_BYPASS", actors.opsLead, signedAmendmentActId = amend100Sign.t3ActId, nowUtc = t0.plusSeconds(36),
                )
            }.code,
        )

        // PR30-B05: Card 5U earliestOccurredOn across ALL impacted VAT-bearing events + FILED_LOCKED VAT requires CFO 5D unconditionally!
        val novRootEv = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.finMgr, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.order_header", occurredOn = LocalDate.of(2026, 11, 5), attributedPeriod = periodNov,
                compartmentId = "FINANCE", payload = mapOf("tag" to "B05_ROOT"), nowUtc = t0.plusSeconds(37),
            ),
        )
        writeGate.withEntityChainTx(ent, requestedNowUtc = t0.plusSeconds(38)) { tx ->
            tx.commitEventWithAct(
                actKind = "COMMIT:fin.child_vat", outcome = "COMMITTED", uiLaneLabel = "DIRECT", authorityBasis = "DIRECT_COMMIT",
                actor = actors.finMgr, occurredOn = LocalDate.of(2026, 10, 5), attributedPeriod = periodOct, bookId = "STATUTORY",
                packId = "vendor.finance.v1", recordType = "fin.child_vat", recordId = UUID.randomUUID(),
                status = "POSTED", compartmentId = "FINANCE", parentEventId = novRootEv.eventId!!,
                causalRootEventId = novRootEv.eventId!!, causalHopDepth = 1,
                payloadJson = CanonicalJson.serialize(mapOf("vat" to true)),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "1080_AR", amount = MinorAmount(1_100_000L), functionalAmount = 1_100_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "4100_REV", amount = MinorAmount(-1_000_000L), functionalAmount = -1_000_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2550_VAT_OUTPUT", amount = MinorAmount(-100_000L), functionalAmount = -100_000L),
                ),
            )
        }
        // Even though root occurred 2026-11-05 (10th of next month = Dec 10), child VAT event occurred 2026-10-05 (10th = Nov 10) -> Nov 15 unwind blocked for non-CFO!
        assertEquals(
            "ERR_ETAX_BACKDATE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.executeR2dUnwind(
                    R2dUnwindRequest(
                        entityId = ent, rootEventId = novRootEv.eventId!!, actor = actors.finMgr,
                        reasonCode = "B05_EARLIEST_CHILD_VAT", vatAmendmentGround = VatAmendmentGround.ART70_5_MATERIAL_ERROR,
                        nowUtc = t0.plusSeconds(39),
                    ),
                )
            }.code,
        )
        // Mark periodOct FILED_LOCKED -> EVEN with ART70_1_GOODS_RETURN (non-error ground), CFO 5D WebAuthn is REQUIRED unconditionally!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?,?,'STATUTORY','2026-10','2026-10-01'::date,'2026-10-31'::date,'FILED_LOCKED',99999) ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.commit()
        }
        assertEquals(
            "ERR_ETAX_BACKDATE_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.executeR2dUnwind(
                    R2dUnwindRequest(
                        entityId = ent, rootEventId = novRootEv.eventId!!, actor = actors.cfo,
                        reasonCode = "B05_FILED_LOCKED_NO_PASSKEY", vatAmendmentGround = VatAmendmentGround.ART70_1_GOODS_RETURN,
                        passkeyAssertion = null, nowUtc = t0.plusSeconds(40),
                    ),
                )
            }.code,
        )
        val b05ReqBase = R2dUnwindRequest(
            entityId = ent, rootEventId = novRootEv.eventId!!, actor = actors.cfo,
            reasonCode = "B05_FILED_LOCKED_CFO_5D", vatAmendmentGround = VatAmendmentGround.ART70_1_GOODS_RETURN,
            nowUtc = t0.plusSeconds(41),
        )
        val (_, b05Sha) = deskEngine.previewR2dUnwindWysiwysDoc(b05ReqBase)
        val b05Res = deskEngine.executeR2dUnwind(b05ReqBase.copy(passkeyAssertion = buildAssertion("cred_p7_cfo", kpCfo, b05Sha, ++cfoCnt)))
        assertTrue(b05Res.etaxBackdateBlocked && b05Res.requiresTaxAccountantPacket, "PR30-B05: FILED_LOCKED VAT unwind must flag tax accountant packet and execute via CFO 5D WebAuthn")
        // PR30-M05: With a valid real unwind_ref, r2d_bank_recall_alert CHECK constraint strictly rejects 'ACKNOWLEDGED' (SQLSTATE 23514)!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val alertErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    "INSERT INTO approval_desk.r2d_bank_recall_alert (alert_id, entity_id, unwind_ref, root_ref, dispatched_refs, urgency_tier, alert_status, created_at_utc) VALUES (?,?,?,?,ARRAY[]::UUID[],'STATUTORY_DEADLINE','ACKNOWLEDGED',?)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setObject(3, b05Res.unwindId)
                    ps.setObject(4, novRootEv.eventId!!); ps.setTimestamp(5, Timestamp.from(t0)); ps.executeUpdate()
                }
            }
            assertEquals("23514", alertErr.sqlState, "PR30-M05: r2d_bank_recall_alert must reject ACKNOWLEDGED status via CHECK constraint")
            conn.rollback()
        }
    }

    // =========================================================================
    // Test 8: PR30-B09..B12, M03, M04, M07 & m01 (Live PG 18.7 Regression Proofs)
    // =========================================================================

    @Test
    fun test08_pr30_b09_to_b12_m03_m04_m07_m01minor_livePg18RegressionProofs() {
        val ent = EntityId("ENT_PR30_P8")
        val actors = seedTenant(ent, "p8")
        val kpCfo = genP256()
        val kpCeo = genP256()
        val kpDir = genP256()
        val kpIdp = genP256()
        val kpFinNew = genP256()
        var cfoCnt = 0L
        var ceoCnt = 0L
        var dirCnt = 0L
        val t0 = Instant.now().minusSeconds(120)

        enrollSelf(ent, "cred_p8_cfo", actors.cfo, kpCfo, t0)
        enrollSelf(ent, "cred_p8_ceo", actors.ceo, kpCeo, t0.plusSeconds(1))
        val kpOps = genP256()
        var opsCnt = 0L
        enrollSelf(ent, "cred_p8_dir", actors.dir, kpDir, t0.plusSeconds(2))
        enrollSelf(ent, "cred_p8_ops", actors.opsLead, kpOps, t0.plusSeconds(3))

        // PR30-B12: Mixed wildcard & blank entries in assertNonEmptyAuthzFilter MUST throw ERR_AUTHZ_EMPTY_FILTER!
        assertEquals(
            "ERR_AUTHZ_EMPTY_FILTER",
            assertFailsWith<Layer0Error> {
                StaffAiAndSplittingGuard.assertNonEmptyAuthzFilter(setOf("FINANCE", "*"), emptyMap())
            }.code,
        )
        assertEquals(
            "ERR_AUTHZ_EMPTY_FILTER",
            assertFailsWith<Layer0Error> {
                StaffAiAndSplittingGuard.assertNonEmptyAuthzFilter(setOf("FINANCE", "   "), emptyMap())
            }.code,
        )

        // PR30-B09: Deny-all approved_item_ids=ARRAY[]::TEXT[] blocks child plan; JSON {"contract_id": null} -> __NO_CONTRACT__!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_DENY_ALL_B09',?,'commercial.v1','OPS-01','mro_contract_calloff','OUTFLOW',
                        ARRAY['CP_MRO'],ARRAY[]::TEXT[],2000000,30000000,'KRW',0,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(Instant.parse("2027-01-01T00:00:00Z"))); ps.executeUpdate()
            }
            // Also seed closed secondary book 'TAX_CLOSED' for periodNov (PR30-B10)
            conn.prepareStatement(
                "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?,?,'TAX_CLOSED','2026-11','2026-11-01'::date,'2026-11-30'::date,'FILED_LOCKED',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.commit()
        }
        assertEquals(
            "ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
            assertFailsWith<Layer0Error> {
                deskEngine.stagePlanFirstCard(
                    PlanFirstRequest(
                        entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01", planTier = PlanTier.TIER_A_MANDATE_CHILD,
                        planTitleKo = "Deny-All 품목 제한 차단", aggregateCap = MinorAmount(1_000_000L), parentMandateId = "MND_DENY_ALL_B09",
                        validFromUtc = t0, validToUtc = t0.plusSeconds(86_400L),
                        allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_MRO"), 500_000L, 0, allowedItemIds = listOf("ANY_ITEM"))),
                        interruptTriggers = listOf("STOP"), attributedPeriod = periodNov, compartmentId = "OPS", nowUtc = t0.plusSeconds(3),
                    ),
                )
            }.code,
        )
        deskEngine.configureEntitySplittingCapPolicy(ent, 1_000_000L, 2_000_000L, caller = actors.cfo, counterpartyId = "CP_NULL_B09", contractId = "__NO_CONTRACT__", nowUtc = t0.plusSeconds(4))
        val nullContractProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 1_500_000L,
                payload = mapOf("counterparty_id" to "CP_NULL_B09", "contract_id" to null), nowUtc = t0.plusSeconds(5),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = nullContractProp.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = nullContractProp.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = t0.plusSeconds(6),
                    ),
                )
            }.code,
        )

        // PR30-M07 (Spend Clock Upper Bound): Future caller nowUtc (+31 days) CANNOT expire prior 24h/30d spend!
        deskEngine.configureEntitySplittingCapPolicy(ent, 5_000_000L, 10_000_000L, caller = actors.cfo, counterpartyId = "CP_CLK_M07", contractId = "__ANY__", nowUtc = t0.plusSeconds(7))
        val spClk1 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 4_000_000L,
                payload = mapOf("counterparty_id" to "CP_CLK_M07"), nowUtc = t0.plusSeconds(8),
            ),
        )
        deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = spClk1.stagedProposalId!!, actor = actors.finMgr,
                expectedContentSha256 = spClk1.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = t0.plusSeconds(9),
            ),
        )
        val spClk2 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 2_000_000L,
                payload = mapOf("counterparty_id" to "CP_CLK_M07"), nowUtc = t0.plusSeconds(10),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = spClk2.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = spClk2.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = Instant.now().plusSeconds(31L * 86_400L),
                    ),
                )
            }.code,
        )

        // PR30-B10: Unknown requiredHighRiskAcks key fails closed; Card 4 staged option binding; Tier-A standalone DB replay cert;
        //           Plan WYSIWYS binds currency/steps/window; itemId vs stepPayload mismatch; Tier-B taint preserved; multi-book closed period!
        val unkAckProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 100_000L,
                payload = mapOf("k" to "v"), nowUtc = t0.plusSeconds(11),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("UPDATE public.staged_proposal SET required_high_risk_acks = ARRAY['future_unknown_ack'] WHERE proposal_id = ?").use { ps ->
                ps.setObject(1, unkAckProp.stagedProposalId!!); ps.executeUpdate()
            }
            conn.commit()
        }
        assertEquals(
            "ERR_UNKNOWN_HIGH_RISK_ACK_KEY",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = unkAckProp.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = unkAckProp.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = t0.plusSeconds(12),
                    ),
                )
            }.code,
        )
        // Card 4 staged option binding (payload tampering rejected!)
        val optStagedProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 500_000L,
                payload = mapOf(
                    "options" to listOf(
                        mapOf("option_code" to "OPT_1", "won_impact_minor" to 500_000L, "preflight_bundle_sha256" to "sha256:o1", "payload" to mapOf("vendor" to "GOOD")),
                        mapOf("option_code" to "OPT_2", "won_impact_minor" to 400_000L, "preflight_bundle_sha256" to "sha256:o2", "payload" to mapOf("vendor" to "ALT")),
                    ),
                ),
                nowUtc = t0.plusSeconds(13),
            ),
        )
        assertEquals(
            "ERR_WYSIWYS_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signOptionsFirstCard(
                    OptionsFirstSignRequest(
                        entityId = ent, proposalId = optStagedProp.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = optStagedProp.contentSha256!!, attributedPeriod = periodNov,
                        moduleId = "FN-01", packId = "vendor.finance.v1", recordType = "fin.ap_voucher", compartmentId = "FINANCE",
                        options = listOf(
                            OptionCandidate("OPT_1", "1", 500_000L, 0, 1, "REVERSIBLE", "r", "sha256:o1", payload = mapOf("vendor" to "EVIL_TAMPERED")),
                            OptionCandidate("OPT_2", "2", 400_000L, 0, 1, "REVERSIBLE", "r", "sha256:o2", payload = mapOf("vendor" to "ALT")),
                        ),
                        chosenOptionCode = "OPT_1", outcomeWatch = OutcomeWatchSpec("W", listOf("R"), 30),
                        rationaleCode = "TAMPER_TEST", nowUtc = t0.plusSeconds(14),
                    ),
                )
            }.code,
        )
        // Multi-book closed period check on Card 1 (secondary leg targets TAX_CLOSED book!)
        val closedBookProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 200_000L,
                legs = listOf(
                    LedgerLegInput(bookId = "TAX_CLOSED", compartmentId = "FINANCE", accountOrBinId = "5100_EXP", amount = MinorAmount(200_000L), functionalAmount = 200_000L),
                    LedgerLegInput(bookId = "TAX_CLOSED", compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-200_000L), functionalAmount = -200_000L),
                ),
                nowUtc = t0.plusSeconds(15),
            ),
        )
        assertEquals(
            "ERR_CLOSED_PERIOD_LOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = closedBookProp.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = closedBookProp.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = t0.plusSeconds(16),
                    ),
                )
            }.code,
        )
        // Standalone Tier-A requires DB-sealed TWELVE_MONTH_REPLAY cert (not caller boolean!)
        val tierAReq = PlanFirstRequest(
            entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01", planTier = PlanTier.TIER_A_STANDALONE_5D,
            planTitleKo = "독립 Tier-A DB 인증서 필수 테스트", aggregateCap = MinorAmount(2_000_000L),
            validFromUtc = t0, validToUtc = t0.plusSeconds(86_400L),
            allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_MRO"), 1_000_000L, 10, allowedItemIds = listOf("ITEM_ALLOWED_001"))),
            interruptTriggers = listOf("STOP"), replayVerified = true, attributedPeriod = periodNov, compartmentId = "OPS", nowUtc = t0.plusSeconds(17),
        )
        val (tierAPlanId, _) = deskEngine.stagePlanFirstCard(tierAReq)
        val (planDocJson, planDocSha) = deskEngine.previewPlanFirstWysiwysDoc(ent, tierAPlanId, actors.cfo)
        assertTrue(planDocJson.contains("\"currency_code\":\"KRW\"") && planDocJson.contains("\"allowed_steps\"") && planDocJson.contains("\"valid_to_utc\""), "PR30-B10: Plan WYSIWYS must bind currency, steps, and validity window")
        // Before DB-sealed TWELVE_MONTH_REPLAY cert exists, approving standalone Tier-A MUST fail even with replayVerified=true!
        assertEquals(
            "ERR_PLAN_5A_REQUIRES_5D_MANDATE",
            assertFailsWith<Layer0Error> {
                deskEngine.approvePlanFirstCard(ent, tierAPlanId, actors.cfo, periodNov, passkeyAssertion = buildAssertion("cred_p8_cfo", kpCfo, planDocSha, ++cfoCnt), nowUtc = t0.plusSeconds(18))
            }.code,
        )
        // After recording DB-sealed TWELVE_MONTH_REPLAY cert, approval succeeds!
        a04Engine.recordReplayCertificate(ent, "OPS-01", "mro_contract_calloff", "TWELVE_MONTH_REPLAY", CanonicalJson.sha256Tagged("ops-12m-b10"), null, actors.cfo, t0.plusSeconds(19))
        deskEngine.approvePlanFirstCard(ent, tierAPlanId, actors.cfo, periodNov, passkeyAssertion = buildAssertion("cred_p8_cfo", kpCfo, planDocSha, ++cfoCnt), nowUtc = t0.plusSeconds(20))
        // itemId vs stepPayload["item_id"] mismatch rejected; closed secondary book rejected!
        assertEquals(
            "ERR_PLAN_ITEM_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = tierAPlanId, actor = actors.opsLead, requestedLane = ApprovalLane.COMMIT_5A,
                    partyId = "CP_MRO", amountMinor = 100_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov, compartmentId = "OPS",
                    itemId = "ITEM_ALLOWED_001", stepPayload = mapOf("item_id" to "ITEM_FORGED"), nowUtc = t0.plusSeconds(21),
                )
            }.code,
        )
        assertEquals(
            "ERR_CLOSED_PERIOD_LOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = tierAPlanId, actor = actors.opsLead, requestedLane = ApprovalLane.COMMIT_5A,
                    partyId = "CP_MRO", amountMinor = 100_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov, compartmentId = "OPS",
                    itemId = "ITEM_ALLOWED_001",
                    legs = listOf(
                        LedgerLegInput(bookId = "TAX_CLOSED", compartmentId = "OPS", accountOrBinId = "5100_MRO", amount = MinorAmount(100_000L), functionalAmount = 100_000L),
                        LedgerLegInput(bookId = "TAX_CLOSED", compartmentId = "OPS", accountOrBinId = "2100_AP", amount = MinorAmount(-100_000L), functionalAmount = -100_000L),
                    ),
                    nowUtc = t0.plusSeconds(22),
                )
            }.code,
        )
        // Tier-B 5C child step preserves EXTERNAL_UNTRUSTED taint in staged proposal!
        val (tierBPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.staff, moduleId = "OPS-01", planTier = PlanTier.TIER_B_DEPT_FRAMING,
                planTitleKo = "Tier-B 오염 보존 테스트", aggregateCap = MinorAmount(2_000_000L),
                validFromUtc = t0, validToUtc = t0.plusSeconds(86_400L),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_MRO"), 1_000_000L, 10)),
                interruptTriggers = listOf("STOP"), attributedPeriod = periodNov, compartmentId = "OPS", nowUtc = t0.plusSeconds(23),
            ),
        )
        deskEngine.approvePlanFirstCard(ent, tierBPlanId, actors.opsLead, periodNov, nowUtc = t0.plusSeconds(24))
        val tierBRes = deskEngine.executePlanChildStep(
            entityId = ent, planId = tierBPlanId, actor = actors.opsLead, requestedLane = ApprovalLane.STAGE_5C_DEPT,
            partyId = "CP_MRO", amountMinor = 150_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov, compartmentId = "OPS",
            taint = TaintEnvelope(origin = OriginTaint.EXTERNAL_UNTRUSTED),
            nowUtc = t0.plusSeconds(25),
        )
        val preservedTaint = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT taint_envelope::text FROM public.event WHERE entity_id = ? AND event_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, tierBRes.committedEventId!!); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
        }
        assertTrue(preservedTaint.contains("EXTERNAL_UNTRUSTED"), "PR30-B10: Tier-B 5C child step must preserve taint_envelope on public.event (got $preservedTaint)")

        // PR30-M04: rolloutWeek range, unauth disable, routeAction extraMetadata Art.398, previewR2dUnwind auth, unauth registerRelatedParty!
        assertEquals(
            "ERR_INVALID_ROLLOUT_WEEK",
            assertFailsWith<Layer0Error> {
                deskEngine.configureLane5bRolloutGate(ent, "OPS-01", rolloutWeek = 70_000, exactUndoReplayPassed = false, replayCertificateSha256 = null, cfoUnlockActId = null, enableLane5b = false, caller = actors.cfo, nowUtc = t0.plusSeconds(26))
            }.code,
        )
        assertEquals(
            "ERR_C4_LANE5B_CALLER_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.configureLane5bRolloutGate(ent, "OPS-01", rolloutWeek = 1, exactUndoReplayPassed = false, replayCertificateSha256 = null, cfoUnlockActId = null, enableLane5b = false, caller = null, nowUtc = t0.plusSeconds(26))
            }.code,
        )
        assertEquals(
            "ERR_C4_LANE5B_UNAUTHORIZED",
            assertFailsWith<Layer0Error> {
                deskEngine.configureLane5bRolloutGate(ent, "OPS-01", rolloutWeek = 1, exactUndoReplayPassed = false, replayCertificateSha256 = null, cfoUnlockActId = null, enableLane5b = false, caller = actors.staff, nowUtc = t0.plusSeconds(26))
            }.code,
        )
        @Suppress("DEPRECATION")
        assertEquals(
            "ERR_COMM398_CALLER_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.registerRelatedParty(ent, "CP_RP_M04", "SEAT_CFO", actors.cfo.personTokenId!!, actors.cfo.principalKeyId!!, "CONTROLLED_CORP", nowUtc = t0.plusSeconds(27))
            }.code,
        )
        deskEngine.registerRelatedParty(ent, "CP_RP_M04", "SEAT_CFO", actors.cfo.personTokenId!!, actors.cfo.principalKeyId!!, "CONTROLLED_CORP", caller = actors.ceo, nowUtc = t0.plusSeconds(27))
        val route398 = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = ent, actor = actors.finMgr,
                actionSpec = ActionSpecMeta("vendor.finance.v1", "FN-01", "fin.ap_voucher", "fin.ap_voucher", WorkflowCategory.ACCOUNTING_WORKFLOW),
                attributedPeriod = periodNov, amount = MinorAmount(500_000L), counterpartyId = "CP_CLEAN",
                extraMetadata = mapOf("counterparty_ids" to listOf("CP_CLEAN", "CP_RP_M04")), nowUtc = t0.plusSeconds(28),
            ),
        )
        assertEquals(ApprovalLane.STAGE_5D_CFO_2FA, route398.lane, "PR30-M04: routeAction must check ALL resolved counterparties in extraMetadata for Art. 398")
        // previewR2dUnwindWysiwysDoc rejects unauthorized compartment caller!
        val finEvM04 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.finMgr, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", payload = mapOf("m04" to 1), nowUtc = t0.plusSeconds(29),
            ),
        )
        assertEquals(
            "ERR_COMPARTMENT_ACCESS_DENIED",
            assertFailsWith<Layer0Error> {
                deskEngine.previewR2dUnwindWysiwysDoc(R2dUnwindRequest(ent, finEvM04.eventId!!, actors.opsLead, reasonCode = "UNAUTH_PREVIEW", nowUtc = t0.plusSeconds(30)))
            }.code,
        )

        // PR30-m01: Overflow-safe purge counter (hookPurged=Int.MAX_VALUE + real spiPurged=1 -> ERR_AMOUNT_OVERFLOW)!
        val precProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "commercial.v1", moduleId = "OPS-01",
                recordType = "mro_contract_calloff", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "OPS", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 100_000L,
                payload = mapOf("m01_minor" to true), nowUtc = t0.plusSeconds(31),
            ),
        )
        val precSign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = precProp.stagedProposalId!!, actor = actors.opsLead,
                expectedContentSha256 = precProp.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                humanEditedPayload = mapOf("m01_minor" to true, "ops_tag_code" to "TAG_M01"),
                precedentOptIn = OneTapPrecedentOptIn(
                    saveAsPrecedent = true, signerSawConfirmed = true,
                    workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS, moduleId = "OPS-01",
                    cardPattern = CardPattern.STANDARD, compartmentId = "OPS",
                    scopeFilter = mapOf("party_id" to "CP_MRO"),
                    structuredDiffField = "ops_tag_code", structuredDiffValue = "TAG_M01", ttlDays = 90,
                ),
                nowUtc = t0.plusSeconds(32),
            ),
        )
        assertNotNull(precSign.createdPrecedentCardId)
        val overflowPort = object : MemoryDeskPort by MemoryDeskPortLoader.load() {
            override fun purgeUnwoundMemoryDocs(exec: kr.ai.os.core.ModuleTxExecutor, entityId: EntityId, eventIds: List<UUID>, cardIds: List<String>): Int = 1
        }
        val overflowEngine = ApprovalDeskEngine(writerPool, writeGate, authService, overflowPort)
        assertEquals(
            "ERR_AMOUNT_OVERFLOW",
            assertFailsWith<Layer0Error> {
                overflowEngine.executeR2dUnwind(
                    R2dUnwindRequest(
                        entityId = ent, rootEventId = precSign.eventId, actor = actors.opsLead,
                        reasonCode = "M01_PURGE_OVERFLOW",
                        memoryPurgeHook = { _, _, _, _ -> Int.MAX_VALUE },
                        nowUtc = t0.plusSeconds(33),
                    ),
                )
            }.code,
        )

        // PR30-M03: A-04 conflicting reversal retry, SQL mandate_id filter before LIMIT 1, attributed_period in WYSIWYS, module-level fallback cutoff across sibling specs on MF-03!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,'MF-03','vert.plant_qa.v1','core','SEAT_OPS_LEAD','LIVE','EXPERT_SAMPLED','RUNG_2_DRAFT','OUTCOME_GATED_CRUTCH',TRUE,0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_PR30_MF03',?,'vert.plant_qa.v1','MF-03','mf03.internal_lot_quarantine','OUTFLOW',
                        ARRAY['CP_MRO'],NULL,2000000,30000000,'KRW',0,?,0),
                       (?,'MND_OTHER_SHADOW',?,'vert.plant_qa.v1','MF-03','mf03.internal_lot_quarantine','OUTFLOW',
                        ARRAY['CP_MRO'],NULL,2000000,30000000,'KRW',0,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(Instant.parse("2027-01-01T00:00:00Z")))
                ps.setObject(4, UUID.randomUUID()); ps.setString(5, ent.value)
                ps.setTimestamp(6, Timestamp.from(Instant.parse("2027-01-01T00:00:00Z"))); ps.executeUpdate()
            }
            for (rt in listOf("mf03.internal_lot_quarantine", "mf03.internal_ncr_route")) {
                conn.prepareStatement(
                    "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,'SEAT_CFO','vert.plant_qa.v1',?,50000000,150000000,'KRW',0,0)",
                ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, rt); ps.executeUpdate() }
            }
            conn.commit()
        }
        val dupEvId = UUID.randomUUID()
        val baseDate = LocalDate.of(2026, 11, 15)
        // G2-M10: Conflicting exposure on an already-recorded event rejects with ERR_A04_OUTCOME_CONFLICT!
        a04Engine.recordSettledOutcome(ent, "MF-03", "mf03.internal_lot_quarantine", "DIV_0", 1_200_000L, baseDate.minusDays(65), hadReversal = false, eventId = dupEvId)
        assertEquals(
            "ERR_A04_OUTCOME_CONFLICT",
            assertFailsWith<Layer0Error> {
                a04Engine.recordSettledOutcome(ent, "MF-03", "mf03.internal_lot_quarantine", "DIV_0", 999_999L, baseDate.minusDays(65), hadReversal = false, eventId = dupEvId)
            }.code,
        )
        for (i in 1 until 200) {
            val settledOn = baseDate.minusDays(65L - (i.toLong() * 65L) / 200L)
            a04Engine.recordSettledOutcome(ent, "MF-03", "mf03.internal_lot_quarantine", "DIV_${i % 12}", if (i % 5 == 0) 1_500_000L else 400_000L, settledOn)
        }
        a04Engine.recordBlindCheck(ent, "MF-03", "mf03.internal_lot_quarantine", sampleSize = 15, defectCount = 0, trapSuiteSize = 50, trapSuitePassed = true, passed = true, checkedAtUtc = t0.plusSeconds(34), reviewerSeatId = "SEAT_CFO")
        // Seed certs for MND_PR30_MF03 THEN newer certs for MND_OTHER -> SQL mandate_id filter BEFORE LIMIT 1 must still find MND_PR30_MF03!
        a04Engine.recordReplayCertificate(ent, "MF-03", "mf03.internal_lot_quarantine", "TWELVE_MONTH_REPLAY", CanonicalJson.sha256Tagged("12m-target"), "MND_PR30_MF03", actors.cfo, t0.plusSeconds(35))
        a04Engine.recordReplayCertificate(ent, "MF-03", "mf03.internal_lot_quarantine", "R2D_UNDO_REPLAY", CanonicalJson.sha256Tagged("r2d-target"), "MND_PR30_MF03", actors.cfo, t0.plusSeconds(36))
        a04Engine.recordReplayCertificate(ent, "MF-03", "mf03.internal_lot_quarantine", "TWELVE_MONTH_REPLAY", CanonicalJson.sha256Tagged("12m-other"), "MND_OTHER_SHADOW", actors.cfo, t0.plusSeconds(37))
        a04Engine.recordReplayCertificate(ent, "MF-03", "mf03.internal_lot_quarantine", "R2D_UNDO_REPLAY", CanonicalJson.sha256Tagged("r2d-other"), "MND_OTHER_SHADOW", actors.cfo, t0.plusSeconds(38))
        val gradReq = A04GraduationRequest(ent, "MF-03", "mf03.internal_lot_quarantine", "MND_PR30_MF03", actors.opsLead, actors.cfo, periodNov, r2dUndoReplayPassed = true, twelveMonthReplayPassed = true, nowUtc = t0.plusSeconds(39))
        val (gradDoc, gradSha) = a04Engine.previewGraduationWysiwysDoc(gradReq)
        assertTrue(gradDoc.contains("\"attributed_period\":\"2026-11\""), "PR30-M03: Graduation WYSIWYS must include attributed_period")
        assertNotNull(
            a04Engine.graduateActionSpec(
                gradReq.copy(
                    cfoPasskeyAssertion = buildAssertion("cred_p8_cfo", kpCfo, gradSha, ++cfoCnt),
                    ownerPasskeyAssertion = buildAssertion("cred_p8_ops", kpOps, gradSha, ++opsCnt),
                ),
            ),
        )
        // Trigger fallback on mf03.internal_lot_quarantine -> module-level cutoff blocks sibling action spec mf03.internal_ncr_route!
        val fb = a04Engine.evaluateAndEnforceAutoFallback(ent, "MF-03", "mf03.internal_lot_quarantine", periodNov, unreplayedUpgradeDetected = true, nowUtc = t0.plusSeconds(40))
        assertTrue(fb.triggered)
        // Provision a fresh active mandate for sibling spec mf03.internal_ncr_route so rejection proves the MODULE-LEVEL fallback date cutoff!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_PR30_MF03_NCR',?,'vert.plant_qa.v1','MF-03','mf03.internal_ncr_route','OUTFLOW',
                        ARRAY['CP_MRO'],NULL,2000000,30000000,'KRW',0,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(Instant.parse("2027-01-01T00:00:00Z"))); ps.executeUpdate()
            }
            conn.commit()
        }
        for (i in 0 until 200) {
            val settledOn = baseDate.minusDays(65L - (i.toLong() * 65L) / 200L)
            a04Engine.recordSettledOutcome(ent, "MF-03", "mf03.internal_ncr_route", "DIV_${i % 12}", 1_200_000L, settledOn)
        }
        a04Engine.recordBlindCheck(ent, "MF-03", "mf03.internal_ncr_route", sampleSize = 15, defectCount = 0, trapSuiteSize = 50, trapSuitePassed = true, passed = true, checkedAtUtc = t0.plusSeconds(41), reviewerSeatId = "SEAT_CFO")
        a04Engine.recordReplayCertificate(ent, "MF-03", "mf03.internal_ncr_route", "TWELVE_MONTH_REPLAY", CanonicalJson.sha256Tagged("sib-12m"), "MND_PR30_MF03_NCR", actors.cfo, t0.plusSeconds(42))
        a04Engine.recordReplayCertificate(ent, "MF-03", "mf03.internal_ncr_route", "R2D_UNDO_REPLAY", CanonicalJson.sha256Tagged("sib-r2d"), "MND_PR30_MF03_NCR", actors.cfo, t0.plusSeconds(43))
        val sibGrad = A04GraduationRequest(ent, "MF-03", "mf03.internal_ncr_route", "MND_PR30_MF03_NCR", actors.opsLead, actors.cfo, periodNov, r2dUndoReplayPassed = true, twelveMonthReplayPassed = true, nowUtc = t0.plusSeconds(44))
        assertEquals(
            "ERR_A04_GRADUATION_BAR_UNMET",
            assertFailsWith<Layer0Error> { a04Engine.previewGraduationWysiwysDoc(sibGrad) }.code,
        )
        assertEquals(
            "ERR_A04_GRADUATION_BAR_UNMET",
            assertFailsWith<Layer0Error> { a04Engine.graduateActionSpec(sibGrad) }.code,
        )

        // PR30-B11 + PR30-M07 (SSO): SAML/header fields sealed in configureEntitySso payloadSha; OIDC singleton-array aud passes & 2-element fails;
        // SAML SubjectConfirmationData NotOnOrAfter & Recipient enforced; duplicate active SPKI blocked; recovery single-use, principal-bound, & freeze-blocked!
        authService.configureEntitySso(
            ent, "https://idp.p8.internal", "kr.ai.os", b64(kpIdp), caller = actors.cfo, maxAuthHeaderBytes = 6144,
            samlBridgeOptIn = true, samlIdpEntityId = "urn:idp:p8", samlSpAudience = "urn:sp:p8-v1", samlIdpPubkeySpkiB64 = b64(kpIdp),
            nowUtc = t0.plusSeconds(45),
        )
        val ssoHash1 = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT act_payload_sha256 FROM t3.sealed_act WHERE entity_id = ? AND act_kind = 'SYS:SSO_CONFIG_UPDATE' ORDER BY t3_seq DESC LIMIT 1").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
        }
        authService.configureEntitySso(
            ent, "https://idp.p8.internal", "kr.ai.os", b64(kpIdp), caller = actors.cfo, maxAuthHeaderBytes = 6144,
            samlBridgeOptIn = true, samlIdpEntityId = "urn:idp:p8", samlSpAudience = "urn:sp:p8-v2", samlIdpPubkeySpkiB64 = b64(kpIdp),
            nowUtc = t0.plusSeconds(46),
        )
        val ssoHash2 = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT act_payload_sha256 FROM t3.sealed_act WHERE entity_id = ? AND act_kind = 'SYS:SSO_CONFIG_UPDATE' ORDER BY t3_seq DESC LIMIT 1").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
        }
        assertTrue(ssoHash1 != ssoHash2, "PR30-B11: Changing saml_sp_audience must change sealed SSO act_payload_sha256")

        // PR30-M07 OIDC singleton array aud PASSES; 2-element array FAILS!
        val urlEnc = Base64.getUrlEncoder().withoutPadding()
        val jwtHdr = urlEnc.encodeToString(CanonicalJson.serialize(mapOf("alg" to "ES256", "typ" to "JWT")).toByteArray(StandardCharsets.UTF_8))
        val liveNow = Instant.now()
        fun makeJwt(audVal: Any, nonce: String): String {
            val body = urlEnc.encodeToString(
                CanonicalJson.serialize(
                    mapOf(
                        "iss" to "https://idp.p8.internal", "aud" to audVal, "sub" to "sub-p8-cfo",
                        "person_token_id" to actors.cfo.personTokenId, "principal_key_id" to actors.cfo.principalKeyId,
                        "seat_id" to actors.cfo.seatId, "nonce" to nonce,
                        "nbf" to liveNow.minusSeconds(60).epochSecond, "exp" to liveNow.plusSeconds(300).epochSecond,
                    ),
                ).toByteArray(StandardCharsets.UTF_8),
            )
            val sig = urlEnc.encodeToString(signP256Der(kpIdp, "$jwtHdr.$body".toByteArray(StandardCharsets.US_ASCII)))
            return "$jwtHdr.$body.$sig"
        }
        val okOidc = authService.validateOidcIdToken(OidcTokenValidationRequest(ent, makeJwt(listOf("kr.ai.os"), "nonce-arr-ok"), "nonce-arr-ok", "TLSv1.3", liveNow))
        assertEquals("SEAT_CFO", okOidc.seatId)
        assertEquals(
            "ERR_OIDC_AUDIENCE_MISMATCH",
            assertFailsWith<Layer0Error> {
                authService.validateOidcIdToken(OidcTokenValidationRequest(ent, makeJwt(listOf("kr.ai.os", "evil-aud"), "nonce-arr-2"), "nonce-arr-2", "TLSv1.3", liveNow))
            }.code,
        )

        // PR30-M07 SAML SubjectConfirmationData NotOnOrAfter & Recipient!
        fun makeSaml(id: String, scNotAfter: String, scRecipient: String): Pair<String, String> {
            val nb = liveNow.minusSeconds(60).toString()
            val na = liveNow.plusSeconds(300).toString()
            val xml = """
                <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="$id">
                  <saml:Issuer>urn:idp:p8</saml:Issuer>
                  <saml:Subject>
                    <saml:NameID>urn:cfo:p8</saml:NameID>
                    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                      <saml:SubjectConfirmationData NotOnOrAfter="$scNotAfter" Recipient="$scRecipient"/>
                    </saml:SubjectConfirmation>
                  </saml:Subject>
                  <saml:Conditions NotBefore="$nb" NotOnOrAfter="$na">
                    <saml:AudienceRestriction><saml:Audience>urn:sp:p8-v2</saml:Audience></saml:AudienceRestriction>
                  </saml:Conditions>
                  <saml:AttributeStatement>
                    <saml:Attribute Name="person_token_id"><saml:AttributeValue>${actors.cfo.personTokenId}</saml:AttributeValue></saml:Attribute>
                    <saml:Attribute Name="principal_key_id"><saml:AttributeValue>${actors.cfo.principalKeyId}</saml:AttributeValue></saml:Attribute>
                    <saml:Attribute Name="seat_id"><saml:AttributeValue>${actors.cfo.seatId}</saml:AttributeValue></saml:Attribute>
                  </saml:AttributeStatement>
                </saml:Assertion>
            """.trimIndent()
            val sig = Base64.getEncoder().encodeToString(
                signP256Der(
                    kpIdp,
                    CanonicalJson.serialize(
                        mapOf(
                            "entity_id" to ent.value, "assertion_id" to id, "issuer" to "urn:idp:p8", "audience" to "urn:sp:p8-v2",
                            "not_before" to nb, "not_on_or_after" to na, "name_id" to "urn:cfo:p8",
                            "person_token_id" to actors.cfo.personTokenId, "principal_key_id" to actors.cfo.principalKeyId,
                            "seat_id" to actors.cfo.seatId, "raw_xml_sha256" to CanonicalJson.sha256Tagged(xml),
                        ),
                    ).toByteArray(StandardCharsets.UTF_8),
                ),
            )
            return xml to sig
        }
        val (expScXml, expScSig) = makeSaml("saml-sc-exp", liveNow.minusSeconds(10).toString(), "urn:sp:p8-v2")
        assertEquals(
            "ERR_SAML_EXPIRED",
            assertFailsWith<Layer0Error> {
                authService.validateIsolatedSamlAssertion(SamlBridgeValidationRequest(ent, expScXml, expScSig, "TLSv1.3", 2048, liveNow))
            }.code,
        )
        val (badRecipXml, badRecipSig) = makeSaml("saml-sc-recip", liveNow.plusSeconds(120).toString(), "https://wrong.acs")
        assertEquals(
            "ERR_SAML_RECIPIENT_MISMATCH",
            assertFailsWith<Layer0Error> {
                authService.validateIsolatedSamlAssertion(SamlBridgeValidationRequest(ent, badRecipXml, badRecipSig, "TLSv1.3", 2048, liveNow, expectedRecipient = "https://approval.os.kr/acs"))
            }.code,
        )

        // PR30-B11: Duplicate active SPKI alias credential_id rejected!
        assertEquals(
            "ERR_WEBAUTHN_DUPLICATE_ACTIVE_KEY",
            assertFailsWith<Layer0Error> {
                enrollSelf(ent, "cred_p8_cfo_alias_dup", actors.cfo, kpCfo, t0.plusSeconds(47))
            }.code,
        )
        // PR30-B11: Recovery passkey enrollment is principal-bound, freeze-checked, and strictly single-use!
        val pinnedSpkiSha = CanonicalJson.sha256Tagged(b64(kpFinNew))
        val recReq = authService.initiateRecoveryRequest(
            ent, "REC_CG4_2OF3", "SEAT_FIN_MGR", "CREDENTIAL_RESET", "B11_SINGLE_USE", actors.cfo, t0.plusSeconds(48),
            targetPasskeySpkiSha256 = pinnedSpkiSha,
        )
        val rvSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryVoteWysiwysDoc(ent, recReq))
        authService.castRecoveryVote(ent, recReq.requestId, actors.cfo, buildAssertion("cred_p8_cfo", kpCfo, rvSha, ++cfoCnt), rpId, originUrl, "TLSv1.3", t0.plusSeconds(49))
        val recReqReady = authService.castRecoveryVote(ent, recReq.requestId, actors.ceo, buildAssertion("cred_p8_ceo", kpCeo, rvSha, ++ceoCnt), rpId, originUrl, "TLSv1.3", t0.plusSeconds(50))
        val reSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(ent, recReq))
        val postRecP8Auth = T1AuthAndRecoveryService(
            writerPool,
            authorityClock = java.time.Clock.fixed(recReqReady.executableAfterUtc!!.plusSeconds(3600), java.time.ZoneOffset.UTC),
        )
        postRecP8Auth.executeRecoveryAfterTimelock(
            ent, recReq.requestId, actors.dir, periodNov,
            buildAssertion("cred_p8_dir", kpDir, reSha, ++dirCnt), tlsVersion = "TLSv1.3", nowUtc = t0.plusSeconds(25L * 3600L),
        )
        reactivateCredential(ent, actors.finMgr)
        // Wrong seat/principal (actors.opsLead instead of original reset holder actors.finMgr) MUST fail!
        val wrongPrincipalErr = assertFailsWith<Layer0Error> {
            authService.registerWebAuthnPasskey(
                ent, "cred_wrong_principal", actors.opsLead.personTokenId!!, actors.opsLead.principalKeyId!!, rpId, b64(kpFinNew),
                caller = actors.cfo, recoveryRequestId = recReq.requestId, nowUtc = t0.plusSeconds(25L * 3600L + 5),
            )
        }
        assertEquals("ERR_WEBAUTHN_RECOVERY_QUORUM_REQUIRED", wrongPrincipalErr.code)
        // Even a DIFFERENT person holding the SAME target seat SEAT_FIN_MGR (secondary holding) MUST fail original reset principal check!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,'pers_fin_impostor','pkey_fin_impostor','hw_imp','ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,'hold_imp_fin',?,'SEAT_FIN_MGR','pers_fin_impostor','pkey_fin_impostor','DEPUTY',?,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z"))); ps.executeUpdate()
            }
            conn.commit()
        }
        val sameSeatImpostorErr = assertFailsWith<Layer0Error> {
            authService.registerWebAuthnPasskey(
                ent, "cred_same_seat_impostor", "pers_fin_impostor", "pkey_fin_impostor", rpId, b64(kpFinNew),
                caller = actors.cfo, recoveryRequestId = recReq.requestId, nowUtc = t0.plusSeconds(25L * 3600L + 6),
            )
        }
        assertEquals("ERR_WEBAUTHN_RECOVERY_QUORUM_REQUIRED", sameSeatImpostorErr.code)
        assertTrue(sameSeatImpostorErr.message?.contains("original reset principal") == true, "PR30-B11: Must bind CREDENTIAL_RESET strictly to original reset principal")
        // Freeze blocks recovery enrollment; once unfrozen, enrollment succeeds ONCE and second attempt fails ERR_WEBAUTHN_RECOVERY_ALREADY_CONSUMED!
        authService.freezeEntityApplication(ent, "B11_FREEZE_TEST", actors.cfo, nowUtc = t0.plusSeconds(25L * 3600L + 10))
        assertEquals(
            "ERR_APPLICATION_FROZEN",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(
                    ent, "cred_while_frozen", actors.finMgr.personTokenId!!, actors.finMgr.principalKeyId!!, rpId, b64(kpFinNew),
                    caller = actors.cfo, recoveryRequestId = recReq.requestId, nowUtc = t0.plusSeconds(25L * 3600L + 11),
                )
            }.code,
        )
        // Lift freeze cleanly via 2-of-3 APPLICATION_FREEZE_LIFT so we can test single-use consumption!
        val liftReq = authService.initiateRecoveryRequest(ent, "REC_CG4_2OF3", "SEAT_CFO", "APPLICATION_FREEZE_LIFT", "B11_LIFT", actors.cfo, t0.plusSeconds(25L * 3600L + 12))
        val lvSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryVoteWysiwysDoc(ent, liftReq))
        authService.castRecoveryVote(ent, liftReq.requestId, actors.cfo, buildAssertion("cred_p8_cfo", kpCfo, lvSha, ++cfoCnt), rpId, originUrl, "TLSv1.3", t0.plusSeconds(25L * 3600L + 13))
        val liftP8Ready = authService.castRecoveryVote(ent, liftReq.requestId, actors.ceo, buildAssertion("cred_p8_ceo", kpCeo, lvSha, ++ceoCnt), rpId, originUrl, "TLSv1.3", t0.plusSeconds(25L * 3600L + 14))
        val leSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(ent, liftReq))
        val postLiftP8Auth = T1AuthAndRecoveryService(
            writerPool,
            authorityClock = java.time.Clock.fixed(liftP8Ready.executableAfterUtc!!.plusSeconds(3600), java.time.ZoneOffset.UTC),
        )
        postLiftP8Auth.executeRecoveryAfterTimelock(
            ent, liftReq.requestId, actors.dir, periodNov,
            buildAssertion("cred_p8_dir", kpDir, leSha, ++dirCnt), tlsVersion = "TLSv1.3", nowUtc = t0.plusSeconds(50L * 3600L),
        )
        assertNotNull(
            authService.registerWebAuthnPasskey(
                ent, "cred_p8_fin_once", actors.finMgr.personTokenId!!, actors.finMgr.principalKeyId!!, rpId, b64(kpFinNew),
                caller = actors.cfo, recoveryRequestId = recReq.requestId, nowUtc = t0.plusSeconds(50L * 3600L + 5),
            ),
        )
        assertEquals(
            "ERR_WEBAUTHN_RECOVERY_ALREADY_CONSUMED",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(
                    ent, "cred_p8_fin_twice", actors.finMgr.personTokenId!!, actors.finMgr.principalKeyId!!, rpId, b64(kpFinNew),
                    caller = actors.cfo, recoveryRequestId = recReq.requestId, nowUtc = t0.plusSeconds(50L * 3600L + 6),
                )
            }.code,
        )
    }

    // =========================================================================
    // TEST 9: Grade #2 Blockers G2-B01, G2-B02, G2-B03 & Minor G2-m04
    //   - Live PG 18.7 pre-PR#30 -> Round-2 schema upgrade (Pass 1 + Pass 2)
    //   - Legacy frozen entity freeze_generation=0 -> 1 + live APPLICATION_FREEZE_LIFT
    //   - Legacy disabled_branches backfill, composite FK fk_rec_vote_request_tenant,
    //     object_intervention_log dedup, unpadded+padded SPKI canonicalization & dedup
    //   - Live unpadded (len=98) vs padded (len=100) Base64 SPKI registration rejection
    //   - preProvisionPeriodsAndReapplyGrants preserves least-privilege grants
    // =========================================================================
    @Test
    fun test09_g2B01_g2B02_g2B03_g2m04_livePrePr30UpgradeIdempotencyAndUnpaddedSpkiBypass() {
        val upgDbName = "os_cg4_upg_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(adminCfg.copy(database = "postgres").jdbcUrl(), adminCfg.superUser, adminCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st -> st.execute("CREATE DATABASE \"$upgDbName\"") }
        }
        val upgCfg = adminCfg.copy(database = upgDbName)
        var upgWriterPool: HikariDataSource? = null
        try {
            DatabasePool.bootstrapSchemaAndRoles(upgCfg, resetSchemas = false)
            DatabasePool.preProvisionPeriods(upgCfg, listOf(periodOct, periodNov, periodDec))
            ApprovalDeskSchemaBootstrap.bootstrap(upgCfg, resetApprovalSchema = false)

            val entUpg = EntityId("ENT_G2_UPGRADE")
            val kpUpgCfo = genP256()
            val kpUpgCeo = genP256()
            val kpUpgDir = genP256()
            val kpUpgLegacy = genP256()
            val paddedSpki = b64(kpUpgLegacy)
            val unpaddedSpki = paddedSpki.trimEnd('=')
            assertTrue(unpaddedSpki.length < paddedSpki.length, "P-256 SPKI Base64 must have trailing '=' padding to test G2-B03")

            val reqIdLegacy = UUID.randomUUID()
            val propIdLegacy = UUID.randomUUID()
            val evtIdLegacy = UUID.randomUUID()
            val unwindIdLegacy = UUID.randomUUID()

            // Downgrade the exact pre-#30 schema shapes + seed legacy rows that caused Grade #2 RC=3/23514/23505 crashes.
            DriverManager.getConnection(upgCfg.jdbcUrl(), upgCfg.superUser, upgCfg.superPassword).use { sConn ->
                sConn.autoCommit = false
                sConn.createStatement().use { st ->
                    // Legacy M4 views with pre-#30 narrow column types (INTEGER / BIGINT) that caused G2-B01 RC=3!
                    st.execute("DROP VIEW IF EXISTS approval_desk.v_m4_pending_pumeui_and_ignored_queue")
                    st.execute("DROP VIEW IF EXISTS approval_desk.v_m4_object_reversal_edit_rates")
                    st.execute("DROP VIEW IF EXISTS approval_desk.v_m4_comm398_pending_queue")
                    st.execute("DROP VIEW IF EXISTS approval_desk.v_m4_a04_module_rung_status")
                    st.execute(
                        """
                        CREATE VIEW approval_desk.v_m4_pending_pumeui_and_ignored_queue AS
                        SELECT 'ENT_G2_UPGRADE'::TEXT AS entity_id, 'FN-01'::TEXT AS module_id, 'ROUTINE'::TEXT AS urgency_tier,
                               '5C'::TEXT AS ui_lane_label, 0::BIGINT AS pending_count, 0::BIGINT AS pending_exposure_minor,
                               0::INTEGER AS aggregate_ignored_cards, 0::INTEGER AS total_cards_created, 0::INTEGER AS total_cards_cleared;
                        CREATE VIEW approval_desk.v_m4_object_reversal_edit_rates AS
                        SELECT 'ENT_G2_UPGRADE'::TEXT AS entity_id, 'vendor.finance.v1'::TEXT AS pack_id, 'fin.ap_voucher'::TEXT AS record_type,
                               0::BIGINT AS total_events, 0::BIGINT AS reversal_count, 0::BIGINT AS edit_count,
                               0::BIGINT AS total_reversed_won_minor, 0::INTEGER AS reversal_rate_bps, 0::INTEGER AS edit_rate_bps;
                        CREATE VIEW approval_desk.v_m4_comm398_pending_queue AS
                        SELECT gen_random_uuid() AS resolution_id, 'ENT_G2_UPGRADE'::TEXT AS entity_id, gen_random_uuid() AS proposal_id,
                               'CP'::TEXT AS counterparty_id, 0::BIGINT AS exposure_minor, 'KRW'::TEXT AS currency_code,
                               3::SMALLINT AS total_board_directors, 2::SMALLINT AS required_disinterested_approvals,
                               'OPEN'::TEXT AS status, now() AS created_at_utc, 0::BIGINT AS valid_approvals_so_far;
                        CREATE VIEW approval_desk.v_m4_a04_module_rung_status AS
                        SELECT 'ENT_G2_UPGRADE'::TEXT AS entity_id, 'MF-01'::TEXT AS module_id, 'CRUTCH'::TEXT AS bucket_class,
                               'EXPERT_SAMPLED'::TEXT AS oracle_class, 'RUNG_2_DRAFT'::TEXT AS eval_rung,
                               'OUTCOME_GATED_CRUTCH'::TEXT AS autonomy_policy_class, TRUE AS eval_passed,
                               0::BIGINT AS graduated_action_count, 0::BIGINT AS settled_90d_count,
                               0::BIGINT AS reversals_30d_count, 0::BIGINT AS reversals_30d_won_minor;
                        """.trimIndent(),
                    )
                    // Downgrade entity_shadow_policy: remove freeze_generation & disabled_branches check, seed legacy frozen row!
                    st.execute("DROP TRIGGER IF EXISTS trg_shadow_policy_guard ON approval_desk.entity_shadow_policy")
                    st.execute("ALTER TABLE approval_desk.entity_shadow_policy DROP CONSTRAINT IF EXISTS chk_shadow_policy_mandatory_disabled_branches")
                    st.execute("ALTER TABLE approval_desk.entity_shadow_policy DROP COLUMN IF EXISTS freeze_generation")
                    // Downgrade recovery_quorum_vote: drop composite FK (both auto-named & named) to simulate pre-#30!
                    st.execute("ALTER TABLE approval_desk.recovery_quorum_vote DROP CONSTRAINT IF EXISTS recovery_quorum_vote_entity_id_request_id_fkey")
                    st.execute("ALTER TABLE approval_desk.recovery_quorum_vote DROP CONSTRAINT IF EXISTS fk_rec_vote_request_tenant")
                    // Downgrade m4_cfo_read_grant: drop actor non-null check!
                    st.execute("ALTER TABLE approval_desk.m4_cfo_read_grant DROP CONSTRAINT IF EXISTS chk_m4_cfo_grant_actor")
                    // Downgrade t1_webauthn_passkey: drop unique active pubkey index!
                    st.execute("DROP INDEX IF EXISTS approval_desk.uq_webauthn_active_pubkey")
                    // Downgrade object_intervention_log: drop dedup unique index!
                    st.execute("DROP INDEX IF EXISTS approval_desk.uq_obj_interv_idempotency")
                    // Downgrade r2d_unwind_packet: drop compensated_event_ids column!
                    st.execute("ALTER TABLE approval_desk.r2d_unwind_packet DROP COLUMN IF EXISTS compensated_event_ids")

                    // Seed tenant chain head + seats + holdings + quorum + legacy rows.
                    st.execute("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES ('ENT_G2_UPGRADE','default') ON CONFLICT DO NOTHING")
                    st.execute(
                        "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, functional_minor_unit_scale, external_reg_ids_json, iana_timezone, fiscal_year_end_mmdd, required_packs, attributes_json, valid_from_seq) VALUES (gen_random_uuid(),'ENT_G2_UPGRADE','KR','KRW',0,'{\"biz_reg_no\":\"110-81-55551\"}'::jsonb,'Asia/Seoul','12-31',ARRAY['vendor.finance.v1'],'{}'::jsonb,0)",
                    )
                    for ((sid, code, pt, pk) in listOf(
                        listOf("SEAT_CFO", "CFO", "pers_upg_cfo", "pkey_upg_cfo"),
                        listOf("SEAT_CEO", "CEO", "pers_upg_ceo", "pkey_upg_ceo"),
                        listOf("SEAT_DIR_IND", "DIR_IND", "pers_upg_dir", "pkey_upg_dir"),
                    )) {
                        st.execute("INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (gen_random_uuid(),'$sid','ENT_G2_UPGRADE','$code','INDIVIDUAL_SEAT',ARRAY['FINANCE','GOV'],ARRAY[]::TEXT[],'ACTIVE',0)")
                        st.execute("INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (gen_random_uuid(),'ENT_G2_UPGRADE','$pt','$pk','hw_$pt','ACTIVE',0)")
                        st.execute("INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (gen_random_uuid(),'hold_upg_$sid','ENT_G2_UPGRADE','$sid','$pt','$pk','PRIMARY','2026-01-01T00:00:00Z'::timestamptz,0)")
                    }
                    st.execute("INSERT INTO public.t1_recovery_quorum (row_id, quorum_id, entity_id, recovery_seat_ids, min_approvals, timelock_hours, status, valid_from_seq) VALUES (gen_random_uuid(),'REC_UPG_2OF3','ENT_G2_UPGRADE',ARRAY['SEAT_CFO','SEAT_CEO','SEAT_DIR_IND'],2,24,'ACTIVE',0)")
                    st.execute("INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (gen_random_uuid(),'ENT_G2_UPGRADE','STATUTORY','2026-11','2026-11-01'::date,'2026-11-30'::date,'OPEN',0)")
                    // Legacy frozen entity_shadow_policy missing mandatory 5 disabled_branches AND lacking freeze_generation!
                    st.execute("INSERT INTO approval_desk.entity_shadow_policy (entity_id, shadow_year_5a_simulate, bt03_diff_review_enabled, application_frozen, freeze_reason_code, disabled_branches) VALUES ('ENT_G2_UPGRADE', FALSE, TRUE, TRUE, 'LEGACY_INCIDENT', ARRAY['LEGACY_CUSTOM_GATE'])")
                    // Legacy duplicate ACTIVE passkeys: unpadded (len=98) AND padded (len=100) for the SAME P-256 key!
                    st.execute("INSERT INTO approval_desk.t1_webauthn_passkey (entity_id, credential_id, person_token_id, principal_key_id, rp_id, public_key_spki_b64, sign_count, status, registered_at_utc) VALUES ('ENT_G2_UPGRADE','cred_upg_unpadded','pers_upg_cfo','pkey_upg_cfo','$rpId','$unpaddedSpki',5,'ACTIVE','2026-06-01T00:00:00Z'::timestamptz)")
                    st.execute("INSERT INTO approval_desk.t1_webauthn_passkey (entity_id, credential_id, person_token_id, principal_key_id, rp_id, public_key_spki_b64, sign_count, status, registered_at_utc) VALUES ('ENT_G2_UPGRADE','cred_upg_padded_dup','pers_upg_cfo','pkey_upg_cfo','$rpId','$paddedSpki',2,'ACTIVE','2026-06-02T00:00:00Z'::timestamptz)")
                    // Active passkeys for recovery quorum seats (distinct keys)
                    st.execute("INSERT INTO approval_desk.t1_webauthn_passkey (entity_id, credential_id, person_token_id, principal_key_id, rp_id, public_key_spki_b64, sign_count, status) VALUES ('ENT_G2_UPGRADE','cred_upg_cfo','pers_upg_cfo','pkey_upg_cfo','$rpId','${b64(kpUpgCfo)}',0,'ACTIVE')")
                    st.execute("INSERT INTO approval_desk.t1_webauthn_passkey (entity_id, credential_id, person_token_id, principal_key_id, rp_id, public_key_spki_b64, sign_count, status) VALUES ('ENT_G2_UPGRADE','cred_upg_ceo','pers_upg_ceo','pkey_upg_ceo','$rpId','${b64(kpUpgCeo)}',0,'ACTIVE')")
                    st.execute("INSERT INTO approval_desk.t1_webauthn_passkey (entity_id, credential_id, person_token_id, principal_key_id, rp_id, public_key_spki_b64, sign_count, status) VALUES ('ENT_G2_UPGRADE','cred_upg_dir','pers_upg_dir','pkey_upg_dir','$rpId','${b64(kpUpgDir)}',0,'ACTIVE')")
                    // Seed a real t3.sealed_act row via WriteGate below after committing T1 setup!
                    // Legacy r2d_unwind_packet without compensated_event_ids
                    st.execute("INSERT INTO approval_desk.r2d_unwind_packet (unwind_id, entity_id, root_event_id, target_posting_period, affected_event_ids, urgency_tier, card_mode) VALUES ('$unwindIdLegacy'::uuid,'ENT_G2_UPGRADE','$evtIdLegacy'::uuid,'2026-11',ARRAY['$evtIdLegacy'::uuid],'ROUTINE','STANDARD_REVERSAL')")
                }
                sConn.commit()
            }

            // Seal 1 real t3.sealed_act on ENT_G2_UPGRADE via WriteGate, then seed legacy duplicate object_intervention_log + recovery_quorum_request/vote referencing it!
            val upgPreWriterPool = DatabasePool.createPool(upgCfg, upgCfg.writerRole, upgCfg.writerPassword, "upg-pre-writer", maxPoolSize = 2)
            val legacyActId = try {
                val preWg = WriteGate(upgPreWriterPool)
                preWg.withEntityChainTx(entUpg, requestedNowUtc = Instant.parse("2026-11-10T00:00:00Z")) { tx ->
                    val meta = CanonicalJson.serialize(mapOf("legacy" to true))
                    val sha = CanonicalJson.sha256Tagged(meta)
                    tx.sealAct(
                        bundleSha256 = sha, actKind = "SYS:LEGACY_SEED", outcome = "SEALED", uiLaneLabel = "DIRECT",
                        authorityBasis = "DIRECT_COMMIT", actMetadataJson = meta,
                        actor = ActorRef(ActorKind.HUMAN, "human:cfo_upg", "SEAT_CFO", "pers_upg_cfo", "pkey_upg_cfo"),
                        actPayloadSha256 = sha, bumpRecordedSeq = false,
                    ).actId
                }
            } finally {
                upgPreWriterPool.close()
            }
            DriverManager.getConnection(upgCfg.jdbcUrl(), upgCfg.superUser, upgCfg.superPassword).use { sConn ->
                sConn.autoCommit = false
                sConn.createStatement().use { st ->
                    // Legacy duplicate object_intervention_log rows!
                    st.execute("INSERT INTO approval_desk.object_intervention_log (log_id, entity_id, module_id, record_type, event_id, attributed_period, intervention_tag, won_delta_minor, authority_act_id) VALUES (gen_random_uuid(),'ENT_G2_UPGRADE','FN-01','fin.ap_voucher','$evtIdLegacy'::uuid,'2026-11','REVERSAL',1000,'$legacyActId'::uuid)")
                    st.execute("INSERT INTO approval_desk.object_intervention_log (log_id, entity_id, module_id, record_type, event_id, attributed_period, intervention_tag, won_delta_minor, authority_act_id) VALUES (gen_random_uuid(),'ENT_G2_UPGRADE','FN-01','fin.ap_voucher','$evtIdLegacy'::uuid,'2026-11','REVERSAL',1000,'$legacyActId'::uuid)")
                    // Legacy recovery_quorum_request + vote (valid tenant)
                    st.execute("INSERT INTO approval_desk.recovery_quorum_request (request_id, entity_id, quorum_id, target_seat_id, recovery_action, reason_code, min_approvals, timelock_hours, state, initiated_by_seat_id) VALUES ('$reqIdLegacy'::uuid,'ENT_G2_UPGRADE','REC_UPG_2OF3','SEAT_CFO','APPLICATION_FREEZE_LIFT','OLD',2,24,'CANCELLED','SEAT_CFO')")
                    st.execute("INSERT INTO approval_desk.recovery_quorum_vote (vote_id, request_id, entity_id, voter_seat_id, voter_person_token_id, voter_principal_key_id, credential_id, wysiwys_sha256, vote_act_id) VALUES (gen_random_uuid(),'$reqIdLegacy'::uuid,'ENT_G2_UPGRADE','SEAT_CEO','pers_upg_ceo','pkey_upg_ceo','cred_upg_ceo','sha256:0000000000000000000000000000000000000000000000000000000000000001','$legacyActId'::uuid)")
                }
                sConn.commit()
            }

            // G2-B01 + G2-B02: Run Round-2 schema_approval_v1.sql TWICE over pre-#30 upgraded DB -> BOTH must succeed!
            ApprovalDeskSchemaBootstrap.bootstrap(upgCfg, resetApprovalSchema = false)
            ApprovalDeskSchemaBootstrap.bootstrap(upgCfg, resetApprovalSchema = false)

            // Verify every single upgrade invariant on live PG 18.7!
            DriverManager.getConnection(upgCfg.jdbcUrl(), upgCfg.superUser, upgCfg.superPassword).use { sConn ->
                sConn.autoCommit = true
                // 1. freeze_generation backfilled to 1 & mandatory 5 disabled_branches unioned with legacy gate
                sConn.prepareStatement("SELECT freeze_generation, disabled_branches FROM approval_desk.entity_shadow_policy WHERE entity_id = 'ENT_G2_UPGRADE'").use { ps ->
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next())
                        assertEquals(1, rs.getInt(1), "G2-B02(a): Pre-#30 frozen row must backfill freeze_generation = 1")
                        @Suppress("UNCHECKED_CAST")
                        val branches = (rs.getArray(2).array as Array<String>).toSet()
                        assertTrue("LEGACY_CUSTOM_GATE" in branches)
                        assertTrue(Bt05DisabledBranchGuard.DEFAULT_DISABLED_BRANCHES.all { it in branches }, "G2-B02(c): Mandatory disabled_branches must be backfilled")
                    }
                }
                // 2. Duplicate unpadded + padded SPKI reconciled to 1 canonical padded ACTIVE + 1 REVOKED
                sConn.prepareStatement("SELECT credential_id, public_key_spki_b64, status FROM approval_desk.t1_webauthn_passkey WHERE credential_id IN ('cred_upg_unpadded','cred_upg_padded_dup') ORDER BY credential_id").use { ps ->
                    ps.executeQuery().use { rs ->
                        val rows = mutableListOf<Triple<String, String, Boolean>>()
                        while (rs.next()) rows.add(Triple(rs.getString(1), rs.getString(2), rs.getString(3) == "ACTIVE"))
                        assertEquals(2, rows.size)
                        assertEquals(1, rows.count { it.third }, "G2-B02(c)/B03: Only 1 duplicate active key may survive upgrade")
                        val active = rows.first { it.third }
                        assertEquals(paddedSpki, active.second, "G2-B03: Surviving legacy unpadded key must be canonicalized with '=' padding")
                    }
                }
                // 3. Duplicate object_intervention_log rows deduped to 1
                sConn.prepareStatement("SELECT COUNT(*) FROM approval_desk.object_intervention_log WHERE entity_id = 'ENT_G2_UPGRADE'").use { ps ->
                    ps.executeQuery().use { rs -> assertTrue(rs.next()); assertEquals(1L, rs.getLong(1), "G2-B02(c): Duplicate intervention rows must dedupe to 1") }
                }
                // 4. Composite FK fk_rec_vote_request_tenant exists & blocks cross-tenant vote (SQLSTATE 23503)
                sConn.prepareStatement("SELECT COUNT(*) FROM pg_constraint WHERE conname = 'fk_rec_vote_request_tenant'").use { ps ->
                    ps.executeQuery().use { rs -> assertTrue(rs.next()); assertEquals(1L, rs.getLong(1), "G2-B02(b): fk_rec_vote_request_tenant must exist on upgraded DB") }
                }
                val fkErr = assertFailsWith<SQLException> {
                    sConn.prepareStatement(
                        "INSERT INTO approval_desk.recovery_quorum_vote (vote_id, request_id, entity_id, voter_seat_id, voter_person_token_id, voter_principal_key_id, credential_id, wysiwys_sha256, vote_act_id) VALUES (gen_random_uuid(), ?, 'ENT_OTHER', 'SEAT_CEO', 'p', 'k', 'c', 'sha256:0000000000000000000000000000000000000000000000000000000000000002', ?)",
                    ).use { ps -> ps.setObject(1, reqIdLegacy); ps.setObject(2, legacyActId); ps.executeUpdate() }
                }
                assertEquals("23503", fkErr.sqlState, "G2-B02(b): Cross-tenant recovery vote must fail with FK violation 23503")
                // 5. chk_m4_cfo_grant_actor blocks (NULL, NULL) actor on upgraded DB (G2-M03)
                val grantChkErr = assertFailsWith<SQLException> {
                    sConn.prepareStatement(
                        "INSERT INTO approval_desk.m4_cfo_read_grant (grant_id, entity_id, token_sha256, cfo_seat_id, person_token_id, agent_id, verified_as_of_utc, expires_at_utc) VALUES (gen_random_uuid(), 'ENT_G2_UPGRADE', 'sha256:bad_grant', 'SEAT_CFO', NULL, NULL, now(), now() + interval '1 minute')",
                    ).use { ps -> ps.executeUpdate() }
                }
                assertEquals("23514", grantChkErr.sqlState, "G2-M03: m4_cfo_read_grant must reject NULL person_token_id AND NULL agent_id")
                // 6. Legacy r2d_unwind_packet backfilled compensated_event_ids = affected_event_ids for STANDARD_REVERSAL
                sConn.prepareStatement("SELECT cardinality(compensated_event_ids) FROM approval_desk.r2d_unwind_packet WHERE unwind_id = ?").use { ps ->
                    ps.setObject(1, unwindIdLegacy)
                    ps.executeQuery().use { rs -> assertTrue(rs.next()); assertEquals(1, rs.getInt(1)) }
                }
                // 7. All 5 M4 views query cleanly with widened types (G2-B01 + G2-M11(e))
                for (v in listOf(
                    "v_m4_realized_margin_cash_timeline",
                    "v_m4_pending_pumeui_and_ignored_queue",
                    "v_m4_object_reversal_edit_rates",
                    "v_m4_comm398_pending_queue",
                    "v_m4_a04_module_rung_status",
                )) {
                    sConn.createStatement().use { st -> st.executeQuery("SELECT COUNT(*) FROM approval_desk.$v").use { rs -> assertTrue(rs.next()) } }
                }
            }

            // G2-B02(a) live proof: upgraded pre-#30 frozen entity CAN complete 2-of-3 APPLICATION_FREEZE_LIFT!
            upgWriterPool = DatabasePool.createPool(upgCfg, upgCfg.writerRole, upgCfg.writerPassword, "upg-writer", maxPoolSize = 4)
            val upgCfo = ActorRef(ActorKind.HUMAN, "human:cfo_upg", "SEAT_CFO", "pers_upg_cfo", "pkey_upg_cfo", hw2faVerified = true)
            val upgCeo = ActorRef(ActorKind.HUMAN, "human:ceo_upg", "SEAT_CEO", "pers_upg_ceo", "pkey_upg_ceo", hw2faVerified = true)
            val upgDir = ActorRef(ActorKind.HUMAN, "human:dir_upg", "SEAT_DIR_IND", "pers_upg_dir", "pkey_upg_dir", hw2faVerified = true)
            val upgAuth = T1AuthAndRecoveryService(upgWriterPool)
            val tUpg = Instant.parse("2026-11-15T10:00:00Z")
            val liftReq = upgAuth.initiateRecoveryRequest(entUpg, "REC_UPG_2OF3", "SEAT_CFO", "APPLICATION_FREEZE_LIFT", "LIFT_LEGACY_FREEZE", upgCfo, tUpg)
            assertEquals(1L, liftReq.targetFreezeGeneration, "G2-B02(a): Upgrade-backfilled freeze_generation=1 must pin into lift request")
            val lvSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryVoteWysiwysDoc(entUpg, liftReq))
            upgAuth.castRecoveryVote(entUpg, liftReq.requestId, upgCfo, buildAssertion("cred_upg_cfo", kpUpgCfo, lvSha, 1L), rpId, originUrl, "TLSv1.3", tUpg.plusSeconds(1))
            val liftReady = upgAuth.castRecoveryVote(entUpg, liftReq.requestId, upgCeo, buildAssertion("cred_upg_ceo", kpUpgCeo, lvSha, 1L), rpId, originUrl, "TLSv1.3", tUpg.plusSeconds(2))
            val leSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(entUpg, liftReq))
            val postTimelockAuth = T1AuthAndRecoveryService(upgWriterPool, authorityClock = Clock.fixed(liftReady.executableAfterUtc!!.plusSeconds(60), ZoneOffset.UTC))
            postTimelockAuth.executeRecoveryAfterTimelock(
                entUpg, liftReq.requestId, upgDir, periodNov,
                buildAssertion("cred_upg_dir", kpUpgDir, leSha, 1L), tlsVersion = "TLSv1.3", nowUtc = liftReady.executableAfterUtc!!.plusSeconds(60),
            )
            upgWriterPool.connection.use { conn ->
                conn.autoCommit = false
                ApprovalDeskRls.setEntityContextInTx(conn, entUpg)
                val stillFrozen = conn.prepareStatement("SELECT application_frozen FROM approval_desk.entity_shadow_policy WHERE entity_id = ?").use { ps ->
                    ps.setString(1, entUpg.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getBoolean(1) }
                }
                conn.rollback()
                assertFalse(stillFrozen, "G2-B02(a): Legacy frozen entity must unfreeze cleanly via APPLICATION_FREEZE_LIFT")
            }

            // G2-m04: preProvisionPeriodsAndReapplyGrants preserves narrow least-privilege grants after preProvisionPeriods!
            ApprovalDeskSchemaBootstrap.preProvisionPeriodsAndReapplyGrants(upgCfg, listOf(PeriodId("2027-01")))
            DriverManager.getConnection(upgCfg.jdbcUrl(), upgCfg.writerRole, upgCfg.writerPassword).use { wConn ->
                wConn.autoCommit = true
                // Writer MUST NOT have UPDATE or DELETE on append-only crutch_outcome_reversal_obs!
                val delDenied = assertFailsWith<SQLException> {
                    wConn.createStatement().use { st -> st.executeUpdate("DELETE FROM approval_desk.crutch_outcome_reversal_obs") }
                }
                assertEquals("42501", delDenied.sqlState, "G2-m04: Narrow append-only grants must survive preProvisionPeriodsAndReapplyGrants")
            }
        } finally {
            upgWriterPool?.close()
            DriverManager.getConnection(adminCfg.copy(database = "postgres").jdbcUrl(), adminCfg.superUser, adminCfg.superPassword).use { conn ->
                conn.autoCommit = true
                conn.createStatement().use { st ->
                    st.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$upgDbName' AND pid <> pg_backend_pid()")
                    st.execute("DROP DATABASE IF EXISTS \"$upgDbName\"")
                }
            }
        }

        // G2-B03 LIVE REGISTRATION PROOF: unpadded Base64 SPKI (len=98) matching padded active key (len=100) MUST be rejected!
        val entB03 = EntityId("ENT_G2_B03")
        val actors = seedTenant(entB03, "g2b03")
        val t0 = Instant.parse("2026-11-10T01:00:00Z")
        val kpDup = genP256()
        enrollSelf(entB03, "cred_b03_padded", actors.cfo, kpDup, t0)
        val ch2 = authService.issueWebAuthnEnrollmentChallenge(entB03, rpId, actors.cfo, nowUtc = t0.plusSeconds(10))
        val cd2 = CanonicalJson.serialize(mapOf("type" to "webauthn.create", "challenge" to ch2.challengeB64, "origin" to originUrl))
        val ad2 = T1AuthAndRecoveryService.buildAuthenticatorData(rpId, 0x05, 0L)
        val cd2Hash = CanonicalJson.sha256Bytes(cd2.toByteArray(StandardCharsets.UTF_8))
        val unpaddedSpki = b64(kpDup).trimEnd('=')
        assertTrue(unpaddedSpki.length < b64(kpDup).length)
        val dupErr = assertFailsWith<Layer0Error> {
            authService.registerWebAuthnPasskey(
                entityId = entB03, credentialId = "cred_b03_unpadded_alias",
                personTokenId = actors.cfo.personTokenId!!, principalKeyId = actors.cfo.principalKeyId!!,
                rpId = rpId, publicKeySpkiB64 = unpaddedSpki, caller = actors.cfo, nowUtc = t0.plusSeconds(12),
                enrollmentProof = WebAuthnEnrollmentProof(ch2.challengeId, cd2, ad2, signP256Der(kpDup, ad2 + cd2Hash), originUrl, "TLSv1.3"),
            )
        }
        assertEquals("ERR_WEBAUTHN_DUPLICATE_ACTIVE_KEY", dupErr.code, "G2-B03: Unpadded Base64 SPKI must collide with padded active passkey")
    }

    // =========================================================================
    // TEST 10: Grade #2 Blockers G2-B04 through G2-B10 (Live PG 18.7)
    // =========================================================================
    @Test
    fun test10_g2B04_to_g2B10_card4Card2Card1Lane5bPlanFirstAndR2dUnwindBlockers() {
        val ent = EntityId("ENT_G2_B04_10")
        val actors = seedTenant(ent, "g2b04", boardDirectors = true)
        val t0 = Instant.parse("2026-11-15T01:00:00Z")
        val kpCfo = genP256()
        val kpCeo = genP256()
        val kpDir = genP256()
        val kpFin = genP256()
        val kpOps = genP256()
        enrollSelf(ent, "cred_g10_cfo", actors.cfo, kpCfo, t0)
        enrollSelf(ent, "cred_g10_ceo", actors.ceo, kpCeo, t0)
        enrollSelf(ent, "cred_g10_dir", actors.dir, kpDir, t0)
        enrollSelf(ent, "cred_g10_fin", actors.finMgr, kpFin, t0)
        enrollSelf(ent, "cred_g10_ops", actors.opsLead, kpOps, t0)
        var cfoCnt = 0L
        var ceoCnt = 0L
        var dirCnt = 0L
        var finCnt = 0L

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            // Periods: STATUTORY 2026-10 OPEN (for r2d tests), 2026-11 OPEN, 2026-12 OPEN; MGMT 2026-11 OPEN; STATUTORY_LOCK 2026-11 CLOSED_CORRECTION_WINDOW, 2026-12 OPEN
            for ((book, per, state) in listOf(
                Triple("STATUTORY", "2026-10", "OPEN"),
                Triple("STATUTORY", "2026-11", "OPEN"),
                Triple("STATUTORY", "2026-12", "OPEN"),
                Triple("MGMT", "2026-11", "OPEN"),
                Triple("STATUTORY_LOCK", "2026-11", "CLOSED_CORRECTION_WINDOW"),
                Triple("STATUTORY_LOCK", "2026-12", "OPEN"),
            )) {
                conn.prepareStatement(
                    "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?,?,?,?,?::date,(?::date + interval '1 month - 1 day')::date,?,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, book)
                    ps.setString(4, per); ps.setString(5, "$per-01"); ps.setString(6, "$per-01"); ps.setString(7, state)
                    ps.executeUpdate()
                }
            }
            // USD authority matrix + USD blanket mandate for G2-B09
            conn.prepareStatement(
                "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,?,?,?,100000000,300000000,'USD',2,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, "SEAT_CFO")
                ps.setString(4, "vendor.finance.v1"); ps.setString(5, "fin.ap_voucher"); ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,?,?,?,100000000,300000000,'USD',2,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, "SEAT_FIN_MGR")
                ps.setString(4, "vendor.finance.v1"); ps.setString(5, "fin.ap_voucher"); ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_USD_SCALE2',?,'commercial.v1','OPS-01','mro_contract_calloff','OUTFLOW',ARRAY['CP_MRO'],NULL,50000,200000,'USD',2,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(Instant.parse("2027-01-01T00:00:00Z"))); ps.executeUpdate()
            }
            conn.commit()
        }

        // --- G2-B04: Card 4 closed-period bypass on req.bookId when staged effectivePeriod != req.attributedPeriod ---
        val propB04 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                bookId = "MGMT", compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 100_000L, payload = mapOf("counterparty_id" to "V_B04", "amount_minor" to 100_000L), nowUtc = t0,
            ),
        )
        val optB04 = OptionCandidate(
            optionCode = "A", optionTitleKo = "옵션A", wonImpactMinor = 100_000L, marginBpsDelta = 0, cashTimingDays = 0,
            reversibilityClass = "REVERSIBLE", keyRiskKo = "낮음", preflightBundleSha256 = "sha256:b04a",
            legs = listOf(
                LedgerLegInput(bookId = "STATUTORY_LOCK", compartmentId = "FINANCE", accountOrBinId = "5100_EXP", amount = MinorAmount(100_000L), functionalAmount = 100_000L),
                LedgerLegInput(bookId = "STATUTORY_LOCK", compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-100_000L), functionalAmount = -100_000L),
            ),
            payload = mapOf("counterparty_id" to "V_B04", "amount_minor" to 100_000L),
        )
        val optB04Decl = OptionCandidate("B", "옵션B", 0L, 0, 0, "REVERSIBLE", "낮음", "sha256:b04b")
        val watchB04 = OutcomeWatchSpec("MARGIN_DELTA", listOf("5100_EXP"), 14)
        val b04Doc = ApprovalDeskEngine.buildOptionsFirstWysiwysDoc(ent, propB04.stagedProposalId!!, propB04.contentSha256!!, optB04, listOf(optB04Decl), watchB04, "OPT_REASON")
        assertEquals(
            "ERR_CLOSED_PERIOD_LOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signOptionsFirstCard(
                    OptionsFirstSignRequest(
                        entityId = ent, proposalId = propB04.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = propB04.contentSha256!!, attributedPeriod = periodDec,
                        bookId = "STATUTORY_LOCK", moduleId = "FN-01", packId = "vendor.finance.v1",
                        recordType = "fin.ap_voucher", compartmentId = "FINANCE",
                        options = listOf(optB04, optB04Decl), chosenOptionCode = "A",
                        outcomeWatch = watchB04, rationaleCode = "OPT_REASON",
                        passkeyAssertion = buildAssertion("cred_g10_cfo", kpCfo, CanonicalJson.sha256Tagged(b04Doc), ++cfoCnt),
                        nowUtc = t0.plusSeconds(10),
                    ),
                )
            }.code,
            "G2-B04: Card 4 must check closed period for legBook == req.bookId against staged effectivePeriod (periodNov)",
        )

        // --- G2-B05 + G3-M08: Card 4 requires staged preflighted options AND binds chosen.payload / chosen.legs / outcomeWatch in WYSIWYS ---
        val propB05Unstaged = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 200_000L, payload = mapOf("counterparty_id" to "V_B05", "amount_minor" to 200_000L), nowUtc = t0.plusSeconds(19),
            ),
        )
        val optB05Orig = OptionCandidate(
            "A", "옵션A", 200_000L, 0, 0, "REVERSIBLE", "낮음", "sha256:b05a",
            legs = listOf(
                LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5100_EXP", amount = MinorAmount(200_000L), functionalAmount = 200_000L),
                LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-200_000L), functionalAmount = -200_000L),
            ),
            payload = mapOf("counterparty_id" to "V_B05", "memo" to "ORIGINAL"),
        )
        val optB05Decl = OptionCandidate("B", "옵션B", 0L, 0, 0, "REVERSIBLE", "낮음", "sha256:b05b")
        val watchB05 = OutcomeWatchSpec("MARGIN_DELTA", listOf("5100_EXP"), 14)
        // G3-M08: Proposal without staged options array MUST fail closed with ERR_OPTIONS_NOT_STAGED!
        assertEquals(
            "ERR_OPTIONS_NOT_STAGED",
            assertFailsWith<Layer0Error> {
                deskEngine.signOptionsFirstCard(
                    OptionsFirstSignRequest(
                        entityId = ent, proposalId = propB05Unstaged.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = propB05Unstaged.contentSha256!!, attributedPeriod = periodNov,
                        moduleId = "FN-01", packId = "vendor.finance.v1", recordType = "fin.ap_voucher", compartmentId = "FINANCE",
                        options = listOf(optB05Orig, optB05Decl), chosenOptionCode = "A",
                        outcomeWatch = watchB05, rationaleCode = "OPT_REASON",
                        nowUtc = t0.plusSeconds(20),
                    ),
                )
            }.code,
            "G3-M08: Card 4 must reject proposals without a staged options array",
        )
        val propB05 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 200_000L,
                payload = mapOf(
                    "counterparty_id" to "V_B05",
                    "amount_minor" to 200_000L,
                    "options" to listOf(
                        mapOf(
                            "option_code" to "A",
                            "won_impact_minor" to 200_000L,
                            "preflight_bundle_sha256" to "sha256:b05a",
                            "payload" to mapOf("counterparty_id" to "V_B05", "memo" to "ORIGINAL"),
                            "legs" to listOf(
                                mapOf("compartment_id" to "FINANCE", "account_or_bin_id" to "5100_EXP", "txn_amount" to 200_000L, "unit_code" to "KRW", "unit_scale" to 0, "functional_amount" to 200_000L),
                                mapOf("compartment_id" to "FINANCE", "account_or_bin_id" to "2100_AP", "txn_amount" to -200_000L, "unit_code" to "KRW", "unit_scale" to 0, "functional_amount" to -200_000L),
                            ),
                        ),
                        mapOf(
                            "option_code" to "B",
                            "won_impact_minor" to 0L,
                            "preflight_bundle_sha256" to "sha256:b05b",
                        ),
                    ),
                ),
                nowUtc = t0.plusSeconds(21),
            ),
        )
        val b05Doc = ApprovalDeskEngine.buildOptionsFirstWysiwysDoc(ent, propB05.stagedProposalId!!, propB05.contentSha256!!, optB05Orig, listOf(optB05Decl), watchB05, "OPT_REASON")
        val b05Sha = CanonicalJson.sha256Tagged(b05Doc)
        // Tamper 1: chosen.payload
        assertEquals(
            "ERR_WYSIWYS_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signOptionsFirstCard(
                    OptionsFirstSignRequest(
                        entityId = ent, proposalId = propB05.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = propB05.contentSha256!!, attributedPeriod = periodNov,
                        moduleId = "FN-01", packId = "vendor.finance.v1", recordType = "fin.ap_voucher", compartmentId = "FINANCE",
                        options = listOf(optB05Orig.copy(payload = mapOf("counterparty_id" to "V_B05", "memo" to "TAMPERED")), optB05Decl),
                        chosenOptionCode = "A", outcomeWatch = watchB05, rationaleCode = "OPT_REASON",
                        passkeyAssertion = buildAssertion("cred_g10_cfo", kpCfo, b05Sha, ++cfoCnt),
                        nowUtc = t0.plusSeconds(25),
                    ),
                )
            }.code,
            "G2-B05: Tampering chosen.payload must break Card 4 WYSIWYS signature",
        )
        // Tamper 2: chosen.legs
        assertEquals(
            "ERR_WYSIWYS_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signOptionsFirstCard(
                    OptionsFirstSignRequest(
                        entityId = ent, proposalId = propB05.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = propB05.contentSha256!!, attributedPeriod = periodNov,
                        moduleId = "FN-01", packId = "vendor.finance.v1", recordType = "fin.ap_voucher", compartmentId = "FINANCE",
                        options = listOf(
                            optB05Orig.copy(
                                legs = listOf(
                                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5999_EVIL", amount = MinorAmount(200_000L), functionalAmount = 200_000L),
                                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-200_000L), functionalAmount = -200_000L),
                                ),
                            ),
                            optB05Decl,
                        ),
                        chosenOptionCode = "A", outcomeWatch = watchB05, rationaleCode = "OPT_REASON",
                        passkeyAssertion = buildAssertion("cred_g10_cfo", kpCfo, b05Sha, ++cfoCnt),
                        nowUtc = t0.plusSeconds(26),
                    ),
                )
            }.code,
            "G2-B05: Tampering chosen.legs must break Card 4 WYSIWYS signature",
        )
        // Tamper 3: outcomeWatch
        assertEquals(
            "ERR_WYSIWYS_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signOptionsFirstCard(
                    OptionsFirstSignRequest(
                        entityId = ent, proposalId = propB05.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = propB05.contentSha256!!, attributedPeriod = periodNov,
                        moduleId = "FN-01", packId = "vendor.finance.v1", recordType = "fin.ap_voucher", compartmentId = "FINANCE",
                        options = listOf(optB05Orig, optB05Decl), chosenOptionCode = "A",
                        outcomeWatch = OutcomeWatchSpec("MARGIN_DELTA", listOf("5100_EXP"), 30),
                        rationaleCode = "OPT_REASON",
                        passkeyAssertion = buildAssertion("cred_g10_cfo", kpCfo, b05Sha, ++cfoCnt),
                        nowUtc = t0.plusSeconds(27),
                    ),
                )
            }.code,
            "G2-B05: Tampering outcomeWatch must break Card 4 WYSIWYS signature",
        )
        // Clean unmodified request succeeds!
        val okB05 = deskEngine.signOptionsFirstCard(
            OptionsFirstSignRequest(
                entityId = ent, proposalId = propB05.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = propB05.contentSha256!!, attributedPeriod = periodNov,
                moduleId = "FN-01", packId = "vendor.finance.v1", recordType = "fin.ap_voucher", compartmentId = "FINANCE",
                options = listOf(optB05Orig, optB05Decl), chosenOptionCode = "A",
                outcomeWatch = watchB05, rationaleCode = "OPT_REASON",
                passkeyAssertion = buildAssertion("cred_g10_cfo", kpCfo, b05Sha, ++cfoCnt),
                nowUtc = t0.plusSeconds(28),
            ),
        )
        assertEquals("A", okB05.chosenOptionCode)

        // --- G2-B06: Card 2 batch FX conversion, leg-derived authority matrix, and RUNG_1_READ entitlement ---
        deskEngine.configureEntitySplittingCapPolicy(ent, 10_000_000L, 30_000_000L, caller = actors.cfo, nowUtc = t0.plusSeconds(30))
        // (a) USD batch without functional KRW legs -> ERR_FUNCTIONAL_KRW_REQUIRED
        val propB06NoFx = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 5_000_000L, currencyCode = "USD",
                payload = mapOf("counterparty_id" to "V_USD_B06", "currency_code" to "USD"), nowUtc = t0.plusSeconds(31),
            ),
        )
        assertEquals(
            "ERR_FUNCTIONAL_KRW_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.signBatchCard(
                    ent, listOf(BatchItemDecision(propB06NoFx.stagedProposalId!!, "APPROVE", propB06NoFx.contentSha256!!)),
                    actors.cfo, nowUtc = t0.plusSeconds(32),
                )
            }.code,
            "G2-B06: Card 2 USD batch without functional KRW legs must fail closed",
        )
        // (b) USD $50k (5_000_000 cents -> ₩70M functional KRW) MUST trip ₩10M KRW splitting cap!
        val propB06Fx = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 5_000_000L, currencyCode = "USD",
                payload = mapOf("counterparty_id" to "V_USD_B06_FX", "currency_code" to "USD"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5100_EXP", amount = MinorAmount(5_000_000L, "USD", 2), functionalAmount = 70_000_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-5_000_000L, "USD", 2), functionalAmount = -70_000_000L),
                ),
                nowUtc = t0.plusSeconds(33),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signBatchCard(
                    ent, listOf(BatchItemDecision(propB06Fx.stagedProposalId!!, "APPROVE", propB06Fx.contentSha256!!)),
                    actors.cfo, nowUtc = t0.plusSeconds(34),
                )
            }.code,
            "G2-B06: Card 2 USD $50k (₩70M functional) must NOT slip past ₩10M KRW splitting cap",
        )
        // (c) Leg-derived exposure (₩60M) exceeding finMgr b3a_authority_matrix (₩50M) while staged exposure=₩1M -> ERR_EXCEEDS_AUTHORITY_CAP
        deskEngine.configureEntitySplittingCapPolicy(ent, 100_000_000L, 300_000_000L, caller = actors.cfo, counterpartyId = "V_MAT_B06", nowUtc = t0.plusSeconds(35))
        val propB06Mat = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 1_000_000L,
                payload = mapOf("counterparty_id" to "V_MAT_B06"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5100_EXP", amount = MinorAmount(60_000_000L), functionalAmount = 60_000_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-60_000_000L), functionalAmount = -60_000_000L),
                ),
                nowUtc = t0.plusSeconds(36),
            ),
        )
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                deskEngine.signBatchCard(
                    ent, listOf(BatchItemDecision(propB06Mat.stagedProposalId!!, "APPROVE", propB06Mat.contentSha256!!)),
                    actors.finMgr, nowUtc = t0.plusSeconds(37),
                )
            }.code,
            "G2-B06: Card 2 must check leg-derived exposure against b3a_authority_matrix",
        )
        // (d) Module demoted to RUNG_1_READ after staging MUST still be rejected in Card 2 -> ERR_RUNG1_READ_ONLY_FORBIDDEN!
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,'FN-01-DEMOTE','vendor.finance.v1','core','SEAT_FIN_MGR','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
        }
        val propB06Ro = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01-DEMOTE",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 10_000L, payload = mapOf("counterparty_id" to "V_RO_B06"), nowUtc = t0.plusSeconds(38),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("UPDATE public.entitlement_module SET valid_to_seq = 1 WHERE entity_id = ? AND module_id = 'FN-01-DEMOTE' AND valid_to_seq IS NULL").use { ps ->
                ps.setString(1, ent.value); ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,'FN-01-DEMOTE','vendor.finance.v1','core','SEAT_FIN_MGR','LIVE','EXTERNAL_ORACLE','RUNG_1_READ','ORACLE_ELIGIBLE',TRUE,1)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.commit()
        }
        assertEquals(
            "ERR_RUNG1_READ_ONLY_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.signBatchCard(
                    ent, listOf(BatchItemDecision(propB06Ro.stagedProposalId!!, "APPROVE", propB06Ro.contentSha256!!)),
                    actors.cfo, nowUtc = t0.plusSeconds(39),
                )
            }.code,
            "G2-B06: Card 2 must reject modules demoted to RUNG_1_READ",
        )

        // --- G2-B07: Card 1 Art. 398 humanEditedPayload bypass ---
        deskEngine.registerRelatedParty(
            ent, "V_REL_B07", "SEAT_CFO", actors.cfo.personTokenId!!, actors.cfo.principalKeyId!!,
            "DIRECTOR_SPOUSE_OR_KIN", actors.cfo, nowUtc = t0.plusSeconds(40),
        )
        val propB07 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D",
                exposureMinor = 500_000L, payload = mapOf("counterparty_id" to "V_REL_B07", "terms" to "BOARD_APPROVED_V1"), nowUtc = t0.plusSeconds(41),
            ),
        )
        val resB07 = deskEngine.openComm398BoardResolution(ent, propB07.stagedProposalId!!, "V_REL_B07", 500_000L, 3)
        val vDocB07 = ApprovalDeskEngine.buildComm398VoteWysiwysDoc(ent, resB07, propB07.stagedProposalId!!, propB07.contentSha256!!, "V_REL_B07", 500_000L, "KRW", 3)
        val vShaB07 = CanonicalJson.sha256Tagged(vDocB07)
        deskEngine.castComm398BoardVote(ent, resB07, actors.ceo, buildAssertion("cred_g10_ceo", kpCeo, vShaB07, ++ceoCnt), nowUtc = t0.plusSeconds(42))
        deskEngine.castComm398BoardVote(ent, resB07, actors.dir, buildAssertion("cred_g10_dir", kpDir, vShaB07, ++dirCnt), nowUtc = t0.plusSeconds(43))
        val editedB07 = mapOf("counterparty_id" to "V_REL_B07", "terms" to "POST_BOARD_TAMPERED")
        assertEquals(
            "ERR_COMM398_EDIT_REQUIRES_NEW_RESOLUTION",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = propB07.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = propB07.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        humanEditedPayload = editedB07,
                        passkeyAssertion = buildCard1Assertion(ent, propB07.stagedProposalId!!, propB07.contentSha256!!, "cred_g10_fin", kpFin, ++finCnt, 500_000L),
                        nowUtc = t0.plusSeconds(44),
                    ),
                )
            }.code,
            "G2-B07: Card 1 must reject humanEditedPayload on Art. 398 related-party approvals",
        )

        // --- G2-B08: Lane 5B fail-closed quota (no policy row) + cash leg forbidden ---
        val c4CertSha = CanonicalJson.sha256Tagged("g2_b08_cert")
        a04Engine.recordReplayCertificate(ent, "OPS-01", "ops.mro_reclass", "R2D_UNDO_REPLAY", c4CertSha, certifier = actors.cfo, nowUtc = t0.plusSeconds(49))
        val c4StagedB08 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "sys.core", moduleId = "OPS-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "OPS", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("module_id" to "OPS-01", "rollout_week" to 9, "replay_certificate_sha256" to c4CertSha.removePrefix("sha256:")),
                nowUtc = t0.plusSeconds(50),
            ),
        )
        val c4Unlock = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                ent, c4StagedB08.stagedProposalId!!, actors.cfo, expectedContentSha256 = c4StagedB08.contentSha256!!,
                attributedPeriod = periodNov, workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(ent, c4StagedB08.stagedProposalId!!, c4StagedB08.contentSha256!!, "cred_g10_cfo", kpCfo, ++cfoCnt),
                nowUtc = t0.plusSeconds(50).plusMillis(500),
            ),
        )
        deskEngine.configureLane5bRolloutGate(ent, "OPS-01", 9, true, c4CertSha, c4Unlock.t3ActId, true, caller = actors.cfo, nowUtc = t0.plusSeconds(51))
        val revAction = ActionSpecMeta("commercial.v1", "OPS-01", "ops.mro_reclass", "mro_contract_calloff", WorkflowCategory.NON_STATUTORY_TEAM_OPS, isReversibleInternal = true, isBinding = false)
        // No LANE_5B_VELOCITY quota policy row seeded -> MUST fail closed to STAGE_5C_DEPT!
        val routeNoPol = deskEngine.routeAction(
            LaneRouteRequest(ent, actors.agent, revAction, periodNov, amount = MinorAmount(50_000L), nowUtc = t0.plusSeconds(52)),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, routeNoPol.lane, "G2-B08(b): Missing LANE_5B_VELOCITY quota policy must fail closed in routeAction")
        val commitNoPol = deskEngine.commitLane5bReversibleAction(
            ent, actors.agent, revAction, periodNov, MinorAmount(50_000L), compartmentId = "OPS",
            payload = mapOf("k" to "v"), nowUtc = t0.plusSeconds(53),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, commitNoPol.lane, "G2-B08(b): Missing LANE_5B_VELOCITY quota policy must fail closed in commitLane5bReversibleAction")
        assertTrue(commitNoPol.committedEventId == null)
        // Seed active LANE_5B_VELOCITY quota policy, then try cash leg -> ERR_LANE5B_CASH_LEG_FORBIDDEN!
        writeGate.withEntityChainTx(ent, requestedNowUtc = t0.plusSeconds(53)) { tx ->
            tx.registerLifetimeQuotaPolicy("LANE_5B_VELOCITY", "OPS-01", 10_000_000L, "KRW", 0, "STAGE", null, null, 1L, "SLIDING_24H")
        }
        assertEquals(
            "ERR_LANE5B_CASH_LEG_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    ent, actors.agent, revAction, periodNov, MinorAmount(50_000L), compartmentId = "OPS",
                    payload = mapOf("k" to "cash_sneak"),
                    legs = listOf(
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "1030_BANK", amount = MinorAmount(50_000L), functionalAmount = 50_000L, isCashLeg = true),
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "2100_AP", amount = MinorAmount(-50_000L), functionalAmount = -50_000L),
                    ),
                    nowUtc = t0.plusSeconds(54),
                )
            }.code,
            "G2-B08(a): Lane 5B must forbid cash legs",
        )

        // --- G2-B09: Plan-First Tier-A honors STAGE_5C_DEPT, rejects COMMIT_5B, rejects scale-0 leg on scale-2 plan ---
        val (planB09Id, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01", planTier = PlanTier.TIER_A_MANDATE_CHILD,
                planTitleKo = "USD 스케일2 계획", aggregateCap = MinorAmount(100_000L, "USD", 2),
                parentMandateId = "MND_USD_SCALE2", validFromUtc = t0, validToUtc = t0.plusSeconds(86400L * 30L),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_MRO"), 50_000L, 100)),
                interruptTriggers = listOf("FX_SPIKE"), replayVerified = false, attributedPeriod = periodNov, nowUtc = t0.plusSeconds(60),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, planB09Id, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, planB09Id, PlanTier.TIER_A_MANDATE_CHILD, 100_000L, "cred_g10_cfo", kpCfo, ++cfoCnt, actors.cfo),
            nowUtc = t0.plusSeconds(61),
        )
        // (a1) Explicit STAGE_5C_DEPT honored (not promoted to COMMIT_5A)
        val stageRes = deskEngine.executePlanChildStep(
            ent, planB09Id, actors.agent, ApprovalLane.STAGE_5C_DEPT, "CP_MRO", 1_000L, 0,
            attributedPeriod = periodNov, compartmentId = "OPS", stepPayload = mapOf("step" to "stage"),
            legs = listOf(
                LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_EXP", amount = MinorAmount(1_000L, "USD", 2), functionalAmount = 14_000L),
                LedgerLegInput(compartmentId = "OPS", accountOrBinId = "2100_AP", amount = MinorAmount(-1_000L, "USD", 2), functionalAmount = -14_000L),
            ),
            nowUtc = t0.plusSeconds(62),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, stageRes.lane, "G2-B09(a): Tier-A plan must honor explicit STAGE_5C_DEPT")
        assertNotNull(stageRes.committedEventId)
        writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT status FROM public.event WHERE entity_id = ? AND event_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, stageRes.committedEventId)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); assertEquals("STAGED_5C", rs.getString(1), "G2-B09(a): Explicit STAGE_5C_DEPT must NOT commit live 5A event") }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ? AND event_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, stageRes.committedEventId)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); assertEquals(0L, rs.getLong(1), "G2-B09(a): Explicit STAGE_5C_DEPT must write 0 ledger legs") }
            }
        }
        // (a2) Unsupported lane COMMIT_5B rejected
        assertEquals(
            "ERR_PLAN_UNSUPPORTED_LANE",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    ent, planB09Id, actors.agent, ApprovalLane.COMMIT_5B, "CP_MRO", 1_000L, 0,
                    attributedPeriod = periodNov, compartmentId = "OPS", stepPayload = mapOf("step" to "bad_lane"),
                    nowUtc = t0.plusSeconds(63),
                )
            }.code,
            "G2-B09(a): Unsupported lane on executePlanChildStep must fail closed",
        )
        // (b) Scale-0 leg on scale-2 USD plan rejected (prevents 100x cap bypass!)
        assertEquals(
            "ERR_PLAN_CURRENCY_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    ent, planB09Id, actors.agent, ApprovalLane.COMMIT_5A, "CP_MRO", 1_000L, 0,
                    attributedPeriod = periodNov, compartmentId = "OPS", stepPayload = mapOf("step" to "scale_mismatch"),
                    legs = listOf(
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_EXP", amount = MinorAmount(1_000L, "USD", 0), functionalAmount = 1_400_000L),
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "2100_AP", amount = MinorAmount(-1_000L, "USD", 0), functionalAmount = -1_400_000L),
                    ),
                    nowUtc = t0.plusSeconds(64),
                )
            }.code,
            "G2-B09(b): Scale-0 leg on scale-2 plan must fail ERR_PLAN_CURRENCY_MISMATCH",
        )

        // --- G2-B10: r2d unwind CLOSED_CORRECTION_WINDOW CFO 5D+2FA & VAT 10th-of-next-month clock ---
        val octNonVat = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.cfo, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 10, 15), attributedPeriod = periodOct,
                compartmentId = "FINANCE", uiLaneLabel = "DIRECT", payload = mapOf("memo" to "NON_VAT_OCT"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5100_EXP", amount = MinorAmount(100_000L), functionalAmount = 100_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-100_000L), functionalAmount = -100_000L),
                ),
                nowUtc = Instant.parse("2026-10-15T05:00:00Z"),
            ),
        )
        val octVat = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.cfo, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 10, 15), attributedPeriod = periodOct,
                compartmentId = "FINANCE", uiLaneLabel = "DIRECT", payload = mapOf("vat_bearing" to true, "memo" to "VAT_OCT"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5100_EXP", amount = MinorAmount(100_000L), functionalAmount = 100_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "1350_VAT_INPUT", amount = MinorAmount(10_000L), functionalAmount = 10_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-110_000L), functionalAmount = -110_000L),
                ),
                nowUtc = Instant.parse("2026-10-15T06:00:00Z"),
            ),
        )
        // Close 2026-10 to CLOSED_CORRECTION_WINDOW via valid T1 temporal close + supersede
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("UPDATE public.period SET valid_to_seq = 1 WHERE entity_id = ? AND book_id = 'STATUTORY' AND period_id = '2026-10' AND valid_to_seq IS NULL").use { ps ->
                ps.setString(1, ent.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?,?,'STATUTORY','2026-10','2026-10-01'::date,'2026-10-31'::date,'CLOSED_CORRECTION_WINDOW',1)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate()
            }
            conn.commit()
        }
        // (a) Non-CFO unwind on CLOSED_CORRECTION_WINDOW -> ERR_CFO_5D_REQUIRED
        val r2dNonCfo = R2dUnwindRequest(
            entityId = ent, rootEventId = octNonVat.eventId!!, actor = actors.finMgr,
            originalOccurredOn = LocalDate.of(2026, 10, 15), originalAttributedPeriod = periodOct,
            reasonCode = "CORRECTION", nowUtc = t0.plusSeconds(70),
        )
        assertEquals("ERR_CFO_5D_REQUIRED", assertFailsWith<Layer0Error> { deskEngine.executeR2dUnwind(r2dNonCfo) }.code, "G2-B10(a): CLOSED_CORRECTION_WINDOW unwind requires CFO 5D")
        // CFO without passkey -> ERR_2FA_REQUIRED
        val r2dCfoNo2fa = r2dNonCfo.copy(actor = actors.cfo)
        assertEquals("ERR_2FA_REQUIRED", assertFailsWith<Layer0Error> { deskEngine.executeR2dUnwind(r2dCfoNo2fa) }.code, "G2-B10(a): CLOSED_CORRECTION_WINDOW unwind requires WebAuthn 2FA")
        // CFO with valid passkey -> succeeds!
        val (_, r2dSha) = deskEngine.previewR2dUnwindWysiwysDoc(r2dCfoNo2fa)
        val r2dOk = deskEngine.executeR2dUnwind(r2dCfoNo2fa.copy(passkeyAssertion = buildAssertion("cred_g10_cfo", kpCfo, r2dSha, ++cfoCnt)))
        assertEquals("STANDARD_REVERSAL", r2dOk.cardMode)
        // (b) VAT 10th-of-next-month evaluated against GREATEST(authoritativeClockNow, effNow):
        //     Engine clock at 2026-11-15 (> 2026-11-10) MUST block spoofed caller nowUtc = 2026-11-05!
        val nov15Engine = ApprovalDeskEngine(writerPool, writeGate, authService, authorityClock = Clock.fixed(Instant.parse("2026-11-15T00:00:00Z"), ZoneOffset.UTC))
        val vatBackdateReq = R2dUnwindRequest(
            entityId = ent, rootEventId = octVat.eventId!!, actor = actors.cfo,
            originalOccurredOn = LocalDate.of(2026, 10, 15), originalAttributedPeriod = periodOct,
            reasonCode = "VAT_CORRECTION", vatAmendmentGround = VatAmendmentGround.ART70_5_MATERIAL_ERROR,
            nowUtc = Instant.parse("2026-11-05T00:00:00Z"), // Spoofed pre-10th caller clock!
        )
        assertEquals(
            "ERR_ETAX_BACKDATE_FORBIDDEN",
            assertFailsWith<Layer0Error> { nov15Engine.executeR2dUnwind(vatBackdateReq) }.code,
            "G2-B10(b): Spoofed past req.nowUtc must NOT dodge VAT 10th-of-next-month deadline",
        )
    }

    // =========================================================================
    // TEST 11: Grade #2 Majors G2-M02..G2-M11 & Minors G2-m02, G2-m03, G2-m05
    // =========================================================================
    @Test
    fun test11_g2M02_to_g2M11_and_g2m02_to_g2m05_allMajorsAndMinorsLiveProofs() {
        val ent = EntityId("ENT_G2_MAJORS")
        val actors = seedTenant(ent, "g2maj", boardDirectors = true)
        val t0 = Instant.parse("2026-11-15T01:00:00Z")
        val kpCfo = genP256()
        val kpCeo = genP256()
        val kpDir = genP256()
        val kpFin = genP256()
        val kpOps = genP256()
        val kpSso = genP256()
        enrollSelf(ent, "cred_g11_cfo", actors.cfo, kpCfo, t0)
        enrollSelf(ent, "cred_g11_ceo", actors.ceo, kpCeo, t0)
        enrollSelf(ent, "cred_g11_dir", actors.dir, kpDir, t0)
        enrollSelf(ent, "cred_g11_fin", actors.finMgr, kpFin, t0)
        enrollSelf(ent, "cred_g11_ops", actors.opsLead, kpOps, t0)
        var cfoCnt = 0L
        var ceoCnt = 0L
        var dirCnt = 0L
        var finCnt = 0L
        var opsCnt = 0L

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            for (per in listOf("2026-10", "2026-11", "2026-12")) {
                conn.prepareStatement(
                    "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?,?,'STATUTORY',?,?::date,(?::date + interval '1 month - 1 day')::date,'OPEN',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, per)
                    ps.setString(4, "$per-01"); ps.setString(5, "$per-01"); ps.executeUpdate()
                }
            }
            // Add USD authority matrix row (G2-M02 fallback test: must NOT compare USD cap against KRW spend)
            conn.prepareStatement(
                "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,?,?,?,100000000,300000000,'USD',2,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, "SEAT_CFO")
                ps.setString(4, "vendor.finance.v1"); ps.setString(5, "fin.ap_voucher"); ps.executeUpdate()
            }
            // Add CFO2 seat with future effective_from_utc (+10d) for G2-M03! (role_tags=['CFO'] grants CFO read role without adding a 4th board seat)
            conn.prepareStatement(
                "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,'SEAT_CFO_FUTURE',?,'FIN_EXEC','INDIVIDUAL_SEAT',ARRAY['FINANCE','GOV'],ARRAY['CFO'],'ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,'pers_cfo_fut','pkey_cfo_fut','hw_fut','ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,'hold_cfo_fut',?,'SEAT_CFO_FUTURE','pers_cfo_fut','pkey_cfo_fut','PRIMARY',now() + interval '10 days',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.commit()
        }

        // --- G2-M02: Reject unvalidated caller functionalKrwAmount on non-KRW proposal with empty legs ---
        val propM02 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 10), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 100_000_000L, currencyCode = "USD",
                payload = mapOf("counterparty_id" to "V_M02", "currency_code" to "USD"), nowUtc = t0,
            ),
        )
        assertEquals(
            "ERR_FUNCTIONAL_KRW_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = propM02.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = propM02.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        functionalKrwAmount = 1L, // Unvalidated caller spoof!
                        nowUtc = t0.plusSeconds(5),
                    ),
                )
            }.code,
            "G2-M02: Caller-supplied functionalKrwAmount=1L without KRW legs must fail ERR_FUNCTIONAL_KRW_REQUIRED",
        )

        // --- G2-M03: Future effective_from_utc rejected on M4 CFO read & OIDC SSO even with future nowUtc (+20d) ---
        val futureCfo = ActorRef(ActorKind.HUMAN, "human:cfo_fut", "SEAT_CFO_FUTURE", "pers_cfo_fut", "pkey_cfo_fut", hw2faVerified = true)
        val plus20d = Instant.now().plusSeconds(20L * 86400L)
        assertEquals(
            "ERR_M4_CFO_AUTHORITY_REQUIRED",
            assertFailsWith<Layer0Error> { m4Scoreboard.queryComm398PendingQueue(ent, futureCfo, nowUtc = plus20d) }.code,
            "G2-M03: Future effective_from_utc holding must be denied on M4 CFO read even with spoofed future nowUtc",
        )
        val spkiSso = b64(kpSso)
        authService.configureEntitySso(
            ent, "https://idp.g2.kr", "os-g2-aud", spkiSso, caller = actors.cfo,
            samlBridgeOptIn = true, samlIdpEntityId = "https://saml.g2.kr",
            samlIdpPubkeySpkiB64 = spkiSso, samlSpAudience = "https://sp.g2.kr", nowUtc = t0.plusSeconds(10),
        )
        fun signJwt(headerJson: String, payloadJson: String): String {
            val enc = Base64.getUrlEncoder().withoutPadding()
            val input = "${enc.encodeToString(headerJson.toByteArray())}.${enc.encodeToString(payloadJson.toByteArray())}"
            val sig = signP256Der(kpSso, input.toByteArray(StandardCharsets.UTF_8))
            return "$input.${enc.encodeToString(sig)}"
        }
        val nowSec = Instant.now().epochSecond
        val jwtFutureSeat = signJwt(
            """{"alg":"ES256","typ":"JWT"}""",
            """{"iss":"https://idp.g2.kr","aud":"os-g2-aud","sub":"pers_cfo_fut","person_token_id":"pers_cfo_fut","seat_id":"SEAT_CFO_FUTURE","nonce":"n_m03","exp":${nowSec + 600},"nbf":${nowSec - 10}}""",
        )
        assertEquals(
            "ERR_ACTOR_NOT_SEATED_OR_EXPIRED",
            assertFailsWith<Layer0Error> {
                authService.validateOidcIdToken(OidcTokenValidationRequest(ent, jwtFutureSeat, "n_m03", "TLSv1.3", nowUtc = plus20d))
            }.code,
            "G2-M03: OIDC SSO must check effective_from_utc <= clock_timestamp() strictly",
        )

        // --- G2-M04: OIDC non-numeric exp, RFC 7515 crit header, SAML missing SubjectConfirmationData ---
        val jwtBadExp = signJwt(
            """{"alg":"ES256","typ":"JWT"}""",
            """{"iss":"https://idp.g2.kr","aud":"os-g2-aud","sub":"${actors.cfo.personTokenId}","person_token_id":"${actors.cfo.personTokenId}","seat_id":"SEAT_CFO","nonce":"n_m04_exp","exp":"invalid","nbf":${nowSec - 10}}""",
        )
        val badExpErr = assertFailsWith<Layer0Error> {
            authService.validateOidcIdToken(OidcTokenValidationRequest(ent, jwtBadExp, "n_m04_exp", "TLSv1.3"))
        }
        assertEquals("ERR_OIDC_EXPIRED", badExpErr.code, "G2-M04: OIDC non-numeric exp must fail closed")
        assertTrue(badExpErr.message?.contains("non-integral") == true, "G2-M04: Must explicitly reject non-integral exp string")
        val jwtCrit = signJwt(
            """{"alg":"ES256","typ":"JWT","crit":["x-evil-ext"]}""",
            """{"iss":"https://idp.g2.kr","aud":"os-g2-aud","sub":"${actors.cfo.personTokenId}","person_token_id":"${actors.cfo.personTokenId}","seat_id":"SEAT_CFO","nonce":"n_m04_crit","exp":${nowSec + 600},"nbf":${nowSec - 10}}""",
        )
        assertEquals(
            "ERR_OIDC_UNSUPPORTED_CRIT_HEADER",
            assertFailsWith<Layer0Error> {
                authService.validateOidcIdToken(OidcTokenValidationRequest(ent, jwtCrit, "n_m04_crit", "TLSv1.3"))
            }.code,
            "G2-M04: OIDC non-empty crit header must be rejected",
        )
        val samlNoConf = """
            <Assertion ID="id_m04_noconf" xmlns="urn:oasis:names:tc:SAML:2.0:assertion">
              <Issuer>https://saml.g2.kr</Issuer>
              <Subject><NameID>${actors.cfo.personTokenId}</NameID></Subject>
              <Conditions NotBefore="${Instant.now().minusSeconds(60)}" NotOnOrAfter="${Instant.now().plusSeconds(300)}">
                <AudienceRestriction><Audience>https://sp.g2.kr</Audience></AudienceRestriction>
              </Conditions>
              <AttributeStatement><Attribute Name="seat_id"><AttributeValue>SEAT_CFO</AttributeValue></Attribute></AttributeStatement>
            </Assertion>
        """.trimIndent()
        val samlSig = Base64.getEncoder().encodeToString(signP256Der(kpSso, samlNoConf.toByteArray(StandardCharsets.UTF_8)))
        assertEquals(
            "ERR_SAML_RECIPIENT_MISMATCH",
            assertFailsWith<Layer0Error> {
                authService.validateIsolatedSamlAssertion(
                    SamlBridgeValidationRequest(ent, samlNoConf, samlSig, "TLSv1.3", expectedRecipient = "https://sp.g2.kr/acs"),
                )
            }.code,
            "G2-M04: SAML with expectedRecipient and missing SubjectConfirmationData must fail closed",
        )

        // --- G2-M05 + G2-m02 + G3-M03: Recovery holder drift, authoritative clock timelock, microsecond handover, WebAuthn DER-only ---
        assertEquals(
            "ERR_HANDOVER_EFFECTIVE_TIME_TOO_EARLY",
            assertFailsWith<Layer0Error> {
                authService.initiateRecoveryRequest(
                    ent, "REC_CG4_2OF3", "SEAT_OPS_LEAD", "EMERGENCY_SEAT_HANDOVER", "G3_M03_BACKDATE", actors.cfo,
                    nowUtc = t0.plusSeconds(14),
                    newHolderPersonTokenId = actors.staff.personTokenId!!, newHolderPrincipalKeyId = actors.staff.principalKeyId!!,
                    handoverEffectiveFromUtc = t0.plusSeconds(3600),
                )
            }.code,
            "G3-M03: Backdated handoverEffectiveFromUtc before timelock maturity must be rejected",
        )
        val handoverMicrosTs = Instant.now().plusSeconds(25L * 3600L).plusNanos(123_456_789L)
        val rHandover = authService.initiateRecoveryRequest(
            ent, "REC_CG4_2OF3", "SEAT_OPS_LEAD", "EMERGENCY_SEAT_HANDOVER", "M02_MICROS", actors.cfo,
            nowUtc = t0.plusSeconds(14),
            newHolderPersonTokenId = actors.staff.personTokenId!!, newHolderPrincipalKeyId = actors.staff.principalKeyId!!,
            handoverEffectiveFromUtc = handoverMicrosTs,
        )
        assertEquals(handoverMicrosTs.truncatedTo(ChronoUnit.MICROS), rHandover.handoverEffectiveFromUtc, "G2-m02: handoverEffectiveFromUtc must truncate to MICROS")
        val p1363Dummy = ByteArray(64) { 0x11 }
        val rTest = authService.initiateRecoveryRequest(
            ent, "REC_CG4_2OF3", "SEAT_FIN_MGR", "CREDENTIAL_RESET", "M05_DRIFT", actors.cfo,
            nowUtc = t0.plusSeconds(15),
        )
        val rvSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryVoteWysiwysDoc(ent, rTest))
        val badP1363Assert = buildAssertion("cred_g11_cfo", kpCfo, rvSha, ++cfoCnt).copy(signatureDer = p1363Dummy)
        assertEquals(
            "ERR_WEBAUTHN_SIGNATURE_INVALID",
            assertFailsWith<Layer0Error> {
                authService.castRecoveryVote(ent, rTest.requestId, actors.cfo, badP1363Assert, rpId, originUrl, "TLSv1.3", t0.plusSeconds(16))
            }.code,
            "G2-m02: WebAuthn must reject non-DER 64-byte P1363 signatures",
        )
        authService.castRecoveryVote(ent, rTest.requestId, actors.cfo, buildAssertion("cred_g11_cfo", kpCfo, rvSha, ++cfoCnt), rpId, originUrl, "TLSv1.3", t0.plusSeconds(17))
        val rReady = authService.castRecoveryVote(ent, rTest.requestId, actors.ceo, buildAssertion("cred_g11_ceo", kpCeo, rvSha, ++ceoCnt), rpId, originUrl, "TLSv1.3", t0.plusSeconds(18))
        val reSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(ent, rTest))
        assertEquals(
            "ERR_RECOVERY_TIMELOCK_ACTIVE",
            assertFailsWith<Layer0Error> {
                authService.executeRecoveryAfterTimelock(
                    ent, rTest.requestId, actors.dir, periodNov,
                    buildAssertion("cred_g11_dir", kpDir, reSha, ++dirCnt), tlsVersion = "TLSv1.3",
                    nowUtc = Instant.now().plusSeconds(26L * 3600L),
                )
            }.code,
            "G2-M05: Spoofed future req.nowUtc must NOT bypass 24h recovery timelock",
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("UPDATE public.t1_seat_holding SET valid_to_seq = 999 WHERE entity_id = ? AND seat_id = 'SEAT_FIN_MGR' AND valid_to_seq IS NULL").use { ps ->
                ps.setString(1, ent.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,'pers_replacement','pkey_replacement','hw_rep','ACTIVE',999)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,'hold_rep_fin',?,'SEAT_FIN_MGR','pers_replacement','pkey_replacement','PRIMARY','2026-01-01T00:00:00Z'::timestamptz,999)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate()
            }
            conn.commit()
        }
        val postM05Auth = T1AuthAndRecoveryService(writerPool, authorityClock = Clock.fixed(rReady.executableAfterUtc!!.plusSeconds(60), ZoneOffset.UTC))
        assertEquals(
            "ERR_RECOVERY_TARGET_HOLDER_DRIFTED",
            assertFailsWith<Layer0Error> {
                postM05Auth.executeRecoveryAfterTimelock(
                    ent, rTest.requestId, actors.dir, periodNov,
                    buildAssertion("cred_g11_dir", kpDir, reSha, ++dirCnt), tlsVersion = "TLSv1.3",
                    nowUtc = rReady.executableAfterUtc!!.plusSeconds(60),
                )
            }.code,
            "G2-M05: CREDENTIAL_RESET must reject target holder drift instead of revoking replacement holder",
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("UPDATE public.t1_seat_holding SET valid_to_seq = 1000 WHERE entity_id = ? AND seat_id = 'SEAT_FIN_MGR' AND valid_to_seq IS NULL").use { ps ->
                ps.setString(1, ent.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,'hold_restore_fin',?,'SEAT_FIN_MGR',?,?,'PRIMARY','2026-01-01T00:00:00Z'::timestamptz,1000)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setString(3, actors.finMgr.personTokenId!!); ps.setString(4, actors.finMgr.principalKeyId!!); ps.executeUpdate()
            }
            conn.commit()
        }

        // --- G2-M06: Future T3 chain seal (+35d) cannot age wall-clock spend out of rolling 24h/30d window ---
        // (Use dedicated tenant ENT_G2_M06 so advancing its monotonic T3 clock +35d does not shift ENT_G2_MAJORS's clock!)
        val entM06 = EntityId("ENT_G2_M06")
        val m06Actors = seedTenant(entM06, "g2m06")
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?,?,'STATUTORY','2026-11','2026-11-01'::date,'2026-11-30'::date,'OPEN',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entM06.value); ps.executeUpdate() }
        }
        deskEngine.configureEntitySplittingCapPolicy(entM06, 10_000_000L, 30_000_000L, caller = m06Actors.cfo, counterpartyId = "V_M06", nowUtc = Instant.now())
        val pM06_1 = writeGate.submit(
            SubmitBundle(
                entityId = entM06, actor = m06Actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 9_000_000L, payload = mapOf("counterparty_id" to "V_M06"), nowUtc = Instant.now(),
            ),
        )
        deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entM06, pM06_1.stagedProposalId!!, m06Actors.cfo, expectedContentSha256 = pM06_1.contentSha256!!,
                attributedPeriod = periodNov, workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = Instant.now(),
            ),
        )
        writeGate.submit(
            SubmitBundle(
                entityId = entM06, actor = m06Actors.cfo, packId = "sys.core", moduleId = "FN-01",
                recordType = "sys.future_seal_probe", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "GOV", uiLaneLabel = "DIRECT", payload = mapOf("probe" to true),
                nowUtc = Instant.now().plusSeconds(35L * 86400L),
            ),
        )
        val pM06_2 = writeGate.submit(
            SubmitBundle(
                entityId = entM06, actor = m06Actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 2_000_000L, payload = mapOf("counterparty_id" to "V_M06"), nowUtc = Instant.now(),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entM06, pM06_2.stagedProposalId!!, m06Actors.cfo, expectedContentSha256 = pM06_2.contentSha256!!,
                        attributedPeriod = periodNov, workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = Instant.now(),
                    ),
                )
            }.code,
            "G2-M06: Future T3 chain seal (+35d) must NOT age real-time wall-clock spend out of rolling anti-splitting window",
        )

        // --- G2-M07: Departed board director vote excluded at sign time & View 4 ---
        deskEngine.registerRelatedParty(ent, "V_REL_M07", "SEAT_CFO", actors.cfo.personTokenId!!, actors.cfo.principalKeyId!!, "DIRECTOR_SPOUSE_OR_KIN", actors.cfo, nowUtc = Instant.now())
        val propM07 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D",
                exposureMinor = 500_000L, payload = mapOf("counterparty_id" to "V_REL_M07"), nowUtc = Instant.now(),
            ),
        )
        val resM07 = deskEngine.openComm398BoardResolution(ent, propM07.stagedProposalId!!, "V_REL_M07", 500_000L, 3)
        val vShaM07 = CanonicalJson.sha256Tagged(ApprovalDeskEngine.buildComm398VoteWysiwysDoc(ent, resM07, propM07.stagedProposalId!!, propM07.contentSha256!!, "V_REL_M07", 500_000L, "KRW", 3))
        deskEngine.castComm398BoardVote(ent, resM07, actors.ceo, buildAssertion("cred_g11_ceo", kpCeo, vShaM07, ++ceoCnt), nowUtc = Instant.now())
        deskEngine.castComm398BoardVote(ent, resM07, actors.dir, buildAssertion("cred_g11_dir", kpDir, vShaM07, ++dirCnt), nowUtc = Instant.now())
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement("UPDATE public.t1_seat_holding SET valid_to_seq = 1 WHERE entity_id = ? AND seat_id = 'SEAT_DIR_IND' AND valid_to_seq IS NULL").use { ps ->
                ps.setString(1, ent.value); ps.executeUpdate()
            }
        }
        assertEquals(
            "ERR_COMM398_QUORUM_UNMET",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        ent, propM07.stagedProposalId!!, actors.finMgr, expectedContentSha256 = propM07.contentSha256!!,
                        attributedPeriod = periodNov, workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        passkeyAssertion = buildCard1Assertion(ent, propM07.stagedProposalId!!, propM07.contentSha256!!, "cred_g11_fin", kpFin, ++finCnt, 500_000L),
                        nowUtc = Instant.now(),
                    ),
                )
            }.code,
            "G2-M07: Departed director's prior Art. 398 vote must be excluded at sign time",
        )
        val comm398Rows = m4Scoreboard.queryComm398PendingQueue(ent, actors.cfo)
        assertTrue(comm398Rows.none { it.resolutionId == resM07 && it.validDisinterestedApprovals >= 2 }, "G2-M07: View 4 must not count departed director vote")

        // --- G2-M08: (a) First State(iii) recall alert, (b) non-cash POPBILL_ETAX outbox allowed, (c) target_book_periods in WYSIWYS, (d) unreversed child still unwindable ---
        val parentCash = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.cfo, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", uiLaneLabel = "DIRECT", payload = mapOf("m08" to "parent_cash"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(300_000L), functionalAmount = 300_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "1030_BANK", amount = MinorAmount(-300_000L), functionalAmount = -300_000L, isCashLeg = true),
                ),
                queueOutboxExportKey = "idem_cms_m08", queueOutboxChannel = "CMS_BANK_PAYOUT",
                nowUtc = Instant.now(),
            ),
        )
        val childNonCashEventId = writeGate.withEntityChainTx(ent, requestedNowUtc = Instant.now()) { tx ->
            tx.commitEventWithAct(
                actKind = "COMMIT:DIRECT", outcome = "COMMITTED", uiLaneLabel = "DIRECT", authorityBasis = "DIRECT_COMMIT",
                actor = actors.cfo, occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                bookId = "STATUTORY", packId = "vendor.finance.v1", recordType = "fin.ap_voucher",
                recordId = UUID.randomUUID(), status = "POSTED", compartmentId = "FINANCE",
                parentEventId = parentCash.eventId,
                payloadJson = CanonicalJson.serialize(mapOf("m08" to "child_noncash")),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5100_EXP", amount = MinorAmount(100_000L), functionalAmount = 100_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-100_000L), functionalAmount = -100_000L),
                ),
            ).eventId
        }
        val nonCashOutboxEvt = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.cfo, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", uiLaneLabel = "DIRECT", payload = mapOf("m08" to "popbill_only"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5100_EXP", amount = MinorAmount(50_000L), functionalAmount = 50_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2100_AP", amount = MinorAmount(-50_000L), functionalAmount = -50_000L),
                ),
                queueOutboxExportKey = "idem_pop_m08", queueOutboxChannel = "POPBILL_ETAX_SL03",
                nowUtc = Instant.now(),
            ),
        )
        // Dispatch both outbox items cleanly via WriteGate!
        repeat(2) {
            val ob = writeGate.outboxClaim(ent, "w-m08")!!
            writeGate.outboxFinalize(ob.outboxId, "w-m08", ob.dispatchAttempts, "DISPATCHED", mapOf("ref" to "M08"))
        }
        val m08HardReq = R2dUnwindRequest(
            entityId = ent, rootEventId = parentCash.eventId!!, actor = actors.cfo,
            originalOccurredOn = LocalDate.of(2026, 11, 15), originalAttributedPeriod = periodNov,
            reasonCode = "DUP_PAY", forcePostCmsRecoveryMode = false,
        )
        assertEquals("ERR_UNWIND_CASH_ALREADY_DISPATCHED", assertFailsWith<Layer0Error> { deskEngine.executeR2dUnwind(m08HardReq) }.code)
        assertEquals("ERR_UNWIND_CASH_ALREADY_DISPATCHED", assertFailsWith<Layer0Error> { deskEngine.executeR2dUnwind(m08HardReq) }.code)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            conn.prepareStatement("SELECT COUNT(*), COUNT(unwind_ref) FROM approval_desk.r2d_bank_recall_alert WHERE entity_id = ? AND root_ref = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, parentCash.eventId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(1L, rs.getLong(1), "G2-M08(a): First State(iii) block must persist exactly 1 deduplicated recall alert")
                    assertEquals(0L, rs.getLong(2), "G2-M08(a): Pre-unwind alert has NULL unwind_ref")
                }
            }
            conn.rollback()
        }
        val popRes = deskEngine.executeR2dUnwind(
            R2dUnwindRequest(
                entityId = ent, rootEventId = nonCashOutboxEvt.eventId!!, actor = actors.cfo,
                originalOccurredOn = LocalDate.of(2026, 11, 15), originalAttributedPeriod = periodNov,
                reasonCode = "NONCASH_OUTBOX_OK",
            ),
        )
        assertEquals("STANDARD_REVERSAL", popRes.cardMode, "G2-M08(b): Non-cash POPBILL_ETAX_SL03 outbox must not block standard reversal")
        val postCmsReq = m08HardReq.copy(forcePostCmsRecoveryMode = true)
        val (cmsWysiwys, cmsSha) = deskEngine.previewR2dUnwindWysiwysDoc(postCmsReq)
        assertTrue(cmsWysiwys.contains("\"target_book_periods\""), "G2-M08(c): R2D WYSIWYS must bind downstream per-book target_book_periods")
        val cmsRes = deskEngine.executeR2dUnwind(postCmsReq.copy(passkeyAssertion = buildAssertion("cred_g11_cfo", kpCfo, cmsSha, ++cfoCnt)))
        assertEquals("POST_CMS_RECOVERY_5D", cmsRes.cardMode)
        val childRes = deskEngine.executeR2dUnwind(
            R2dUnwindRequest(
                entityId = ent, rootEventId = childNonCashEventId, actor = actors.cfo,
                originalOccurredOn = LocalDate.of(2026, 11, 15), originalAttributedPeriod = periodNov,
                reasonCode = "CHILD_AFTER_CMS",
            ),
        )
        assertEquals("STANDARD_REVERSAL", childRes.cardMode, "G2-M08(d): Unreversed non-cash child must remain unwindable after parent POST_CMS_RECOVERY_5D")

        // --- G2-M09 + G2-m03 + G2-m05 (scheduler): KST digest urgency/provenance + ignored cards dedup conflict ---
        val p0Prop = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 10_000L, payload = mapOf("k" to "p0"), nowUtc = Instant.now(),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement("UPDATE public.staged_proposal SET urgency_tier = 'STATUTORY_DEADLINE' WHERE entity_id = ? AND proposal_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, p0Prop.stagedProposalId!!); ps.executeUpdate()
            }
        }
        val unvRoutineIds = (1..4).map { idx ->
            writeGate.submit(
                SubmitBundle(
                    entityId = ent, actor = actors.agent, packId = "vendor.finance.v1", moduleId = "FN-01",
                    recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                    compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                    exposureMinor = 10_000L, payload = mapOf("k" to "unv_$idx"),
                    taint = TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED, verified = false, fenceTags = listOf("STAGED_UNVERIFIED")),
                    nowUtc = Instant.now(),
                ),
            ).stagedProposalId!!
        }
        assertEquals(
            "ERR_DIGEST_CANDIDATE_UNAUTHORIZED",
            assertFailsWith<Layer0Error> {
                deskEngine.buildKstDigestBatch(ent, "SEAT_CFO", actors.cfo, unverifiedCandidateIds = listOf(p0Prop.stagedProposalId!!))
            }.code,
            "G2-M09: P0 STATUTORY_DEADLINE proposal must be rejected if passed in unverifiedCandidateIds",
        )
        val badSched = ActorRef(ActorKind.SYSTEM_SCHEDULER, "evil:spoof_sched")
        assertEquals(
            "ERR_DIGEST_UNAUTHORIZED",
            assertFailsWith<Layer0Error> { deskEngine.buildKstDigestBatch(ent, "SEAT_CFO", badSched) }.code,
            "G2-m05: Malformed SYSTEM_SCHEDULER must be rejected on buildKstDigestBatch",
        )
        assertEquals(
            "ERR_IGNORED_CARDS_UNAUTHORIZED",
            assertFailsWith<Layer0Error> {
                deskEngine.recordIgnoredCardsAggregate(ent, LocalDate.of(2026, 11, 15), "FN-01", UrgencyTier.ROUTINE, CardPattern.STANDARD, 1, badSched, "dup_bad_sched")
            }.code,
            "G2-m05: Malformed SYSTEM_SCHEDULER must be rejected on recordIgnoredCardsAggregate",
        )
        val validSched = ActorRef(ActorKind.SYSTEM_SCHEDULER, "scheduler:kst_digest")
        val digest = deskEngine.buildKstDigestBatch(ent, "SEAT_CFO", validSched, unverifiedCandidateIds = unvRoutineIds)
        assertTrue(p0Prop.stagedProposalId!! in digest.immediateP0Cards, "G2-M09: P0 must always route immediately")
        assertEquals(3, digest.unverifiedCandidatesIncluded.size, "G2-M09: Routine STAGED_UNVERIFIED capped at 3")
        assertTrue(deskEngine.recordIgnoredCardsAggregate(ent, LocalDate.of(2026, 11, 15), "FN-01", UrgencyTier.ROUTINE, CardPattern.STANDARD, 2, validSched, "dedup_m03_key"))
        assertFalse(deskEngine.recordIgnoredCardsAggregate(ent, LocalDate.of(2026, 11, 15), "FN-01", UrgencyTier.ROUTINE, CardPattern.STANDARD, 2, validSched, "dedup_m03_key"))
        assertEquals(
            "ERR_IGNORED_DEDUP_CONFLICT",
            assertFailsWith<Layer0Error> {
                deskEngine.recordIgnoredCardsAggregate(ent, LocalDate.of(2026, 11, 15), "FN-01", UrgencyTier.ROUTINE, CardPattern.STANDARD, 9, validSched, "dedup_m03_key")
            }.code,
            "G2-m03: Conflicting payload on same dedupKey must throw ERR_IGNORED_DEDUP_CONFLICT",
        )

        // --- G2-M10 + G2-M11(e) + G2-m05 (previewGraduationWysiwysDoc): Full A-04 hardening + View 5 NUMERIC(38,0) ---
        assertEquals(
            "ERR_A04_CERT_SHA_INVALID",
            assertFailsWith<Layer0Error> {
                a04Engine.recordReplayCertificate(ent, "MF-01", "mf01.internal_wo_resequence", "R2D_UNDO_REPLAY", "not-a-sha", "MND_CG4_MF01", actors.cfo)
            }.code,
            "G2-M10: Malformed replay certificate SHA must fail",
        )
        assertEquals(
            "ERR_A04_MANDATE_REQUIRED",
            assertFailsWith<Layer0Error> {
                a04Engine.recordReplayCertificate(ent, "MF-01", "mf01.internal_wo_resequence", "R2D_UNDO_REPLAY", "sha256:" + "b".repeat(64), null, actors.cfo)
            }.code,
            "G2-M10: OUTCOME_GATED_CRUTCH replay certificate must bind non-null mandateId",
        )
        assertEquals(
            "ERR_A04_GRADUATION_BAR_UNMET",
            assertFailsWith<Layer0Error> {
                a04Engine.previewGraduationWysiwysDoc(
                    A04GraduationRequest(ent, "MF-01", "mf01.internal_wo_resequence", "MND_CG4_MF01", actors.staff, actors.cfo, periodNov, r2dUndoReplayPassed = true, twelveMonthReplayPassed = true),
                )
            }.code,
            "G2-m05: Non-owner actor must be rejected on previewGraduationWysiwysDoc",
        )
        // Seed 200 KRW outcomes across 65 calendar days with ONLY 9 KRW upper-band (< 10 required) + 10 USD upper-band!
        val settledEvt0 = UUID.randomUUID()
        val a04BaseDate = LocalDate.of(2026, 11, 15)
        for (i in 0 until 200) {
            val evtId = if (i == 0) settledEvt0 else UUID.randomUUID()
            val settledOn = a04BaseDate.minusDays(65L - (i.toLong() * 65L) / 200L)
            a04Engine.recordSettledOutcome(
                ent, "MF-01", "mf01.internal_wo_resequence", "div_${(i % 20) + 1}",
                exposureMinor = if (i < 9) 1_500_000L else 400_000L, settledOn = settledOn,
                eventId = evtId, currencyCode = "KRW",
            )
        }
        for (j in 1..10) {
            a04Engine.recordSettledOutcome(
                ent, "MF-01", "mf01.internal_wo_resequence", "div_usd_$j", 1_500_000L,
                a04BaseDate.minusDays(j.toLong()), currencyCode = "USD",
            )
        }
        for (kind in listOf("R2D_UNDO_REPLAY", "TWELVE_MONTH_REPLAY")) {
            a04Engine.recordReplayCertificate(ent, "MF-01", "mf01.internal_wo_resequence", kind, "sha256:" + "c".repeat(64), "MND_CG4_MF01", actors.cfo)
        }
        // G2-M10: Blind check with defect_count = 1 & passed = true MUST NOT satisfy graduation!
        a04Engine.recordBlindCheck(
            ent, "MF-01", "mf01.internal_wo_resequence", "QUARTERLY_N15_EXPERT_DRIFT",
            sampleSize = 15, defectCount = 1, trapSuiteSize = 50, trapSuitePassed = true, passed = true,
            checkedAtUtc = Instant.parse("2026-11-12T00:00:00Z"), reviewerSeatId = "SEAT_CFO",
        )
        val gradBase = A04GraduationRequest(
            ent, "MF-01", "mf01.internal_wo_resequence", "MND_CG4_MF01", actors.opsLead, actors.cfo, periodNov,
            r2dUndoReplayPassed = true, twelveMonthReplayPassed = true, nowUtc = Instant.parse("2026-11-15T02:00:00Z"),
        )
        val (_, gradShaDefect) = a04Engine.previewGraduationWysiwysDoc(gradBase)
        assertEquals(
            "ERR_A04_GRADUATION_BAR_UNMET",
            assertFailsWith<Layer0Error> {
                a04Engine.graduateActionSpec(
                    gradBase.copy(
                        ownerPasskeyAssertion = buildAssertion("cred_g11_ops", kpOps, gradShaDefect, ++opsCnt),
                        cfoPasskeyAssertion = buildAssertion("cred_g11_cfo", kpCfo, gradShaDefect, ++cfoCnt),
                    ),
                )
            }.code,
            "G2-M10: Blind check with defect_count > 0 must be rejected even if passed = true",
        )
        a04Engine.recordBlindCheck(
            ent, "MF-01", "mf01.internal_wo_resequence", "QUARTERLY_N15_EXPERT_DRIFT",
            sampleSize = 15, defectCount = 0, trapSuiteSize = 50, trapSuitePassed = true, passed = true,
            checkedAtUtc = Instant.parse("2026-11-13T00:00:00Z"), reviewerSeatId = "SEAT_CFO",
        )
        // Still only 9 KRW upper-band (+ 10 USD upper-band) -> MUST still fail ERR_A04_GRADUATION_BAR_UNMET (currency-pure stratification)!
        val (_, gradShaUsdSpoof) = a04Engine.previewGraduationWysiwysDoc(gradBase)
        assertEquals(
            "ERR_A04_GRADUATION_BAR_UNMET",
            assertFailsWith<Layer0Error> {
                a04Engine.graduateActionSpec(
                    gradBase.copy(
                        ownerPasskeyAssertion = buildAssertion("cred_g11_ops", kpOps, gradShaUsdSpoof, ++opsCnt),
                        cfoPasskeyAssertion = buildAssertion("cred_g11_cfo", kpCfo, gradShaUsdSpoof, ++cfoCnt),
                    ),
                )
            }.code,
            "G2-M10: Foreign USD outcomes must NOT satisfy KRW upper-band stratification",
        )
        // Add 10th KRW upper-band outcome -> now bar is met, so missing ownerPasskeyAssertion MUST fail ERR_2FA_REQUIRED!
        a04Engine.recordSettledOutcome(
            ent, "MF-01", "mf01.internal_wo_resequence", "div_10_krw", 1_500_000L,
            a04BaseDate.minusDays(1), currencyCode = "KRW",
        )
        val (_, gradSha2) = a04Engine.previewGraduationWysiwysDoc(gradBase)
        assertEquals(
            "ERR_2FA_REQUIRED",
            assertFailsWith<Layer0Error> {
                a04Engine.graduateActionSpec(
                    gradBase.copy(
                        ownerPasskeyAssertion = null,
                        cfoPasskeyAssertion = buildAssertion("cred_g11_cfo", kpCfo, gradSha2, ++cfoCnt),
                    ),
                )
            }.code,
            "G2-M10: A-04 graduation must require cryptographic ownerPasskeyAssertion in addition to CFO",
        )
        a04Engine.graduateActionSpec(
            gradBase.copy(
                ownerPasskeyAssertion = buildAssertion("cred_g11_ops", kpOps, gradSha2, ++opsCnt),
                cfoPasskeyAssertion = buildAssertion("cred_g11_cfo", kpCfo, gradSha2, ++cfoCnt),
            ),
        )
        // G2-M11(d) + G3-B05(c) crutch per-step graduation check: ungraduated sibling actionSpec on MF-01 fails graduation check!
        val ungradPlanErr = assertFailsWith<Layer0Error> {
            deskEngine.stagePlanFirstCard(
                PlanFirstRequest(
                    entityId = ent, proposer = actors.opsLead, moduleId = "MF-01", planTier = PlanTier.TIER_A_MANDATE_CHILD,
                    planTitleKo = "MF-01 미졸업 단계", aggregateCap = MinorAmount(5_000_000L),
                    parentMandateId = "MND_CG4_MF01", validFromUtc = t0, validToUtc = Instant.parse("2026-12-30T00:00:00Z"),
                    allowedSteps = listOf(PlanAllowedStep("manufacturing.v1", "mf01.internal_wo_resequence", null, listOf("CP_MRO"), 1_000_000L, 100, actionSpec = "mf01.UNGRADUATED_SPEC")),
                    interruptTriggers = listOf("DRIFT"), replayVerified = false, attributedPeriod = periodNov, nowUtc = Instant.now(),
                ),
            )
        }
        assertEquals("ERR_A04_GRADUATION_BAR_UNMET", ungradPlanErr.code, "G2-M11(d)/G3-B05(c): Tier-A plan on crutch module must verify per-step actionSpec graduation")
        assertTrue(ungradPlanErr.message?.contains("mf01.UNGRADUATED_SPEC") == true)
        // G2-M10: Post-settlement reversal appends cleanly into crutch_outcome_reversal_obs; erasure throws ERR_A04_OUTCOME_CONFLICT!
        val todayKst = LocalDate.now(kst)
        val postSettleEvt = UUID.randomUUID()
        a04Engine.recordSettledOutcome(
            ent, "MF-01", "mf01.internal_wo_resequence", "div_post_settle",
            exposureMinor = 1_500_000L, settledOn = todayKst,
            hadReversal = false, reversalWonMinor = 0L, eventId = postSettleEvt, currencyCode = "KRW",
        )
        a04Engine.recordSettledOutcome(
            ent, "MF-01", "mf01.internal_wo_resequence", "div_post_settle",
            exposureMinor = 1_500_000L, settledOn = todayKst,
            hadReversal = true, reversalWonMinor = Long.MAX_VALUE - 5L, eventId = postSettleEvt, currencyCode = "KRW",
        )
        assertEquals(
            "ERR_A04_OUTCOME_CONFLICT",
            assertFailsWith<Layer0Error> {
                a04Engine.recordSettledOutcome(
                    ent, "MF-01", "mf01.internal_wo_resequence", "div_post_settle",
                    exposureMinor = 1_500_000L, settledOn = todayKst,
                    hadReversal = false, reversalWonMinor = 0L, eventId = postSettleEvt, currencyCode = "KRW",
                )
            }.code,
            "G2-M10: Attempting to erase a recorded reversal must throw ERR_A04_OUTCOME_CONFLICT",
        )
        // G2-M11(e): Second huge reversal -> M4 View 5 sums crutch_outcome_reversal_obs + crutch_settled_outcome as exact BigInteger > Long.MAX_VALUE!
        a04Engine.recordSettledOutcome(
            ent, "MF-01", "mf01.internal_wo_resequence", "div_overflow",
            exposureMinor = 1_500_000L, settledOn = todayKst,
            hadReversal = true, reversalWonMinor = Long.MAX_VALUE - 5L, eventId = UUID.randomUUID(), currencyCode = "KRW",
        )
        val m4A04 = m4Scoreboard.queryA04ModuleRungStatus(ent, actors.cfo).first { it.moduleId == "MF-01" }
        val expectedWideSum = BigInteger.valueOf(Long.MAX_VALUE - 5L).multiply(BigInteger.TWO)
        assertEquals(expectedWideSum, m4A04.reversals30dWonMinorExact, "G2-M11(e): View 5 NUMERIC(38,0) must return exact sum > Long.MAX_VALUE without overflow")

        // --- G2-M11(a,b,c,d) & G2-m05 (previewPlanFirstWysiwysDoc) ---
        // (a) Card 5T rejects split JSON objects (must co-locate contract, party, and amended_amount_minor in a single JSON object)!
        val splitAmendStaged = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "commercial.v1", moduleId = "OPS-01",
                recordType = "ops.contract_amend", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "OPS", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf(
                    "parts" to listOf(
                        mapOf("contract_id" to "MSA-M11", "party_id" to "P-M11"),
                        mapOf("amended_amount_minor" to 500_000L),
                    ),
                ),
                nowUtc = Instant.now(),
            ),
        )
        val splitAmendSign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                ent, splitAmendStaged.stagedProposalId!!, actors.cfo, expectedContentSha256 = splitAmendStaged.contentSha256!!,
                attributedPeriod = periodNov, workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(ent, splitAmendStaged.stagedProposalId!!, splitAmendStaged.contentSha256!!, "cred_g11_cfo", kpCfo, ++cfoCnt),
            ),
        )
        assertEquals(
            "ERR_5T_SIGNED_AMENDMENT_INVALID",
            assertFailsWith<Layer0Error> {
                deskEngine.recordTruthConflict5T(
                    ent, "OPS", "MSA-M11", "P-M11", "MANUAL_FORM", OriginTaint.INTERNAL_TRUSTED,
                    signedAmountMinor = 400_000L, claimedAmountMinor = 500_000L,
                    claimSummaryKo = "분할 JSON 위조 시도", disposition = TruthConflictDisposition.HONOR_AS_SIGNED_AMENDMENT,
                    rationaleCode = "SPLIT_CHECK", actor = actors.cfo, signedAmendmentActId = splitAmendSign.t3ActId,
                )
            }.code,
            "G2-M11(a): Card 5T must require co-located (contract, party, amount) object in signed amendment",
        )
        // (b) C4 unlock reads committed public.event.payload_json (not stale pre-edit staged_proposal)!
        val c4StagedM11 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "sys.core", moduleId = "FN-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("module_id" to "FN-01", "rollout_week" to 9, "replay_certificate_sha256" to "sha256:g2_m11_d"),
                nowUtc = Instant.now(),
            ),
        )
        val editedCertSha = CanonicalJson.sha256Tagged("g2_m11_e")
        a04Engine.recordReplayCertificate(ent, "FN-01", "ap.internal_reclass", "R2D_UNDO_REPLAY", editedCertSha, certifier = actors.cfo, nowUtc = Instant.now())
        val c4EditedPayload = mapOf("module_id" to "FN-01", "rollout_week" to 9, "replay_certificate_sha256" to editedCertSha.removePrefix("sha256:"))
        val c4EditDoc = CanonicalJson.serialize(
            linkedMapOf<String, Any?>(
                "schema" to "SignerSawCanonicalDoc_V1",
                "entity_id" to ent.value,
                "proposal_id" to c4StagedM11.stagedProposalId!!.toString(),
                "proposal_content_sha256" to c4StagedM11.contentSha256!!,
                "edited_payload_sha256" to CanonicalJson.sha256Tagged(CanonicalJson.serialize(c4EditedPayload)),
                "card_pattern" to CardPattern.STANDARD.sanitizerType,
                "exposure_minor" to 0L,
                "currency_code" to "KRW",
                "high_risk_confirmations" to HighRiskConfirmations().toCanonicalMap(),
                "rationale_code" to "EDIT_CERT",
                "precedent_rule_ko" to null,
                "precedent_valid_to_kst" to null,
            ),
        )
        val c4SignM11 = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                ent, c4StagedM11.stagedProposalId!!, actors.cfo, expectedContentSha256 = c4StagedM11.contentSha256!!,
                attributedPeriod = periodNov, workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                humanEditedPayload = c4EditedPayload, rationaleCode = "EDIT_CERT",
                passkeyAssertion = buildAssertion("cred_g11_cfo", kpCfo, CanonicalJson.sha256Tagged(c4EditDoc), ++cfoCnt),
            ),
        )
        assertEquals(
            "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.configureLane5bRolloutGate(ent, "FN-01", 9, true, "sha256:g2_m11_d", c4SignM11.t3ActId, true, caller = actors.cfo)
            }.code,
            "G2-M11(b): Stale pre-edit staged_proposal cert SHA must fail against committed event.payload_json",
        )
        deskEngine.configureLane5bRolloutGate(ent, "FN-01", 9, true, editedCertSha, c4SignM11.t3ActId, true, caller = actors.cfo)
        // (c) Generic signSingleItemCard rejects staged sys.execution_plan proposal!
        val (planM11Id, planM11PropId) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01", planTier = PlanTier.TIER_A_MANDATE_CHILD,
                planTitleKo = "M11 검증 계획", aggregateCap = MinorAmount(5_000_000L),
                parentMandateId = "MND_CG4_ITEM_LOCKED", validFromUtc = t0, validToUtc = Instant.parse("2026-12-30T00:00:00Z"),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_MRO"), 2_000_000L, 100, allowedItemIds = listOf("ITEM_ALLOWED_001"), actionSpec = "mro_contract_calloff")),
                interruptTriggers = listOf("PRICE_SPIKE"), replayVerified = false, attributedPeriod = periodNov, nowUtc = Instant.now(),
            ),
        )
        val planPropSha = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT proposal_content_sha256 FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, planM11PropId)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
        }
        assertEquals(
            "ERR_USE_DEDICATED_CARD_ENDPOINT",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        ent, planM11PropId, actors.cfo, expectedContentSha256 = planPropSha,
                        attributedPeriod = periodNov, workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                    ),
                )
            }.code,
            "G2-M11(c): signSingleItemCard must reject sys.execution_plan proposals",
        )
        // G2-m05: previewPlanFirstWysiwysDoc rejects actor lacking OPS compartment (finMgr only has FINANCE)
        assertEquals(
            "ERR_COMPARTMENT_ACCESS_DENIED",
            assertFailsWith<Layer0Error> { deskEngine.previewPlanFirstWysiwysDoc(ent, planM11Id, actors.finMgr) }.code,
            "G2-m05: previewPlanFirstWysiwysDoc must enforce compartment authorization",
        )
        // (d) Approve planM11Id (parentMandateId = MND_CG4_ITEM_LOCKED with approved_item_ids = ['ITEM_ALLOWED_001'])
        deskEngine.approvePlanFirstCard(
            ent, planM11Id, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, planM11Id, PlanTier.TIER_A_MANDATE_CHILD, 5_000_000L, "cred_g11_cfo", kpCfo, ++cfoCnt, actors.cfo),
        )
        // Disable shadow-year simulation so Tier-A 5A child commits live and debits both EXECUTION_PLAN + BLANKET_MANDATE quotas!
        deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, caller = actors.cfo)
        val okChild = deskEngine.executePlanChildStep(
            ent, planM11Id, actors.agent, ApprovalLane.COMMIT_5A, "CP_MRO", 250_000L, 0,
            attributedPeriod = periodNov, compartmentId = "OPS", stepPayload = mapOf("item_id" to "ITEM_ALLOWED_001"),
            itemId = "ITEM_ALLOWED_001",
            legs = listOf(
                LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_EXP", amount = MinorAmount(250_000L), functionalAmount = 250_000L, itemId = "ITEM_ALLOWED_001"),
                LedgerLegInput(compartmentId = "OPS", accountOrBinId = "2100_AP", amount = MinorAmount(-250_000L), functionalAmount = -250_000L, itemId = "ITEM_ALLOWED_001"),
            ),
        )
        assertEquals(ApprovalLane.COMMIT_5A, okChild.lane)
        writerPool.connection.use { conn ->
            conn.prepareStatement(
                "SELECT counter_namespace, SUM(delta_minor) FROM public.quota_ledger_entry WHERE entity_id = ? AND counter_namespace IN ('EXECUTION_PLAN','BLANKET_MANDATE') GROUP BY counter_namespace",
            ).use { ps ->
                ps.setString(1, ent.value)
                ps.executeQuery().use { rs ->
                    val map = mutableMapOf<String, Long>()
                    while (rs.next()) map[rs.getString(1)] = rs.getLong(2)
                    assertEquals(250_000L, map["EXECUTION_PLAN"], "G2-M11(d): Child plan quota must be debited")
                    assertEquals(250_000L, map["BLANKET_MANDATE"], "G2-M11(d): Parent 5D blanket mandate quota must be atomically debited")
                }
            }
        }
        // Unlisted ledger leg itemId must interrupt/halt plan instead of committing!
        val badItemLegRes = deskEngine.executePlanChildStep(
            ent, planM11Id, actors.agent, ApprovalLane.COMMIT_5A, "CP_MRO", 100_000L, 0,
            attributedPeriod = periodNov, compartmentId = "OPS", stepPayload = mapOf("item_id" to "ITEM_ALLOWED_001"),
            itemId = "ITEM_ALLOWED_001",
            legs = listOf(
                LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_EXP", amount = MinorAmount(100_000L), functionalAmount = 100_000L, itemId = "ITEM_FORBIDDEN_999"),
                LedgerLegInput(compartmentId = "OPS", accountOrBinId = "2100_AP", amount = MinorAmount(-100_000L), functionalAmount = -100_000L, itemId = "ITEM_FORBIDDEN_999"),
            ),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, badItemLegRes.lane, "G2-M11(d): Unlisted leg itemId must halt plan to STAGE_5C_DEPT")
        assertEquals("PLAN_INTERRUPT_UNLISTED_ITEM", badItemLegRes.reasonCode, "G2-M11(d): Unlisted leg itemId reasonCode")
        assertTrue(badItemLegRes.committedEventId == null, "G2-M11(d): Unlisted leg itemId must commit 0 events")

        // G2-M10: Overdue missing MONTHLY_C08_VETERAN_SPOT (>31d post-graduation) triggers auto-fallback!
        // (Run after planM11Id so advancing monotonic chain clock +35d does not expire planM11Id!)
        val fallbackLapsed = a04Engine.evaluateAndEnforceAutoFallback(
            ent, "MF-01", "mf01.internal_wo_resequence", periodDec, nowUtc = Instant.now().plusSeconds(35L * 86400L),
        )
        assertTrue(fallbackLapsed.triggered, "G2-M10: Missing overdue MONTHLY_C08_VETERAN_SPOT (>31d) must trigger auto-fallback")
        assertEquals("BLIND_CHECK_FAILED_OR_LAPSED", fallbackLapsed.triggerReason, "G2-M10: Missing overdue MONTHLY_C08_VETERAN_SPOT (>31d) trigger reason")
    }

    // =========================================================================
    // Test 12: Round-3 Convergence Blockers (G3-B01 through G3-B11) live on PG 18.7
    // =========================================================================

    @Test
    fun test12_g3BlockersB01ThroughB11LivePg18() {
        val ent = EntityId("ENT_CG4_G3_BLOCKERS")
        val peerEnt = EntityId("ENT_CG4_G3_PEER")
        val actors = seedTenant(ent, "g3b", boardDirectors = true)
        seedTenant(peerEnt, "g3p")
        val nowWall = Instant.now()
        val kpCfo = genP256()
        val kpOps = genP256()
        val kpCeo = genP256()
        val kpDir = genP256()
        val kpFin = genP256()
        var cfoCnt = 0L
        var opsCnt = 0L
        var ceoCnt = 0L
        var dirCnt = 0L
        var finCnt = 0L
        enrollSelf(ent, "cred_g3b_cfo", actors.cfo, kpCfo, nowWall)
        enrollSelf(ent, "cred_g3b_ops", actors.opsLead, kpOps, nowWall.plusSeconds(1))
        enrollSelf(ent, "cred_g3b_ceo", actors.ceo, kpCeo, nowWall.plusSeconds(2))
        enrollSelf(ent, "cred_g3b_dir", actors.dir, kpDir, nowWall.plusSeconds(3))
        enrollSelf(ent, "cred_g3b_fin", actors.finMgr, kpFin, nowWall.plusSeconds(4))

        // --- G3-B01 + G3-B02: Tenant-wide unique active P-256 SPKI (cannot enroll one physical key for 2 signers!) + DB constraints ---
        val opsChal = authService.issueWebAuthnEnrollmentChallenge(ent, rpId, actors.opsLead, nowUtc = nowWall.plusSeconds(5))
        val dupPopClient = CanonicalJson.serialize(mapOf("type" to "webauthn.create", "challenge" to opsChal.challengeB64, "origin" to originUrl))
        val dupPopAuth = T1AuthAndRecoveryService.buildAuthenticatorData(rpId, 0x05, 0L)
        val dupPopSig = signP256Der(kpCfo, dupPopAuth + CanonicalJson.sha256Bytes(dupPopClient.toByteArray(StandardCharsets.UTF_8)))
        assertEquals(
            "ERR_WEBAUTHN_DUPLICATE_ACTIVE_KEY",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(
                    entityId = ent,
                    credentialId = "cred_g3b_ops_clone_cfo_key",
                    personTokenId = actors.opsLead.personTokenId!!,
                    principalKeyId = actors.opsLead.principalKeyId!!,
                    rpId = rpId,
                    publicKeySpkiB64 = b64(kpCfo).trimEnd('='),
                    caller = actors.opsLead,
                    enrollmentProof = WebAuthnEnrollmentProof(opsChal.challengeId, dupPopClient, dupPopAuth, dupPopSig, originUrl, "TLSv1.3"),
                    nowUtc = nowWall.plusSeconds(6),
                )
            }.code,
            "G3-B02: Enrolling CFO's physical P-256 key onto OPS_LEAD (even unpadded) must fail ERR_WEBAUTHN_DUPLICATE_ACTIVE_KEY",
        )
        // Verify DB-level constraints from G3-B01 / G3-B02: uq_webauthn_active_pubkey, fk_rec_vote_request_tenant, chk_m4_cfo_grant_actor!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val dupDbErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.t1_webauthn_passkey (
                        credential_id, entity_id, person_token_id, principal_key_id, rp_id,
                        public_key_spki_b64, sign_count, status
                    ) VALUES ('cred_g3b_db_dup', ?, ?, ?, ?, ?, 0, 'ACTIVE')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, ent.value)
                    ps.setString(2, actors.opsLead.personTokenId!!)
                    ps.setString(3, actors.opsLead.principalKeyId!!)
                    ps.setString(4, rpId)
                    ps.setString(5, b64(kpCfo))
                    ps.executeUpdate()
                }
            }
            assertEquals("23505", dupDbErr.sqlState, "G3-B02: uq_webauthn_active_pubkey must enforce tenant-wide uniqueness in PG")
            conn.rollback()

            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val actorlessGrantErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.m4_cfo_read_grant (
                        grant_id, entity_id, token_sha256, cfo_seat_id, person_token_id, agent_id,
                        verified_as_of_utc, expires_at_utc
                    ) VALUES (?, ?, ?, 'SEAT_CFO', NULL, NULL, now(), now() + interval '5 minutes')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, ent.value)
                    ps.setString(3, CanonicalJson.sha256Tagged("actorless_${UUID.randomUUID()}"))
                    ps.executeUpdate()
                }
            }
            assertEquals("23514", actorlessGrantErr.sqlState, "G3-B01: chk_m4_cfo_grant_actor must reject actorless M4 grants")
            conn.rollback()

            ApprovalDeskRls.setEntityContextInTx(conn, peerEnt)
            val crossTenantVoteErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.recovery_quorum_vote (
                        vote_id, entity_id, request_id, voter_seat_id, voter_person_token_id,
                        voter_principal_key_id, credential_id, wysiwys_sha256, vote_act_id
                    ) VALUES (?, ?, ?, 'SEAT_CFO', 'p_x', 'pk_x', 'cred_x', 'sha256:x', ?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, peerEnt.value)
                    ps.setObject(3, UUID.randomUUID())
                    ps.setObject(4, UUID.randomUUID())
                    ps.executeUpdate()
                }
            }
            assertEquals("23503", crossTenantVoteErr.sqlState, "G3-B01: fk_rec_vote_request_tenant must reject cross-tenant/orphan recovery votes")
            conn.rollback()
        }

        // --- G3-B03 + G3-B09: Reversal observed today on >30d settlement triggers fallback + escalation + View 5 + mandate-pinned graduation ---
        val todayKst = LocalDate.now(kst)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_G3_MF01_GRAD',?,'manufacturing.v1','MF-01','mf01.internal_wo_resequence','OUTFLOW',
                        ARRAY['CP_MF_G3'],NULL,2000000,20000000,'KRW',0,?,1),
                       (?,'MND_G3_MF01_UNGRAD',?,'manufacturing.v1','MF-01','mf01.internal_wo_resequence','OUTFLOW',
                        ARRAY['CP_MF_G3_BIG'],NULL,5000000,50000000,'KRW',0,?,1)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setTimestamp(3, Timestamp.from(nowWall.plusSeconds(86400L * 90)))
                ps.setObject(4, UUID.randomUUID()); ps.setString(5, ent.value); ps.setTimestamp(6, Timestamp.from(nowWall.plusSeconds(86400L * 90)))
                ps.executeUpdate()
            }
            conn.commit()
        }
        writeGate.withEntityChainTx(ent, requestedNowUtc = nowWall.plusSeconds(7)) { tx ->
            tx.registerLifetimeQuotaPolicy("BLANKET_MANDATE", "MND_G3_MF01_GRAD", 20_000_000L, "KRW", 0, "STAGE", null, null, 1L, "SLIDING_30D")
            tx.registerLifetimeQuotaPolicy("BLANKET_MANDATE", "MND_G3_MF01_UNGRAD", 50_000_000L, "KRW", 0, "STAGE", null, null, 1L, "SLIDING_30D")
        }
        // Seed 200 settled outcomes over 65 days on MF-01, including an old >45d settlement!
        val oldSettledEvt = UUID.randomUUID()
        for (i in 0 until 200) {
            val d = todayKst.minusDays((i % 65).toLong())
            val evtId = if (i == 45) oldSettledEvt else UUID.randomUUID()
            a04Engine.recordSettledOutcome(
                entityId = ent, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence",
                diversityKey = "div_g3_${i % 15}",
                exposureMinor = if (i % 5 == 0) 1_500_000L else 200_000L,
                settledOn = if (i == 45) todayKst.minusDays(45) else d,
                eventId = evtId, currencyCode = "KRW",
            )
        }
        val mfCertSha = CanonicalJson.sha256Tagged("g3_mf01_12m_replay")
        val mfUndoSha = CanonicalJson.sha256Tagged("g3_mf01_r2d_undo")
        a04Engine.recordReplayCertificate(ent, "MF-01", "mf01.internal_wo_resequence", "TWELVE_MONTH_REPLAY", mfCertSha, mandateId = "MND_G3_MF01_GRAD", certifier = actors.cfo, nowUtc = nowWall.plusSeconds(8))
        a04Engine.recordReplayCertificate(ent, "MF-01", "mf01.internal_wo_resequence", "R2D_UNDO_REPLAY", mfUndoSha, mandateId = "MND_G3_MF01_GRAD", certifier = actors.cfo, nowUtc = nowWall.plusSeconds(9))
        a04Engine.recordBlindCheck(ent, "MF-01", "mf01.internal_wo_resequence", checkKind = "QUARTERLY_N15_EXPERT_DRIFT", sampleSize = 15, defectCount = 0, trapSuiteSize = 50, trapSuitePassed = true, passed = true, checkedAtUtc = nowWall.plusSeconds(10), reviewerSeatId = "SEAT_CFO")
        a04Engine.recordBlindCheck(ent, "MF-01", "mf01.internal_wo_resequence", checkKind = "MONTHLY_C08_VETERAN_SPOT", sampleSize = 10, defectCount = 0, trapSuiteSize = 50, trapSuitePassed = true, passed = true, checkedAtUtc = nowWall.plusSeconds(11), reviewerSeatId = "SEAT_CFO")
        val gradReqG3 = A04GraduationRequest(
            entityId = ent, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence",
            mandateId = "MND_G3_MF01_GRAD", ownerActor = actors.opsLead, cfoActor = actors.cfo,
            attributedPeriod = periodNov, r2dUndoReplayPassed = true, twelveMonthReplayPassed = true,
            nowUtc = nowWall.plusSeconds(12),
        )
        val (_, gradShaG3) = a04Engine.previewGraduationWysiwysDoc(gradReqG3)
        a04Engine.graduateActionSpec(
            gradReqG3.copy(
                ownerPasskeyAssertion = buildAssertion("cred_g3b_ops", kpOps, gradShaG3, ++opsCnt),
                cfoPasskeyAssertion = buildAssertion("cred_g3b_cfo", kpCfo, gradShaG3, ++cfoCnt),
            ),
        )
        // Disable shadow-year 5A simulation so graduated COMMIT_5A routes live!
        deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, caller = actors.cfo, nowUtc = nowWall.plusSeconds(12).plusMillis(500))
        // G3-B09: Graduated mandate MND_G3_MF01_GRAD routes to COMMIT_5A; ungraduated higher-cap MND_G3_MF01_UNGRAD MUST NOT route to COMMIT_5A!
        val mfActionSpec = ActionSpecMeta("manufacturing.v1", "MF-01", "mf01.internal_wo_resequence", "mf01.internal_wo_resequence", WorkflowCategory.NON_STATUTORY_TEAM_OPS, isBinding = false, isReversibleInternal = true, allowsAutoMandate = true)
        val routeGrad = deskEngine.routeAction(
            LaneRouteRequest(entityId = ent, actor = actors.agent, actionSpec = mfActionSpec, attributedPeriod = periodNov, amount = MinorAmount(1_000_000L), counterpartyId = "CP_MF_G3", nowUtc = nowWall.plusSeconds(13)),
        )
        assertEquals(ApprovalLane.COMMIT_5A, routeGrad.lane, "G3-B09: Graduated mandate must route to COMMIT_5A")
        val routeUngrad = deskEngine.routeAction(
            LaneRouteRequest(entityId = ent, actor = actors.agent, actionSpec = mfActionSpec, attributedPeriod = periodNov, amount = MinorAmount(3_000_000L), counterpartyId = "CP_MF_G3_BIG", nowUtc = nowWall.plusSeconds(14)),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, routeUngrad.lane, "G3-B09: Ungraduated higher-cap Mandate B must NEVER route to COMMIT_5A")

        // G3-B03: Append-only escalation on >45d-old settlement (500k -> 12M observed today) + reject downgrade (100k)!
        a04Engine.recordSettledOutcome(
            entityId = ent, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence", diversityKey = "div_g3_0",
            exposureMinor = 1_500_000L, settledOn = todayKst.minusDays(45),
            hadReversal = true, reversalWonMinor = 500_000L, eventId = oldSettledEvt, currencyCode = "KRW",
        )
        assertEquals(
            "ERR_A04_OUTCOME_CONFLICT",
            assertFailsWith<Layer0Error> {
                a04Engine.recordSettledOutcome(
                    entityId = ent, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence", diversityKey = "div_g3_0",
                    exposureMinor = 1_500_000L, settledOn = todayKst.minusDays(45),
                    hadReversal = true, reversalWonMinor = 100_000L, eventId = oldSettledEvt, currencyCode = "KRW",
                )
            }.code,
            "G3-B03: Downgrading an existing reversal observation must throw ERR_A04_OUTCOME_CONFLICT",
        )
        // Escalate to ₩12M material reversal observed today!
        a04Engine.recordSettledOutcome(
            entityId = ent, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence", diversityKey = "div_g3_0",
            exposureMinor = 1_500_000L, settledOn = todayKst.minusDays(45),
            hadReversal = true, reversalWonMinor = 12_000_000L, eventId = oldSettledEvt, currencyCode = "KRW",
        )
        // M4 View 5 MUST show the ₩12M reversal observed today even though settled_on was 45d ago!
        val view5Rows = m4Scoreboard.queryA04ModuleRungStatus(ent, actors.cfo)
        val mfView5 = view5Rows.first { it.moduleId == "MF-01" }
        assertEquals(BigInteger.valueOf(12_000_000L), mfView5.reversals30dWonMinorExact, "G3-B03: View 5 must report ₩12M reversal observed today on >30d settlement")
        val fbOld = a04Engine.evaluateAndEnforceAutoFallback(ent, "MF-01", "mf01.internal_wo_resequence", periodNov, nowUtc = nowWall.plusSeconds(15))
        assertTrue(fbOld.triggered, "G3-B03: Material reversal observed today on >30d settlement must trigger auto-fallback")

        // --- G3-B04: Card 2 batchTupleTotal <= maxSingle, leg-derived 24h usage, mixed-currency & authority-matrix scale parity ---
        deskEngine.configureEntitySplittingCapPolicy(ent, 500_000_000L, 1_000_000_000L, caller = actors.cfo, nowUtc = nowWall.plusSeconds(16))
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "UPDATE public.b3a_authority_matrix SET valid_to_seq = 1 WHERE entity_id = ? AND seat_id = 'SEAT_FIN_MGR' AND pack_id = 'vendor.finance.v1' AND record_type = 'fin.ap_voucher' AND currency_code = 'KRW' AND valid_to_seq IS NULL",
            ).use { ps -> ps.setString(1, ent.value); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_authority_matrix (
                    row_id, entity_id, seat_id, pack_id, record_type, currency_code, minor_unit_scale,
                    max_amount_minor, max_24h_amount_minor, valid_from_seq
                ) VALUES (?, ?, 'SEAT_FIN_MGR', 'vendor.finance.v1', 'fin.ap_voucher', 'KRW', 0, 10000000, 20000000, 1),
                         (?, ?, 'SEAT_FIN_MGR', 'vendor.finance.v1', 'fin.ap_voucher', 'USD', 2, 500000, 1000000, 1)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setObject(3, UUID.randomUUID()); ps.setString(4, ent.value)
                ps.executeUpdate()
            }
            conn.commit()
        }
        // (a) Card 2 batch: two ₩6M proposals (each <= ₩10M single, sum ₩12M > ₩10M single) -> ERR_EXCEEDS_AUTHORITY_CAP!
        val b2a = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 6_000_000L,
                payload = mapOf("counterparty_id" to "CP_B04_A"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(6_000_000L), functionalAmount = 6_000_000L, partyId = "CP_B04_A"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-6_000_000L), functionalAmount = -6_000_000L, partyId = "CP_B04_A"),
                ),
                nowUtc = nowWall.plusSeconds(17),
            ),
        )
        val b2b = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 6_000_000L,
                payload = mapOf("counterparty_id" to "CP_B04_B"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(6_000_000L), functionalAmount = 6_000_000L, partyId = "CP_B04_B"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-6_000_000L), functionalAmount = -6_000_000L, partyId = "CP_B04_B"),
                ),
                nowUtc = nowWall.plusSeconds(18),
            ),
        )
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                deskEngine.signBatchCard(
                    entityId = ent,
                    itemDecisions = listOf(
                        BatchItemDecision(b2a.stagedProposalId!!, "APPROVE", b2a.contentSha256!!),
                        BatchItemDecision(b2b.stagedProposalId!!, "APPROVE", b2b.contentSha256!!),
                    ),
                    actor = actors.finMgr,
                    nowUtc = nowWall.plusSeconds(19),
                )
            }.code,
            "G3-B04(a): Card 2 batch sum (₩12M) exceeding maxSingle (₩10M) must fail ERR_EXCEEDS_AUTHORITY_CAP",
        )
        // (b) Leg-derived 24h usage: commit two proposals with understated exposureMinor=1L but ₩9M legs (total ₩18M); next ₩5M MUST breach ₩20M 24h cap!
        for (idx in 1..2) {
            val uProp = writeGate.submit(
                SubmitBundle(
                    entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                    recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                    compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 1L,
                    payload = mapOf("counterparty_id" to "CP_LEG_24H_$idx"),
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(9_000_000L), functionalAmount = 9_000_000L, partyId = "CP_LEG_24H_$idx"),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-9_000_000L), functionalAmount = -9_000_000L, partyId = "CP_LEG_24H_$idx"),
                    ),
                    nowUtc = nowWall.plusSeconds(19L + idx),
                ),
            )
            deskEngine.signSingleItemCard(
                SingleItemSignRequest(
                    entityId = ent, proposalId = uProp.stagedProposalId!!, actor = actors.finMgr,
                    expectedContentSha256 = uProp.contentSha256!!, attributedPeriod = periodNov,
                    workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = nowWall.plusSeconds(21L + idx),
                ),
            )
        }
        val breach24hProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 5_000_000L,
                payload = mapOf("counterparty_id" to "CP_LEG_24H_3"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(5_000_000L), functionalAmount = 5_000_000L, partyId = "CP_LEG_24H_3"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-5_000_000L), functionalAmount = -5_000_000L, partyId = "CP_LEG_24H_3"),
                ),
                nowUtc = nowWall.plusSeconds(24),
            ),
        )
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = breach24hProp.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = breach24hProp.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = nowWall.plusSeconds(25),
                    ),
                )
            }.code,
            "G3-B04(b): Rolling 24h cap must sum committed leg exposure (₩18M + ₩5M = ₩23M > ₩20M), not understated sp.exposure_minor=1L",
        )
        // (c) Mixed-currency EUR leg on USD proposal -> ERR_MIXED_CURRENCY_LEGS_FORBIDDEN!
        val mixedCcyProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 100_00L, currencyCode = "USD",
                payload = mapOf("counterparty_id" to "CP_MIXED_CCY"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(100_00L, "EUR", 2), functionalCurrency = "KRW", functionalAmount = 150_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-100_00L, "EUR", 2), functionalCurrency = "KRW", functionalAmount = -150_000L),
                ),
                nowUtc = nowWall.plusSeconds(26),
            ),
        )
        assertEquals(
            "ERR_MIXED_CURRENCY_LEGS_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = mixedCcyProp.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = mixedCcyProp.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = nowWall.plusSeconds(27),
                    ),
                )
            }.code,
            "G3-B04(c): EUR legs inside a USD proposal must fail ERR_MIXED_CURRENCY_LEGS_FORBIDDEN",
        )
        // (d) USD scale=0 leg vs USD scale=2 authority matrix -> ERR_AUTHORITY_MATRIX_MISSING!
        val usdScale0Prop = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 1_000L, currencyCode = "USD",
                payload = mapOf("counterparty_id" to "CP_SCALE_0"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(1_000L, "USD", 0), functionalCurrency = "KRW", functionalAmount = 1_400_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-1_000L, "USD", 0), functionalCurrency = "KRW", functionalAmount = -1_400_000L),
                ),
                nowUtc = nowWall.plusSeconds(28),
            ),
        )
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = usdScale0Prop.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = usdScale0Prop.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = nowWall.plusSeconds(29),
                    ),
                )
            }.code,
            "G3-B04(d): USD scale=0 leg must NOT match USD scale=2 authority matrix entry",
        )

        // --- G3-B05: Plan-First per-step replay cert, mandate scale parity, recordType graduation, and 5A cash-leg ban ---
        val opsCertSpecA = CanonicalJson.sha256Tagged("g3_b05_spec_a")
        a04Engine.recordReplayCertificate(ent, "OPS-01", "ops.spec_a", "TWELVE_MONTH_REPLAY", opsCertSpecA, certifier = actors.cfo, nowUtc = nowWall.plusSeconds(30))
        val (specBPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01", planTier = PlanTier.TIER_A_STANDALONE_5D,
                planTitleKo = "B05 미인증 스텝", aggregateCap = MinorAmount(5_000_000L),
                validFromUtc = nowWall, validToUtc = nowWall.plusSeconds(86400L * 30),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "ops.spec_b", null, listOf("CP_OPS"), 1_000_000L, 100, actionSpec = "ops.spec_b")),
                interruptTriggers = listOf("DRIFT"), replayVerified = true, attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(31),
            ),
        )
        assertEquals(
            "ERR_PLAN_5A_REQUIRES_5D_MANDATE",
            assertFailsWith<Layer0Error> {
                deskEngine.approvePlanFirstCard(
                    ent, specBPlanId, actors.cfo, periodNov,
                    passkeyAssertion = buildPlanAssertion(ent, specBPlanId, PlanTier.TIER_A_STANDALONE_5D, 5_000_000L, "cred_g3b_cfo", kpCfo, ++cfoCnt, actors.cfo),
                    nowUtc = nowWall.plusSeconds(31).plusMillis(500),
                )
            }.code,
            "G3-B05(a): Replay cert for ops.spec_a must NOT authorize standalone plan step ops.spec_b",
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_G3_USD2',?,'commercial.v1','OPS-01','mro_contract_calloff','OUTFLOW',
                        ARRAY['CP_USD_MND'],NULL,500000,2000000,'USD',2,?,1)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setTimestamp(3, Timestamp.from(nowWall.plusSeconds(86400L * 30))); ps.executeUpdate() }
            conn.commit()
        }
        writeGate.withEntityChainTx(ent, requestedNowUtc = nowWall.plusSeconds(32)) { tx ->
            tx.registerLifetimeQuotaPolicy("BLANKET_MANDATE", "MND_G3_USD2", 2_000_000L, "USD", 2, "STAGE", null, null, 1L, "SLIDING_30D")
        }
        assertEquals(
            "ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
            assertFailsWith<Layer0Error> {
                deskEngine.stagePlanFirstCard(
                    PlanFirstRequest(
                        entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01", planTier = PlanTier.TIER_A_MANDATE_CHILD,
                        planTitleKo = "B05 통화 스케일 불일치", aggregateCap = MinorAmount(100_000L, "USD", 0),
                        parentMandateId = "MND_G3_USD2", validFromUtc = nowWall, validToUtc = nowWall.plusSeconds(86400L * 10),
                        allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_USD_MND"), 50_000L, 100)),
                        interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(33),
                    ),
                )
            }.code,
            "G3-B05(b): Child plan USD scale=0 must NOT pass parent mandate USD scale=2 containment",
        )
        val (cashBanPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01", planTier = PlanTier.TIER_A_STANDALONE_5D,
                planTitleKo = "B05 현금 레그 차단 계획", aggregateCap = MinorAmount(5_000_000L),
                validFromUtc = nowWall, validToUtc = nowWall.plusSeconds(86400L * 10),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "ops.spec_a", null, listOf("CP_OPS"), 2_000_000L, 100, actionSpec = "ops.spec_a")),
                interruptTriggers = listOf("DRIFT"), replayVerified = true, attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(34),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, cashBanPlanId, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, cashBanPlanId, PlanTier.TIER_A_STANDALONE_5D, 5_000_000L, "cred_g3b_cfo", kpCfo, ++cfoCnt, actors.cfo),
            nowUtc = nowWall.plusSeconds(35),
        )
        assertEquals(
            "ERR_PLAN_5A_CASH_LEG_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = cashBanPlanId, actor = actors.agent,
                    requestedLane = ApprovalLane.COMMIT_5A, partyId = "CP_OPS",
                    amountMinor = 500_000L, unitPriceDriftBps = 0,
                    attributedPeriod = periodNov, compartmentId = "OPS",
                    legs = listOf(
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_MRO", amount = MinorAmount(500_000L), functionalAmount = 500_000L),
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "1010_CASH", amount = MinorAmount(-500_000L), functionalAmount = -500_000L, isCashLeg = true),
                    ),
                    nowUtc = nowWall.plusSeconds(36),
                )
            }.code,
            "G3-B05(d): COMMIT_5A plan child must forbid isCashLeg=true",
        )
        assertEquals(
            "ERR_PLAN_5A_CASH_LEG_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = cashBanPlanId, actor = actors.agent,
                    requestedLane = ApprovalLane.COMMIT_5A, partyId = "CP_OPS",
                    amountMinor = 500_000L, unitPriceDriftBps = 0,
                    attributedPeriod = periodNov, compartmentId = "OPS",
                    legs = listOf(
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_MRO", amount = MinorAmount(500_000L), functionalAmount = 500_000L),
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "1010_CASH", amount = MinorAmount(-500_000L), functionalAmount = -500_000L, isCashLeg = false),
                    ),
                    nowUtc = nowWall.plusSeconds(37),
                )
            }.code,
            "G3-B05(d): COMMIT_5A plan child must forbid COA CASH account even when isCashLeg=false",
        )

        // --- G3-B06: Art. 398 non-CFO 5D commit blocked (ERR_CFO_5D_REQUIRED) + superseded principal_key_id vote excluded ---
        deskEngine.registerRelatedParty(
            ent, "CP_398_G3", "SEAT_OPS_LEAD", actors.opsLead.personTokenId!!, actors.opsLead.principalKeyId!!,
            "CONTROLLED_CORP", actors.cfo, nowWall.plusSeconds(38),
        )
        val p398 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D", exposureMinor = 1_000_000L,
                payload = mapOf("counterparty_id" to "CP_398_G3"), nowUtc = nowWall.plusSeconds(39),
            ),
        )
        val res398 = deskEngine.openComm398BoardResolution(ent, p398.stagedProposalId!!, "CP_398_G3", 1_000_000L, 3, "KRW")
        val v398Sha = CanonicalJson.sha256Tagged(ApprovalDeskEngine.buildComm398VoteWysiwysDoc(ent, res398, p398.stagedProposalId!!, p398.contentSha256!!, "CP_398_G3", 1_000_000L, "KRW", 3))
        deskEngine.castComm398BoardVote(ent, res398, actors.ceo, buildAssertion("cred_g3b_ceo", kpCeo, v398Sha, ++ceoCnt), nowUtc = nowWall.plusSeconds(41))
        deskEngine.castComm398BoardVote(ent, res398, actors.dir, buildAssertion("cred_g3b_dir", kpDir, v398Sha, ++dirCnt), nowUtc = nowWall.plusSeconds(42))
        assertEquals(
            "ERR_CFO_5D_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = p398.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = p398.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        passkeyAssertion = buildCard1Assertion(ent, p398.stagedProposalId!!, p398.contentSha256!!, "cred_g3b_fin", kpFin, ++finCnt, exposureMinor = 1_000_000L),
                        nowUtc = nowWall.plusSeconds(43),
                    ),
                )
            }.code,
            "G3-B06(a): Non-CFO approver must NOT commit 5D-escalated Commercial Act Art. 398 proposal",
        )
        // (b) Same-person seat handover rotating principal_key_id on SEAT_DIR_IND invalidates prior vote under old key!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, 'pkey_dir_g3_rot2', 'hw_dir_g3_rot2', 'ACTIVE', 2)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, actors.dir.personTokenId!!); ps.executeUpdate() }
            conn.prepareStatement(
                "UPDATE public.t1_seat_holding SET valid_to_seq = 2 WHERE entity_id = ? AND seat_id = 'SEAT_DIR_IND' AND valid_to_seq IS NULL",
            ).use { ps -> ps.setString(1, ent.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, 'hold_dir_rot2', ?, 'SEAT_DIR_IND', ?, 'pkey_dir_g3_rot2', 'PRIMARY', '2026-01-01T00:00:00Z', 2)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, actors.dir.personTokenId!!); ps.executeUpdate() }
            conn.commit()
        }
        assertEquals(
            "ERR_COMM398_QUORUM_UNMET",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = p398.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = p398.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        passkeyAssertion = buildCard1Assertion(ent, p398.stagedProposalId!!, p398.contentSha256!!, "cred_g3b_cfo", kpCfo, ++cfoCnt, exposureMinor = 1_000_000L),
                        nowUtc = nowWall.plusSeconds(44),
                    ),
                )
            }.code,
            "G3-B06(b): Vote cast under superseded principal_key_id must be excluded after same-person key rotation (1/3 < 2/3)",
        )

        // --- G3-B07: Generic Card 1 blocks ALL dedicated-endpoint system record types ---
        for (dedRec in listOf("sys.policy_epoch", "sys.a04_graduation", "sys.r2d_unwind", "sys.truth_conflict_5t", "sys.sovereign_recovery")) {
            val sysP = writeGate.submit(
                SubmitBundle(
                    entityId = ent, actor = actors.staff, packId = "sys.core", moduleId = "FN-01",
                    recordType = dedRec, occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                    compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D",
                    payload = mapOf("k" to "v"), nowUtc = nowWall.plusSeconds(45),
                ),
            )
            assertEquals(
                "ERR_USE_DEDICATED_CARD_ENDPOINT",
                assertFailsWith<Layer0Error> {
                    deskEngine.signSingleItemCard(
                        SingleItemSignRequest(
                            entityId = ent, proposalId = sysP.stagedProposalId!!, actor = actors.cfo,
                            expectedContentSha256 = sysP.contentSha256!!, attributedPeriod = periodNov,
                            workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                            passkeyAssertion = buildCard1Assertion(ent, sysP.stagedProposalId!!, sysP.contentSha256!!, "cred_g3b_cfo", kpCfo, ++cfoCnt),
                            nowUtc = nowWall.plusSeconds(46),
                        ),
                    )
                }.code,
                "G3-B07: Generic Card 1 must reject dedicated system record type '$dedRec'",
            )
        }

        // --- G3-B08: canonicalLegsSha256 covers ALL 18 persisted LedgerLegInput fields ---
        val baseLeg = LedgerLegInput(
            compartmentId = "FINANCE", accountOrBinId = "5010_COGS",
            amount = MinorAmount(100_000L), functionalAmount = 100_000L,
            orderOrProjectId = "ORD-1", orgUnitId = "ORG-1", costCenterId = "CC-1",
            isExternalCustody = false, allowNegativeBin = false, anchorRefIdx = 1,
        )
        val baseHash = ApprovalDeskEngine.canonicalLegsSha256(listOf(baseLeg))
        assertTrue(baseHash != ApprovalDeskEngine.canonicalLegsSha256(listOf(baseLeg.copy(orderOrProjectId = "ORD-2"))), "G3-B08: orderOrProjectId must change canonicalLegsSha256")
        assertTrue(baseHash != ApprovalDeskEngine.canonicalLegsSha256(listOf(baseLeg.copy(orgUnitId = "ORG-2"))), "G3-B08: orgUnitId must change canonicalLegsSha256")
        assertTrue(baseHash != ApprovalDeskEngine.canonicalLegsSha256(listOf(baseLeg.copy(costCenterId = "CC-2"))), "G3-B08: costCenterId must change canonicalLegsSha256")
        assertTrue(baseHash != ApprovalDeskEngine.canonicalLegsSha256(listOf(baseLeg.copy(isExternalCustody = true))), "G3-B08: isExternalCustody must change canonicalLegsSha256")
        assertTrue(baseHash != ApprovalDeskEngine.canonicalLegsSha256(listOf(baseLeg.copy(allowNegativeBin = true))), "G3-B08: allowNegativeBin must change canonicalLegsSha256")
        assertTrue(baseHash != ApprovalDeskEngine.canonicalLegsSha256(listOf(baseLeg.copy(anchorRefIdx = 2))), "G3-B08: anchorRefIdx must change canonicalLegsSha256")

        // --- G3-B10: Lane 5B rejects prose >64 chars AND revoked human seat holder ---
        val g3Lane5bCert = CanonicalJson.sha256Tagged("g3_b10_lane5b_cert")
        a04Engine.recordReplayCertificate(ent, "OPS-01", "ops.reclass", "R2D_UNDO_REPLAY", g3Lane5bCert, certifier = actors.cfo, nowUtc = nowWall.plusSeconds(47))
        val l5bProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "sys.core", moduleId = "OPS-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "GOV", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("module_id" to "OPS-01", "rollout_week" to 6, "replay_certificate_sha256" to g3Lane5bCert.removePrefix("sha256:")),
                nowUtc = nowWall.plusSeconds(48),
            ),
        )
        val l5bSign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = l5bProp.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = l5bProp.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(ent, l5bProp.stagedProposalId!!, l5bProp.contentSha256!!, "cred_g3b_cfo", kpCfo, ++cfoCnt),
                nowUtc = nowWall.plusSeconds(49),
            ),
        )
        deskEngine.configureLane5bRolloutGate(ent, "OPS-01", 6, true, g3Lane5bCert, l5bSign.t3ActId, true, nowWall.plusSeconds(50))
        writeGate.withEntityChainTx(ent, requestedNowUtc = nowWall.plusSeconds(51)) { tx ->
            tx.registerLifetimeQuotaPolicy("LANE_5B_VELOCITY", "OPS-01", 50_000_000L, "KRW", 0, "STAGE", null, null, 1L, "SLIDING_24H")
        }
        val revSpecG3 = ActionSpecMeta("commercial.v1", "OPS-01", "ops.reclass", "ops.reclass", WorkflowCategory.NON_STATUTORY_TEAM_OPS, isBinding = false, isReversibleInternal = true)
        assertEquals(
            "ERR_FREE_TEXT_MUST_USE_ENVELOPE",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    entityId = ent, actor = actors.opsLead, actionSpec = revSpecG3, attributedPeriod = periodNov,
                    amount = MinorAmount(100_000L), compartmentId = "OPS",
                    payload = mapOf("memo" to "X".repeat(70)), nowUtc = nowWall.plusSeconds(52),
                )
            }.code,
            "G3-B10: Lane 5B must reject unstructured prose >64 chars",
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "UPDATE public.t1_person_credential SET valid_to_seq = 50 WHERE entity_id = ? AND person_token_id = ? AND valid_to_seq IS NULL",
            ).use { ps -> ps.setString(1, ent.value); ps.setString(2, actors.opsLead.personTokenId!!); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, 'hw_ops_g3_rev', 'REVOKED', 50)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setString(3, actors.opsLead.personTokenId!!); ps.setString(4, actors.opsLead.principalKeyId!!)
                ps.executeUpdate()
            }
            conn.commit()
        }
        val revokedErr = assertFailsWith<Layer0Error> {
            deskEngine.commitLane5bReversibleAction(
                entityId = ent, actor = actors.opsLead, actionSpec = revSpecG3, attributedPeriod = periodNov,
                amount = MinorAmount(100_000L), compartmentId = "OPS",
                payload = mapOf("k" to "v"), nowUtc = nowWall.plusSeconds(53),
            )
        }
        assertTrue(revokedErr.code.contains("REVOKED") || revokedErr.code.contains("CREDENTIAL") || revokedErr.code.contains("SEAT"), "G3-B10: Revoked human holder must be blocked on Lane 5B (got ${revokedErr.code})")
        reactivateCredential(ent, actors.opsLead)

        // --- G3-B11: Card 5U r2d unwind on v2 sharing (record_type, record_id) with earlier v1 MUST NOT reverse v1! ---
        val sharedRecId = UUID.randomUUID()
        val v1Sub = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.cfo, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", recordId = sharedRecId,
                occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", uiLaneLabel = "DIRECT",
                payload = mapOf("ver" to "v1"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(100_000L), functionalAmount = 100_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-100_000L), functionalAmount = -100_000L),
                ),
                nowUtc = nowWall.plusSeconds(54),
            ),
        )
        val v2Sub = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.cfo, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", recordId = sharedRecId,
                occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", uiLaneLabel = "DIRECT",
                payload = mapOf("ver" to "v2"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(250_000L), functionalAmount = 250_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-250_000L), functionalAmount = -250_000L),
                ),
                nowUtc = nowWall.plusSeconds(55),
            ),
        )
        val r2dReqB11 = R2dUnwindRequest(
            entityId = ent, rootEventId = v2Sub.eventId!!, actor = actors.cfo,
            originalOccurredOn = LocalDate.of(2026, 11, 20), originalAttributedPeriod = periodNov,
            reasonCode = "UNDO_V2_ONLY", nowUtc = nowWall.plusSeconds(56),
        )
        val (_, r2dShaB11) = deskEngine.previewR2dUnwindWysiwysDoc(r2dReqB11)
        val r2dResB11 = deskEngine.executeR2dUnwind(
            r2dReqB11.copy(passkeyAssertion = buildAssertion("cred_g3b_cfo", kpCfo, r2dShaB11, ++cfoCnt)),
        )
        assertEquals(listOf(v2Sub.eventId!!), r2dResB11.affectedEventIds, "G3-B11: Unwinding v2 must impact ONLY v2, NEVER earlier valid v1 sharing (record_type, record_id)")
        assertFalse(v1Sub.eventId!! in r2dResB11.affectedEventIds, "G3-B11: Earlier v1 event must remain untouched")
    }

    // =========================================================================
    // Test 13: Round-3 Convergence Majors (G3-M02..M11) & Minors (G3-m02..m05) live on PG 18.7
    // =========================================================================

    @Test
    fun test13_g3MajorsM02ThroughM11AndMinorsM02ThroughM05LivePg18() {
        val ent = EntityId("ENT_CG4_G3_MAJORS")
        val actors = seedTenant(ent, "g3m", boardDirectors = true)
        val nowWall = Instant.now()
        val kpCfo = genP256()
        val kpOps = genP256()
        val kpSso = genP256()
        var cfoCnt = 0L
        enrollSelf(ent, "cred_g3m_cfo", actors.cfo, kpCfo, nowWall)
        enrollSelf(ent, "cred_g3m_ops", actors.opsLead, kpOps, nowWall.plusSeconds(1))

        // --- G3-M02 + G3-m02: WebAuthn server RP origin validation, OIDC exp overflow & crit:null & raw P1363, SAML SubjectConfirmation Method/NotBefore ---
        val badOriginChal = authService.issueWebAuthnEnrollmentChallenge(ent, rpId, actors.finMgr, nowUtc = nowWall.plusSeconds(2))
        val kpFin = genP256()
        val evilOrigin = "https://evil.attacker.kr"
        val evilCd = CanonicalJson.serialize(mapOf("type" to "webauthn.create", "challenge" to badOriginChal.challengeB64, "origin" to evilOrigin))
        val evilAuth = T1AuthAndRecoveryService.buildAuthenticatorData(rpId, 0x05, 0L)
        val evilSig = signP256Der(kpFin, evilAuth + CanonicalJson.sha256Bytes(evilCd.toByteArray(StandardCharsets.UTF_8)))
        assertEquals(
            "ERR_WEBAUTHN_ORIGIN_MISMATCH",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(
                    entityId = ent, credentialId = "cred_g3m_evil_origin",
                    personTokenId = actors.finMgr.personTokenId!!, principalKeyId = actors.finMgr.principalKeyId!!,
                    rpId = rpId, publicKeySpkiB64 = b64(kpFin), caller = actors.finMgr,
                    enrollmentProof = WebAuthnEnrollmentProof(badOriginChal.challengeId, evilCd, evilAuth, evilSig, evilOrigin, "TLSv1.3"),
                    nowUtc = nowWall.plusSeconds(3),
                )
            }.code,
            "G3-M02: WebAuthn enrollment must reject caller expectedOrigin outside server RP allowlist",
        )

        authService.configureEntitySso(
            ent, oidcIssuer = "https://idp.g3m.kr", oidcAudience = "kr.ai.os",
            oidcJwksPubkeySpkiB64 = b64(kpSso), samlBridgeOptIn = true, samlIdpEntityId = "https://saml.g3m.kr",
            samlIdpPubkeySpkiB64 = b64(kpSso), samlSpAudience = "https://sp.g3m.kr",
            caller = actors.cfo, nowUtc = nowWall.plusSeconds(4),
        )
        fun derToP1363(der: ByteArray): ByteArray {
            var pos = 2
            if (der[1].toInt() and 0x80 != 0) pos += (der[1].toInt() and 0x7f)
            require(der[pos].toInt() == 0x02)
            val rLen = der[pos + 1].toInt() and 0xff
            val rBytes = der.copyOfRange(pos + 2, pos + 2 + rLen)
            pos = pos + 2 + rLen
            require(der[pos].toInt() == 0x02)
            val sLen = der[pos + 1].toInt() and 0xff
            val sBytes = der.copyOfRange(pos + 2, pos + 2 + sLen)
            val out = ByteArray(64)
            val rTrim = if (rBytes.size > 32) rBytes.copyOfRange(rBytes.size - 32, rBytes.size) else rBytes
            val sTrim = if (sBytes.size > 32) sBytes.copyOfRange(sBytes.size - 32, sBytes.size) else sBytes
            System.arraycopy(rTrim, 0, out, 32 - rTrim.size, rTrim.size)
            System.arraycopy(sTrim, 0, out, 64 - sTrim.size, sTrim.size)
            return out
        }
        fun buildJwtRaw(headerJson: String, payloadJson: String, useP1363: Boolean = true): String {
            val enc = Base64.getUrlEncoder().withoutPadding()
            val h = enc.encodeToString(headerJson.toByteArray(StandardCharsets.UTF_8))
            val p = enc.encodeToString(payloadJson.toByteArray(StandardCharsets.UTF_8))
            val der = signP256Der(kpSso, "$h.$p".toByteArray(StandardCharsets.UTF_8))
            val sig = if (useP1363) derToP1363(der) else der
            return "$h.$p.${enc.encodeToString(sig)}"
        }
        val critNullJwt = buildJwtRaw(
            """{"alg":"ES256","typ":"JWT","crit":null}""",
            """{"iss":"https://idp.g3m.kr","aud":"kr.ai.os","sub":"${actors.cfo.personTokenId}","seat_id":"SEAT_CFO","nonce":"nonce_g3m","jti":"jti_crit_null","exp":${nowWall.epochSecond + 300},"nbf":${nowWall.epochSecond - 60}}""",
        )
        assertEquals(
            "ERR_OIDC_UNSUPPORTED_CRIT_HEADER",
            assertFailsWith<Layer0Error> {
                authService.validateOidcIdToken(OidcTokenValidationRequest(ent, critNullJwt, "nonce_g3m", "TLSv1.3"))
            }.code,
            "G3-m02: Explicit JWS crit:null must fail closed",
        )
        val expOverflowJwt = buildJwtRaw(
            """{"alg":"ES256","typ":"JWT"}""",
            """{"iss":"https://idp.g3m.kr","aud":"kr.ai.os","sub":"${actors.cfo.personTokenId}","seat_id":"SEAT_CFO","nonce":"nonce_g3m","jti":"jti_exp_ovf","exp":99999999999999999999,"nbf":${nowWall.epochSecond - 60}}""",
        )
        val expOvfErr = assertFailsWith<Layer0Error> {
            authService.validateOidcIdToken(OidcTokenValidationRequest(ent, expOverflowJwt, "nonce_g3m", "TLSv1.3"))
        }
        assertTrue(expOvfErr.code.startsWith("ERR_OIDC_"), "G3-M02: Out-of-range OIDC exp must fail cleanly with Layer0Error (got ${expOvfErr.code})")
        val goodP1363Jwt = buildJwtRaw(
            """{"alg":"ES256","typ":"JWT"}""",
            """{"iss":"https://idp.g3m.kr","aud":"kr.ai.os","sub":"${actors.cfo.personTokenId}","person_token_id":"${actors.cfo.personTokenId}","seat_id":"SEAT_CFO","nonce":"nonce_g3m","jti":"jti_p1363_ok","exp":${nowWall.epochSecond + 300},"nbf":${nowWall.epochSecond - 60}}""",
            useP1363 = true,
        )
        val oidcOk = authService.validateOidcIdToken(OidcTokenValidationRequest(ent, goodP1363Jwt, "nonce_g3m", "TLSv1.3"))
        assertEquals("SEAT_CFO", oidcOk.seatId, "G3-m02: Valid 64-byte P1363 ES256 JWT must verify cleanly")

        val samlBadMethod = """
            <Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="saml_bad_meth_1" IssueInstant="$nowWall">
              <Issuer>https://saml.g3m.kr</Issuer>
              <Subject>
                <NameID>${actors.cfo.personTokenId}</NameID>
                <SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key">
                  <SubjectConfirmationData Recipient="https://sp.g3m.kr/acs" NotOnOrAfter="${nowWall.plusSeconds(300)}"/>
                </SubjectConfirmation>
              </Subject>
              <Conditions NotBefore="${nowWall.minusSeconds(60)}" NotOnOrAfter="${nowWall.plusSeconds(300)}">
                <AudienceRestriction><Audience>https://sp.g3m.kr</Audience></AudienceRestriction>
              </Conditions>
              <AttributeStatement><Attribute Name="seat_id"><AttributeValue>SEAT_CFO</AttributeValue></Attribute></AttributeStatement>
            </Assertion>
        """.trimIndent()
        val samlBadMethodSig = Base64.getEncoder().encodeToString(signP256Der(kpSso, samlBadMethod.toByteArray(StandardCharsets.UTF_8)))
        assertEquals(
            "ERR_SAML_CONFIRMATION_METHOD_INVALID",
            assertFailsWith<Layer0Error> {
                authService.validateIsolatedSamlAssertion(SamlBridgeValidationRequest(ent, samlBadMethod, samlBadMethodSig, "TLSv1.3", expectedRecipient = "https://sp.g3m.kr/acs"))
            }.code,
            "G3-M02: SAML non-bearer SubjectConfirmation Method must fail closed",
        )
        val samlFutureNotBefore = """
            <Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="saml_fut_nb_1" IssueInstant="$nowWall">
              <Issuer>https://saml.g3m.kr</Issuer>
              <Subject>
                <NameID>${actors.cfo.personTokenId}</NameID>
                <SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                  <SubjectConfirmationData Recipient="https://sp.g3m.kr/acs" NotBefore="${nowWall.plusSeconds(600)}" NotOnOrAfter="${nowWall.plusSeconds(900)}"/>
                </SubjectConfirmation>
              </Subject>
              <Conditions NotBefore="${nowWall.minusSeconds(60)}" NotOnOrAfter="${nowWall.plusSeconds(900)}">
                <AudienceRestriction><Audience>https://sp.g3m.kr</Audience></AudienceRestriction>
              </Conditions>
              <AttributeStatement><Attribute Name="seat_id"><AttributeValue>SEAT_CFO</AttributeValue></Attribute></AttributeStatement>
            </Assertion>
        """.trimIndent()
        val samlFutSig = Base64.getEncoder().encodeToString(signP256Der(kpSso, samlFutureNotBefore.toByteArray(StandardCharsets.UTF_8)))
        assertEquals(
            "ERR_SAML_EXPIRED",
            assertFailsWith<Layer0Error> {
                authService.validateIsolatedSamlAssertion(SamlBridgeValidationRequest(ent, samlFutureNotBefore, samlFutSig, "TLSv1.3", expectedRecipient = "https://sp.g3m.kr/acs"))
            }.code,
            "G3-M02: SAML SubjectConfirmationData future NotBefore must fail closed (ERR_SAML_EXPIRED)",
        )

        // --- G3-M03: CREDENTIAL_RESET ignores expired deputy holding row and pins live active holder ---
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.t1_seat_holding (
                    row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type,
                    effective_from_utc, valid_to_utc, valid_from_seq
                ) VALUES (?, 'hold_exp_dep_g3m03', ?, 'SEAT_FIN_MGR', 'pers_expired_deputy', 'pkey_expired_deputy', 'DEPUTY', '2025-01-01T00:00:00Z', '2025-06-01T00:00:00Z', 99)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.commit()
        }
        val recM03 = authService.initiateRecoveryRequest(
            ent, "REC_CG4_2OF3", "SEAT_FIN_MGR", "CREDENTIAL_RESET", "G3_M03_EXP_DEPUTY", actors.cfo, nowUtc = nowWall.plusSeconds(6),
        )
        assertEquals(actors.finMgr.personTokenId, recM03.targetPersonTokenId, "G3-M03: CREDENTIAL_RESET must ignore expired deputy row and pin live active holder")

        // --- G3-M04: M4 CFO read rejects split-row holding window trick ---
        val entM04 = EntityId("ENT_CG4_G3_M04")
        val m04Actors = seedTenant(entM04, "g3m04")
        writeGate.withEntityChainTx(entM04, requestedNowUtc = nowWall.plusSeconds(86400L * 10)) { tx ->
            val advSha = CanonicalJson.sha256Tagged("m04_adv")
            tx.sealAct(
                bundleSha256 = advSha, actKind = "SYS:PING", outcome = "SEALED",
                uiLaneLabel = "DIRECT", authorityBasis = "DIRECT_COMMIT", actor = m04Actors.cfo,
                actPayloadSha256 = advSha, bumpRecordedSeq = false,
            )
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("UPDATE public.t1_seat_holding SET valid_to_seq = 4 WHERE entity_id = ? AND seat_id = 'SEAT_CFO' AND valid_to_seq IS NULL").use { ps ->
                ps.setString(1, entM04.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.t1_seat_holding (
                    row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type,
                    effective_from_utc, valid_to_utc, valid_from_seq
                ) VALUES (?, 'hold_m04_a', ?, 'SEAT_CFO', ?, ?, 'PRIMARY', '2026-01-01T00:00:00Z', ?, 4),
                         (?, 'hold_m04_b', ?, 'SEAT_CFO', ?, ?, 'DEPUTY', ?, ?, 5)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entM04.value)
                ps.setString(3, m04Actors.cfo.personTokenId!!)
                ps.setString(4, m04Actors.cfo.principalKeyId!!)
                ps.setTimestamp(5, Timestamp.from(nowWall.plusSeconds(86400L * 1)))
                ps.setObject(6, UUID.randomUUID())
                ps.setString(7, entM04.value)
                ps.setString(8, m04Actors.cfo.personTokenId!!)
                ps.setString(9, m04Actors.cfo.principalKeyId!!)
                ps.setTimestamp(10, Timestamp.from(nowWall.plusSeconds(86400L * 5)))
                ps.setTimestamp(11, Timestamp.from(nowWall.plusSeconds(86400L * 30)))
                ps.executeUpdate()
            }
            conn.commit()
        }
        assertEquals(
            "ERR_M4_CFO_AUTHORITY_REQUIRED",
            assertFailsWith<Layer0Error> { m4Scoreboard.queryRealizedMarginCashTimeline(entM04, m04Actors.cfo) }.code,
            "G3-M04: Split holding rows (one expired before chainLast, one future-dated) must NOT pass M4 CFO read authority",
        )

        // --- G3-M05: Lane 5B COA CASH account block + spoofed FX conversion + uncertified C4 SHA rejected ---
        val uncertSha = CanonicalJson.sha256Tagged("uncertified_g3m05")
        val uncertProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "sys.core", moduleId = "OPS-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "GOV", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("module_id" to "OPS-01", "rollout_week" to 6, "replay_certificate_sha256" to uncertSha.removePrefix("sha256:")),
                nowUtc = nowWall.plusSeconds(7),
            ),
        )
        val uncertSign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = uncertProp.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = uncertProp.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(ent, uncertProp.stagedProposalId!!, uncertProp.contentSha256!!, "cred_g3m_cfo", kpCfo, ++cfoCnt),
                nowUtc = nowWall.plusSeconds(8),
            ),
        )
        assertEquals(
            "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.configureLane5bRolloutGate(ent, "OPS-01", 6, true, uncertSha, uncertSign.t3ActId, true, nowWall.plusSeconds(9))
            }.code,
            "G3-M05: C4 unlock without a sealed approval_desk.a04_replay_certificate row must fail",
        )
        a04Engine.recordReplayCertificate(ent, "OPS-01", "ops.reclass", "R2D_UNDO_REPLAY", uncertSha, certifier = actors.cfo, nowUtc = nowWall.plusSeconds(10))
        deskEngine.configureLane5bRolloutGate(ent, "OPS-01", 6, true, uncertSha, uncertSign.t3ActId, true, nowWall.plusSeconds(11))
        writeGate.withEntityChainTx(ent, requestedNowUtc = nowWall.plusSeconds(12)) { tx ->
            tx.registerLifetimeQuotaPolicy("LANE_5B_VELOCITY", "OPS-01", 50_000_000L, "KRW", 0, "STAGE", null, null, 1L, "SLIDING_24H")
            tx.registerLifetimeQuotaPolicy("LANE_5B_VELOCITY", "OPS-01", 50_000_000L, "USD", 2, "STAGE", null, null, 1L, "SLIDING_24H")
        }
        val opsRevSpec = ActionSpecMeta("commercial.v1", "OPS-01", "ops.reclass", "ops.reclass", WorkflowCategory.NON_STATUTORY_TEAM_OPS, isBinding = false, isReversibleInternal = true)
        assertEquals(
            "ERR_LANE5B_CASH_LEG_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    entityId = ent, actor = actors.agent, actionSpec = opsRevSpec, attributedPeriod = periodNov,
                    amount = MinorAmount(100_000L), compartmentId = "OPS",
                    legs = listOf(
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_MRO", amount = MinorAmount(100_000L), functionalAmount = 100_000L),
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "1010_PETTY_CASH", amount = MinorAmount(-100_000L), functionalAmount = -100_000L, isCashLeg = false),
                    ),
                    nowUtc = nowWall.plusSeconds(13),
                )
            }.code,
            "G3-M05: Lane 5B must reject COA CASH account (1010_PETTY_CASH) even with isCashLeg=false",
        )
        assertEquals(
            "ERR_INVALID_FX_CONVERSION",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    entityId = ent, actor = actors.agent, actionSpec = opsRevSpec, attributedPeriod = periodNov,
                    amount = MinorAmount(5_000_000L, "USD", 2), compartmentId = "OPS", counterpartyId = "CP_SPOOF_FX",
                    legs = listOf(
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_MRO", amount = MinorAmount(5_000_000L, "USD", 2), functionalCurrency = "KRW", functionalAmount = 1L),
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "2100_AP", amount = MinorAmount(-5_000_000L, "USD", 2), functionalCurrency = "KRW", functionalAmount = -1L),
                    ),
                    nowUtc = nowWall.plusSeconds(14),
                )
            }.code,
            "G3-M05: Spoofed FX conversion ($50,000 USD -> ₩1 KRW) must fail ERR_INVALID_FX_CONVERSION",
        )

        // --- G3-M06: BT-05 disabled-branch guard inspects full staged payload (intake_format=PDF) ---
        val pdfStagedProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 100_000L,
                payload = mapOf("counterparty_id" to "CP_PDF", "intake_format" to "PDF"), nowUtc = nowWall.plusSeconds(15),
            ),
        )
        assertEquals(
            "ERR_DISABLED_VERIFIED_BRANCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = pdfStagedProp.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = pdfStagedProp.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = nowWall.plusSeconds(16),
                    ),
                )
            }.code,
            "G3-M06: Card 1 must run BT-05 guard across full staged payload (catching intake_format=PDF)",
        )

        // --- G3-M07: Tier-A 5C child step stages real staged_proposal, rejects blank itemId on INVENTORY_LOT, & plan_id immutable in PG ---
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_G3M_ITEM',?,'commercial.v1','OPS-01','mro_contract_calloff','OUTFLOW',
                        ARRAY['CP_M07'],ARRAY['ITEM_OK_1'],2000000,10000000,'KRW',0,?,1)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setTimestamp(3, Timestamp.from(nowWall.plusSeconds(86400L * 30))); ps.executeUpdate() }
            conn.commit()
        }
        writeGate.withEntityChainTx(ent, requestedNowUtc = nowWall.plusSeconds(17)) { tx ->
            tx.registerLifetimeQuotaPolicy("BLANKET_MANDATE", "MND_G3M_ITEM", 10_000_000L, "KRW", 0, "STAGE", null, null, 1L, "SLIDING_30D")
        }
        val (m07PlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01", planTier = PlanTier.TIER_A_MANDATE_CHILD,
                planTitleKo = "G3-M07 계획", aggregateCap = MinorAmount(5_000_000L),
                parentMandateId = "MND_G3M_ITEM", validFromUtc = nowWall, validToUtc = nowWall.plusSeconds(86400L * 10),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_M07"), 2_000_000L, 100, allowedItemIds = listOf("ITEM_OK_1"))),
                interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(18),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, m07PlanId, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, m07PlanId, PlanTier.TIER_A_MANDATE_CHILD, 5_000_000L, "cred_g3m_cfo", kpCfo, ++cfoCnt, actors.cfo),
            nowUtc = nowWall.plusSeconds(19),
        )
        val blankItemRes = deskEngine.executePlanChildStep(
            entityId = ent, planId = m07PlanId, actor = actors.agent,
            requestedLane = ApprovalLane.COMMIT_5A, partyId = "CP_M07",
            amountMinor = 500_000L, unitPriceDriftBps = 0,
            attributedPeriod = periodNov, compartmentId = "OPS", itemId = "ITEM_OK_1",
            legs = listOf(
                LedgerLegInput(bookId = "PHYSICAL", compartmentId = "OPS", resourceClass = "INVENTORY_LOT", itemId = "", accountOrBinId = "BIN_1", stockStatus = "AVAILABLE", amount = MinorAmount(10L, "EA", 0), functionalAmount = 0L),
                LedgerLegInput(bookId = "PHYSICAL", compartmentId = "OPS", resourceClass = "INVENTORY_LOT", itemId = "", accountOrBinId = "BIN_2", stockStatus = "AVAILABLE", amount = MinorAmount(-10L, "EA", 0), functionalAmount = 0L),
            ),
            nowUtc = nowWall.plusSeconds(20),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, blankItemRes.lane, "G3-M07: Blank itemId on INVENTORY_LOT leg must interrupt plan and route to STAGE_5C_DEPT")
        assertEquals("PLAN_INTERRUPT_UNLISTED_ITEM", blankItemRes.reasonCode, "G3-M07: Blank itemId on INVENTORY_LOT leg must trigger PLAN_INTERRUPT_UNLISTED_ITEM")
        val (m07Plan2Id, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01", planTier = PlanTier.TIER_A_MANDATE_CHILD,
                planTitleKo = "G3-M07 5C 스테이징 계획", aggregateCap = MinorAmount(5_000_000L),
                parentMandateId = "MND_G3M_ITEM", validFromUtc = nowWall, validToUtc = nowWall.plusSeconds(86400L * 10),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_M07"), 2_000_000L, 100, allowedItemIds = listOf("ITEM_OK_1"))),
                interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(20).plusMillis(300),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, m07Plan2Id, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, m07Plan2Id, PlanTier.TIER_A_MANDATE_CHILD, 5_000_000L, "cred_g3m_cfo", kpCfo, ++cfoCnt, actors.cfo),
            nowUtc = nowWall.plusSeconds(20).plusMillis(600),
        )
        val tierA5cRes = deskEngine.executePlanChildStep(
            entityId = ent, planId = m07Plan2Id, actor = actors.agent,
            requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_M07",
            amountMinor = 500_000L, unitPriceDriftBps = 0,
            attributedPeriod = periodNov, compartmentId = "OPS", itemId = "ITEM_OK_1",
            nowUtc = nowWall.plusSeconds(21),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, tierA5cRes.lane)
        assertNotNull(tierA5cRes.stagedProposalId, "G3-M07: Tier-A STAGE_5C_DEPT child step must stage a real public.staged_proposal")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val planIdErr = assertFailsWith<SQLException> {
                conn.prepareStatement("UPDATE approval_desk.execution_plan SET plan_id = ? WHERE entity_id = ? AND plan_id = ?").use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setObject(3, m07Plan2Id); ps.executeUpdate()
                }
            }
            assertTrue(planIdErr.message?.contains("ERR_EXEC_PLAN_IMMUTABLE_FIELDS") == true, "G3-M07: plan_id update must be blocked by fn_guard_execution_plan (got ${planIdErr.message})")
            conn.rollback()
        }

        // --- G3-M08: Card 4 tampered declined option rejected + Card 5T rejects non-amendment 5D act ---
        val card4M08Prop = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 200_000L,
                payload = mapOf(
                    "counterparty_id" to "CP_M08",
                    "options" to listOf(
                        mapOf("option_code" to "OPT_A", "won_impact_minor" to 200_000L, "preflight_bundle_sha256" to "sha256:m08a"),
                        mapOf("option_code" to "OPT_B", "won_impact_minor" to 50_000L, "preflight_bundle_sha256" to "sha256:m08b"),
                    ),
                ),
                nowUtc = nowWall.plusSeconds(22),
            ),
        )
        assertEquals(
            "ERR_WYSIWYS_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signOptionsFirstCard(
                    OptionsFirstSignRequest(
                        entityId = ent, proposalId = card4M08Prop.stagedProposalId!!, actor = actors.cfo,
                        expectedContentSha256 = card4M08Prop.contentSha256!!, attributedPeriod = periodNov,
                        moduleId = "FN-01", packId = "vendor.finance.v1", recordType = "fin.ap_voucher", compartmentId = "FINANCE",
                        options = listOf(
                            OptionCandidate("OPT_A", "A", 200_000L, 0, 0, "REVERSIBLE", "low", "sha256:m08a"),
                            OptionCandidate("OPT_B", "B", 999_999L, 0, 0, "REVERSIBLE", "tampered", "sha256:m08b"),
                        ),
                        chosenOptionCode = "OPT_A", outcomeWatch = OutcomeWatchSpec("W", listOf("CP_M08"), 14),
                        rationaleCode = "M08_DECL_TAMPER", nowUtc = nowWall.plusSeconds(23),
                    ),
                )
            }.code,
            "G3-M08: Tampering declined option wonImpactMinor vs staged proposal must fail ERR_WYSIWYS_MISMATCH",
        )
        val nonAmendProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D", exposureMinor = 300_000L,
                payload = mapOf("contract_id" to "MSA-M08", "party_id" to "CP_M08_5T", "amount_minor" to 300_000L),
                nowUtc = nowWall.plusSeconds(24),
            ),
        )
        val nonAmendSign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = nonAmendProp.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = nonAmendProp.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                passkeyAssertion = buildCard1Assertion(ent, nonAmendProp.stagedProposalId!!, nonAmendProp.contentSha256!!, "cred_g3m_cfo", kpCfo, ++cfoCnt, exposureMinor = 300_000L),
                nowUtc = nowWall.plusSeconds(25),
            ),
        )
        assertEquals(
            "ERR_5T_SIGNED_AMENDMENT_INVALID",
            assertFailsWith<Layer0Error> {
                deskEngine.recordTruthConflict5T(
                    entityId = ent, compartmentId = "FINANCE", contractId = "MSA-M08", partyId = "CP_M08_5T",
                    claimChannel = "MANUAL_FORM", originTaint = OriginTaint.INTERNAL_TRUSTED,
                    signedAmountMinor = 400_000L, claimedAmountMinor = 300_000L, claimSummaryKo = "비수정 전표 5T 우회",
                    disposition = TruthConflictDisposition.HONOR_AS_SIGNED_AMENDMENT, rationaleCode = "M08_NON_AMEND",
                    actor = actors.cfo, signedAmendmentActId = nonAmendSign.t3ActId, nowUtc = nowWall.plusSeconds(26),
                )
            }.code,
            "G3-M08: Card 5T must reject 5D act whose record_type is not an amendment/override (fin.ap_voucher)",
        )

        // --- G3-M09: Closed CASH_PAYOUT_OUTBOX_CHANNELS allowlist (non-cash 'CUSTOM_PAYMENT_NOTIFY' does NOT trigger cash boundary!) ---
        val nonCashOutboxSub = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.cfo, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", uiLaneLabel = "DIRECT", payload = mapOf("k" to "v"),
                queueOutboxExportKey = "M09_NOTIFY_01", queueOutboxChannel = "CUSTOM_PAYMENT_NOTIFY",
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(100_000L), functionalAmount = 100_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-100_000L), functionalAmount = -100_000L),
                ),
                nowUtc = nowWall.plusSeconds(27),
            ),
        )
        val claimedM09 = writeGate.outboxClaim(ent, "worker-m09")!!
        writeGate.outboxFinalize(claimedM09.outboxId, "worker-m09", claimedM09.dispatchAttempts, "DISPATCHED", mapOf("ref" to "NOTIFY-1"))
        val m09R2dReq = R2dUnwindRequest(
            entityId = ent, rootEventId = nonCashOutboxSub.eventId!!, actor = actors.cfo,
            originalOccurredOn = LocalDate.of(2026, 11, 20), originalAttributedPeriod = periodNov,
            reasonCode = "NON_CASH_NOTIFY_TEST", nowUtc = nowWall.plusSeconds(28),
        )
        val (_, m09R2dSha) = deskEngine.previewR2dUnwindWysiwysDoc(m09R2dReq)
        val m09R2dRes = deskEngine.executeR2dUnwind(
            m09R2dReq.copy(passkeyAssertion = buildAssertion("cred_g3m_cfo", kpCfo, m09R2dSha, ++cfoCnt)),
        )
        assertFalse(m09R2dRes.cashBoundaryCrossed, "G3-M09: Non-cash outbox channel 'CUSTOM_PAYMENT_NOTIFY' must NOT falsely trip cash boundary")

        // --- G3-M10: buildKstDigestBatch auto-classifies STAGED_UNVERIFIED from taint_envelope_json & enforces maxUnverified=3 even with empty unverifiedCandidateIds ---
        val entM10 = EntityId("ENT_CG4_G3_M10")
        val m10Actors = seedTenant(entM10, "g3m10")
        for (i in 1..5) {
            writeGate.submit(
                SubmitBundle(
                    entityId = entM10, actor = m10Actors.agent, packId = "commercial.v1", moduleId = "OPS-01",
                    recordType = "ops.routine_check", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                    compartmentId = "OPS", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 10_000L * i,
                    taint = TaintEnvelope(OriginTaint.EXTERNAL_UNTRUSTED, verified = false),
                    payload = mapOf("seq" to i), nowUtc = nowWall.plusSeconds(30L + i),
                ),
            )
        }
        val digestM10 = deskEngine.buildKstDigestBatch(
            entityId = entM10, seatId = "SEAT_CFO", caller = m10Actors.cfo,
            nowUtc = nowWall.plusSeconds(40), unverifiedCandidateIds = emptyList(),
        )
        assertEquals(3, digestM10.unverifiedCandidatesIncluded.size, "G3-M10: C2 digest must auto-classify STAGED_UNVERIFIED from persisted taint_envelope_json and cap at 3 even when unverifiedCandidateIds is empty")
        assertEquals(2, digestM10.unverifiedCandidatesDeferred, "G3-M10: Remaining 2 unverified routine proposals must be deferred")

        // --- G3-M11 + G3-m03 + G3-m04: RUNG_1_READ preservation, expired mandate replay reject, diversity_key conflict, View 1 wide margin, ignored createdCount dedup conflict ---
        val entM11 = EntityId("ENT_CG4_G3_M11")
        val m11Actors = seedTenant(entM11, "g3m11")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "UPDATE public.entitlement_module SET valid_to_seq = 1 WHERE entity_id = ? AND module_id = 'MF-01' AND valid_to_seq IS NULL",
            ).use { ps -> ps.setString(1, entM11.value); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO public.entitlement_module (
                    row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                    activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq
                ) VALUES (?, ?, 'MF-01', 'manufacturing.v1', 'core', 'SEAT_OPS_LEAD', 'LIVE', 'EXPERT_SAMPLED', 'RUNG_1_READ', 'OUTCOME_GATED_CRUTCH', TRUE, 1)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entM11.value); ps.executeUpdate() }
            conn.commit()
        }
        a04Engine.recordSettledOutcome(
            entityId = entM11, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence", diversityKey = "div_r1",
            exposureMinor = 100_000L, settledOn = LocalDate.now(kst),
            hadReversal = true, reversalWonMinor = 100_000L, isStatutoryOrSafetyBreach = true,
            eventId = UUID.randomUUID(),
        )
        val fbR1 = a04Engine.evaluateAndEnforceAutoFallback(entM11, "MF-01", "mf01.internal_wo_resequence", periodNov, nowUtc = nowWall.plusSeconds(42))
        assertFalse(fbR1.triggered, "G3-M11(a): Ungraduated RUNG_1_READ module must not trigger fallback promotion")
        val rungAfter = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT eval_rung FROM public.entitlement_module WHERE entity_id = ? AND module_id = 'MF-01' AND valid_to_seq IS NULL ORDER BY valid_from_seq DESC LIMIT 1").use { ps ->
                ps.setString(1, entM11.value)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
        }
        assertEquals("RUNG_1_READ", rungAfter, "G3-M11(a): Auto-fallback must NEVER promote RUNG_1_READ up to RUNG_2_DRAFT")

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_EXPIRED_G3',?,'manufacturing.v1','MF-01','mf01.internal_wo_resequence','OUTFLOW',
                        ARRAY['CP_EXP'],NULL,1000000,5000000,'KRW',0,?,1)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entM11.value); ps.setTimestamp(3, Timestamp.from(nowWall.minusSeconds(3600L))); ps.executeUpdate() }
            conn.commit()
        }
        assertEquals(
            "ERR_A04_GRADUATION_BAR_UNMET",
            assertFailsWith<Layer0Error> {
                a04Engine.recordReplayCertificate(
                    entM11, "MF-01", "mf01.internal_wo_resequence", "TWELVE_MONTH_REPLAY",
                    CanonicalJson.sha256Tagged("exp_mnd_cert"), mandateId = "MND_EXPIRED_G3",
                    certifier = m11Actors.cfo, nowUtc = nowWall.plusSeconds(44),
                )
            }.code,
            "G3-M11(b): recordReplayCertificate must reject time-expired mandate",
        )

        val divEvt = UUID.randomUUID()
        a04Engine.recordSettledOutcome(
            entityId = entM11, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence", diversityKey = "div_orig",
            exposureMinor = 500_000L, settledOn = LocalDate.now(kst), eventId = divEvt,
        )
        assertEquals(
            "ERR_A04_OUTCOME_CONFLICT",
            assertFailsWith<Layer0Error> {
                a04Engine.recordSettledOutcome(
                    entityId = entM11, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence", diversityKey = "div_SPOOFED",
                    exposureMinor = 500_000L, settledOn = LocalDate.now(kst), eventId = divEvt,
                )
            }.code,
            "G3-m03: Changing diversity_key on an existing settled outcome must fail ERR_A04_OUTCOME_CONFLICT",
        )

        writeGate.submit(
            SubmitBundle(
                entityId = entM11, actor = m11Actors.cfo, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.big_rev", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", uiLaneLabel = "DIRECT", payload = mapOf("tag" to "big_margin"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "1030_BANK", amount = MinorAmount(2_000_000_000_000_000L), functionalAmount = 2_000_000_000_000_000L, isCashLeg = true),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "4010_REVENUE", amount = MinorAmount(-2_000_000_000_000_000L), functionalAmount = -2_000_000_000_000_000L),
                ),
                nowUtc = nowWall.plusSeconds(47),
            ),
        )
        val v1Rows = m4Scoreboard.queryRealizedMarginCashTimeline(entM11, m11Actors.cfo)
        assertTrue(v1Rows.any { it.realizedMarginBpsExact == BigInteger.valueOf(10_000L) }, "G3-M11(e): View 1 must compute wide NUMERIC(38,0) realized_margin_bps without BIGINT overflow")

        deskEngine.recordIgnoredCardsAggregate(
            entityId = entM11, dateKst = LocalDate.now(kst), moduleId = "OPS-01",
            urgencyTier = UrgencyTier.ROUTINE, cardType = CardPattern.STANDARD,
            ignoredCount = 2, caller = m11Actors.cfo, dedupKey = "dedup_g3m04_key",
            createdCount = 5, nowUtc = nowWall.plusSeconds(48),
        )
        assertEquals(
            "ERR_IGNORED_DEDUP_CONFLICT",
            assertFailsWith<Layer0Error> {
                deskEngine.recordIgnoredCardsAggregate(
                    entityId = entM11, dateKst = LocalDate.now(kst), moduleId = "OPS-01",
                    urgencyTier = UrgencyTier.ROUTINE, cardType = CardPattern.STANDARD,
                    ignoredCount = 2, caller = m11Actors.cfo, dedupKey = "dedup_g3m04_key",
                    createdCount = 9, nowUtc = nowWall.plusSeconds(49),
                )
            }.code,
            "G3-m04: Reusing dedupKey with mismatched createdCount must fail ERR_IGNORED_DEDUP_CONFLICT",
        )
    }

    @Test
    fun testR4M01PreProvisionPeriodsAtomicSingleTxAndLeastPrivilegeGrants() {
        val targetPeriods = listOf(PeriodId("2028-04"), PeriodId("2028-05"))
        ApprovalDeskSchemaBootstrap.preProvisionPeriodsAndReapplyGrants(cfg, targetPeriods)

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            for (p in targetPeriods) {
                val provisioned = conn.prepareStatement("SELECT public.fn_period_partitions_provisioned(?)").use { ps ->
                    ps.setString(1, p.value)
                    ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getBoolean(1) }
                }
                assertTrue(provisioned, "R3-M01: Period ${p.value} partitions must be provisioned")
            }

            // Single-TX atomicity proof: newly created partition pg_class.xmin MUST equal the pg_class.xmin of
            // approval_desk.splitting_spend_ledger whose relacl was tightened in the exact same transaction.
            val partXmin = conn.prepareStatement(
                "SELECT c.xmin::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relname = 'event_p_2028_04'",
            ).use { ps -> ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) } }
            val grantXmin = conn.prepareStatement(
                "SELECT c.xmin::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'approval_desk' AND c.relname = 'splitting_spend_ledger'",
            ).use { ps -> ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) } }
            assertEquals(
                partXmin,
                grantXmin,
                "R3-M01: Partition provisioning and least-privilege approval_desk grant lockdown must commit atomically in one PG transaction",
            )

            for (tbl in ApprovalDeskModule.APPEND_ONLY_TABLES) {
                for (role in listOf(cfg.writerRole, "l0_mod_writer_approval_desk")) {
                    val hasUpdate = conn.prepareStatement("SELECT has_table_privilege(?, ?, 'UPDATE')").use { ps ->
                        ps.setString(1, role); ps.setString(2, tbl)
                        ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getBoolean(1) }
                    }
                    assertFalse(hasUpdate, "R3-M01: Role '$role' must NOT hold UPDATE on append-only table '$tbl' after preProvisionPeriodsAndReapplyGrants")
                }
                val readerSelect = conn.prepareStatement("SELECT has_table_privilege(?, ?, 'SELECT')").use { ps ->
                    ps.setString(1, cfg.readerRole); ps.setString(2, tbl)
                    ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getBoolean(1) }
                }
                assertFalse(readerSelect, "R3-M01: Shared reader '${cfg.readerRole}' must hold ZERO SELECT on base table '$tbl'")
            }
        }
    }

    @Test
    fun testR4M02TierAStage5cNoDoubleCountStructuredPayloadAndCompensation() {
        val ent = EntityId("ENT_CG4_R4_M02")
        val actors = seedTenant(ent, "r4m02")
        val nowWall = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val kpCfo = genP256()
        var cfoCnt = 0L
        enrollSelf(ent, "cred_r4m02_cfo", actors.cfo, kpCfo, nowWall.minusSeconds(120))
        deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, caller = actors.cfo, nowUtc = nowWall.plusSeconds(1))

        // 24h splitting cap = 1,000,000 KRW; step = 600,000 KRW (60% of 24h cap).
        deskEngine.configureEntitySplittingCapPolicy(
            entityId = ent,
            rolling24hCapMinor = 1_000_000L,
            rolling30dCapMinor = 5_000_000L,
            caller = actors.cfo,
            counterpartyId = "CP_R4M02",
            contractId = "__ANY__",
            nowUtc = nowWall.plusSeconds(2),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_R4M02',?,'commercial.v1','OPS-01','mro_contract_calloff','OUTFLOW',
                        ARRAY['CP_R4M02'],NULL,2000000,10000000,'KRW',0,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(nowWall.plusSeconds(86400L * 30)))
                ps.executeUpdate()
            }
            conn.commit()
        }

        val (plan1Id, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "R4-M02 5C 스테이징 계획",
                aggregateCap = MinorAmount(5_000_000L), parentMandateId = "MND_R4M02",
                validFromUtc = nowWall, validToUtc = nowWall.plusSeconds(86400L * 10),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_R4M02"), 2_000_000L, 100)),
                interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(3),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, plan1Id, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, plan1Id, PlanTier.TIER_A_MANDATE_CHILD, 5_000_000L, "cred_r4m02_cfo", kpCfo, ++cfoCnt, actors.cfo),
            nowUtc = nowWall.plusSeconds(4),
        )

        // (i) 60% of 24h splitting cap stages under Tier-A STAGE_5C_DEPT and signs off cleanly on Card 1 without 2x double-count.
        val stepLegs = listOf(
            LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_MRO", amount = MinorAmount(600_000L), functionalAmount = 600_000L, partyId = "CP_R4M02"),
            LedgerLegInput(compartmentId = "OPS", accountOrBinId = "2100_AP", amount = MinorAmount(-600_000L), functionalAmount = -600_000L, partyId = "CP_R4M02"),
        )
        val staged5c = deskEngine.executePlanChildStep(
            entityId = ent, planId = plan1Id, actor = actors.agent,
            requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_R4M02",
            amountMinor = 600_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov,
            compartmentId = "OPS", legs = stepLegs, nowUtc = nowWall.plusSeconds(5),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, staged5c.lane)
        val childProposalId = assertNotNull(staged5c.stagedProposalId, "R3-M02(i): Tier-A STAGE_5C_DEPT must return stagedProposalId")

        val spendBeforeSign = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val cnt = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.splitting_spend_ledger WHERE entity_id = ? AND counterparty_id = 'CP_R4M02'").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) }
            }
            conn.rollback(); cnt
        }
        assertEquals(0, spendBeforeSign, "R3-M02(i): STAGE_5C_DEPT must NOT pre-record spend in splitting_spend_ledger before human sign-off")

        val propSha = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT proposal_content_sha256 FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, childProposalId)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
        }
        val signedCard1 = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = childProposalId, actor = actors.opsLead,
                expectedContentSha256 = propSha, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                nowUtc = nowWall.plusSeconds(6),
            ),
        )
        assertNotNull(signedCard1.eventId, "R3-M02(i): Card 1 sign-off of 60% Tier-A 5C child must succeed without false splitting rejection")
        val (spendRowsAfterSign, spendTotalAfterSign) = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val res = conn.prepareStatement("SELECT COUNT(*), COALESCE(SUM(functional_krw_minor), 0) FROM approval_desk.splitting_spend_ledger WHERE entity_id = ? AND counterparty_id = 'CP_R4M02'").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) to rs.getLong(2) }
            }
            conn.rollback(); res
        }
        assertEquals(1, spendRowsAfterSign, "R3-M02(i): Exactly 1 spend row must exist after Card 1 sign-off")
        assertEquals(600_000L, spendTotalAfterSign, "R3-M02(i): Spend ledger total must be 600,000 KRW (1x, not 2x)")

        // (ii) Unstructured/oversized string payload (>64 chars) fails closed with 0 quota burned and 0 new staged_proposal rows.
        val beforePropsCount = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT COUNT(*) FROM public.staged_proposal WHERE entity_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) }
            }
        }
        assertEquals(
            "ERR_FREE_TEXT_MUST_USE_ENVELOPE",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = plan1Id, actor = actors.agent,
                    requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_R4M02",
                    amountMinor = 200_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov,
                    compartmentId = "OPS", stepPayload = mapOf("notes" to "A".repeat(80)),
                    nowUtc = nowWall.plusSeconds(7),
                )
            }.code,
            "R3-M02(ii): Oversized >64-char stepPayload must fail closed with ERR_FREE_TEXT_MUST_USE_ENVELOPE before tx #1",
        )
        val (afterConsumed, afterPropsCount, afterPlanQuota, afterMandateQuota) = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val consumed = conn.prepareStatement("SELECT consumed_minor FROM approval_desk.execution_plan WHERE entity_id = ? AND plan_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, plan1Id); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            val props = conn.prepareStatement("SELECT COUNT(*) FROM public.staged_proposal WHERE entity_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) }
            }
            val pQuota = conn.prepareStatement("SELECT COALESCE(SUM(delta_minor), 0) FROM public.quota_ledger_entry WHERE entity_id = ? AND counter_namespace = 'EXECUTION_PLAN' AND scope_key = ?").use { ps ->
                ps.setString(1, ent.value); ps.setString(2, plan1Id.toString()); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            val mQuota = conn.prepareStatement("SELECT COALESCE(SUM(delta_minor), 0) FROM public.quota_ledger_entry WHERE entity_id = ? AND counter_namespace = 'BLANKET_MANDATE' AND scope_key = 'MND_R4M02'").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            conn.rollback(); listOf(consumed, props.toLong(), pQuota, mQuota)
        }
        assertEquals(600_000L, afterConsumed, "R3-M02(ii): Rejected >64-char stepPayload must burn 0 execution_plan.consumed_minor")
        assertEquals(beforePropsCount.toLong(), afterPropsCount, "R3-M02(ii): Rejected >64-char stepPayload must create 0 staged_proposal rows")
        assertEquals(600_000L, afterPlanQuota, "R3-M02(ii): Rejected >64-char stepPayload must burn 0 EXECUTION_PLAN quota")
        assertEquals(600_000L, afterMandateQuota, "R3-M02(ii): Rejected >64-char stepPayload must burn 0 BLANKET_MANDATE quota")

        // (iii) Compensation: if tx #1 fails AFTER pendingStage is submitted, compensation invalidates the staged proposal cleanly.
        val (compPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "R4-M02 보상 검증 계획",
                aggregateCap = MinorAmount(2_000_000L), parentMandateId = "MND_R4M02",
                validFromUtc = nowWall, validToUtc = nowWall.plusSeconds(86400L * 10),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_R4M02"), 1_000_000L, 100)),
                interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(8),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, compPlanId, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, compPlanId, PlanTier.TIER_A_MANDATE_CHILD, 2_000_000L, "cred_r4m02_cfo", kpCfo, ++cfoCnt, actors.cfo),
            nowUtc = nowWall.plusSeconds(9),
        )
        val executor = java.util.concurrent.Executors.newSingleThreadExecutor()
        var preStagedPropId: UUID? = null
        try {
            DriverManager.getConnection(cfg.jdbcUrl(), cfg.writerRole, cfg.writerPassword).use { blockerConn ->
                blockerConn.autoCommit = false
                ApprovalDeskRls.setEntityContextInTx(blockerConn, ent)
                blockerConn.prepareStatement(
                    "UPDATE approval_desk.execution_plan SET status = 'HALTED_INTERRUPT', updated_at_utc = ? WHERE entity_id = ? AND plan_id = ?",
                ).use { ps ->
                    ps.setTimestamp(1, Timestamp.from(nowWall.plusSeconds(10)))
                    ps.setString(2, ent.value)
                    ps.setObject(3, compPlanId)
                    assertEquals(1, ps.executeUpdate())
                }
                val fut = executor.submit<Throwable?> {
                    try {
                        deskEngine.executePlanChildStep(
                            entityId = ent, planId = compPlanId, actor = actors.agent,
                            requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_R4M02",
                            amountMinor = 200_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov,
                            compartmentId = "OPS", nowUtc = nowWall.plusSeconds(11),
                        )
                        null
                    } catch (t: Throwable) {
                        t
                    }
                }
                try {
                    val deadline = System.currentTimeMillis() + 3_000L
                    while (System.currentTimeMillis() < deadline && preStagedPropId == null) {
                        writerPool.connection.use { probeConn ->
                            probeConn.prepareStatement(
                                """
                                SELECT proposal_id FROM public.staged_proposal
                                WHERE entity_id = ?
                                  AND record_type = 'mro_contract_calloff'
                                  AND bundle_payload_json->'payload'->>'plan_id' = ?
                                  AND status = 'PENDING_APPROVAL'
                                ORDER BY created_at_utc DESC LIMIT 1
                                """.trimIndent(),
                            ).use { ps ->
                                ps.setString(1, ent.value); ps.setString(2, compPlanId.toString())
                                ps.executeQuery().use { rs -> if (rs.next()) preStagedPropId = rs.getObject(1) as UUID }
                            }
                        }
                        if (preStagedPropId == null) Thread.sleep(25)
                    }
                } finally {
                    blockerConn.commit()
                }
                val thrown = fut.get(15, java.util.concurrent.TimeUnit.SECONDS)
                assertNotNull(preStagedPropId, "R3-M02(iii): Tier-A STAGE_5C_DEPT must submit pendingStage BEFORE tx #1 commits")
                assertTrue(thrown is Layer0Error && thrown.code == "ERR_PLAN_NOT_COMMITTED", "R3-M02(iii): tx #1 must fail ERR_PLAN_NOT_COMMITTED after concurrent HALTED_INTERRUPT (got $thrown)")
            }
        } finally {
            executor.shutdownNow()
        }
        val (compStatus, compConsumed, compActCount) = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val st = conn.prepareStatement("SELECT status FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, preStagedPropId!!); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
            val cons = conn.prepareStatement("SELECT consumed_minor FROM approval_desk.execution_plan WHERE entity_id = ? AND plan_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, compPlanId); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            val acts = conn.prepareStatement("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ? AND staged_proposal_id = ? AND act_kind = 'SYS:PLAN_CHILD_5C_STAGE_COMPENSATED'").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, preStagedPropId!!); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) }
            }
            conn.rollback(); Triple(st, cons, acts)
        }
        assertEquals("SUPERSEDED_INVALIDATED", compStatus, "R3-M02(iii): Failed tx #1 must compensate by invalidating the pre-staged proposal")
        assertEquals(0L, compConsumed, "R3-M02(iii): Failed tx #1 must leave execution_plan.consumed_minor = 0")
        assertEquals(1, compActCount, "R3-M02(iii): Compensation must seal SYS:PLAN_CHILD_5C_STAGE_COMPENSATED in t3.sealed_act")
    }

    @Test
    fun testR4M03UnlistedCurrencyFxConversionFailsClosed() {
        val ent = EntityId("ENT_CG4_R4_M03")
        val actors = seedTenant(ent, "r4m03")
        val nowWall = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            for ((ccy, scale) in listOf("THB" to 2.toShort(), "VND" to 0.toShort())) {
                conn.prepareStatement(
                    "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,'${ent.value}','SEAT_FIN_MGR','vendor.finance.v1','fin.ap_voucher',500000000,1000000000,?,?,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, ccy); ps.setShort(3, scale); ps.executeUpdate()
                }
            }
            conn.commit()
        }

        val thbStaged = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 100_000L, currencyCode = "THB",
                payload = mapOf("counterparty_id" to "CP_THB"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(100_000L, "THB", 2), functionalCurrency = "KRW", functionalAmount = 1L, partyId = "CP_THB"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-100_000L, "THB", 2), functionalCurrency = "KRW", functionalAmount = -1L, partyId = "CP_THB"),
                ),
                nowUtc = nowWall.plusSeconds(1),
            ),
        )
        assertEquals(
            "ERR_INVALID_FX_CONVERSION",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = thbStaged.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = thbStaged.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = nowWall.plusSeconds(2),
                    ),
                )
            }.code,
            "R3-M03: Unlisted currency THB with spoofed functionalAmount=1L must fail closed with ERR_INVALID_FX_CONVERSION",
        )

        val vndStaged = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 50_000_000L, currencyCode = "VND",
                payload = mapOf("counterparty_id" to "CP_VND"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(50_000_000L, "VND", 0), functionalCurrency = "KRW", functionalAmount = 1L, partyId = "CP_VND"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-50_000_000L, "VND", 0), functionalCurrency = "KRW", functionalAmount = -1L, partyId = "CP_VND"),
                ),
                nowUtc = nowWall.plusSeconds(3),
            ),
        )
        assertEquals(
            "ERR_INVALID_FX_CONVERSION",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = vndStaged.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = vndStaged.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = nowWall.plusSeconds(4),
                    ),
                )
            }.code,
            "R3-M03: Unlisted currency VND with spoofed functionalAmount=1L must fail closed with ERR_INVALID_FX_CONVERSION",
        )
    }

    @Test
    fun testR4M04CrutchTierAMandateChildEnforcesGraduatedMandateBinding() {
        val ent = EntityId("ENT_CG4_R4_M04")
        val actors = seedTenant(ent, "r4m04")
        val nowWall = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val kpCfo = genP256()
        val kpOps = genP256()
        var cfoCnt = 0L
        var opsCnt = 0L
        enrollSelf(ent, "cred_r4m04_cfo", actors.cfo, kpCfo, nowWall.minusSeconds(120))
        enrollSelf(ent, "cred_r4m04_ops", actors.opsLead, kpOps, nowWall.minusSeconds(110))
        deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, caller = actors.cfo, nowUtc = nowWall.plusSeconds(1))

        // Seed an ungraduated Mandate B alongside Mandate A (MND_CG4_MF01 from seedTenant).
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_UNGRAD_B',?,'manufacturing.v1','MF-01','mf01.internal_wo_resequence','OUTFLOW',
                        ARRAY['CP_MRO'],NULL,2000000,30000000,'KRW',0,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(Instant.parse("2027-01-01T00:00:00Z"))); ps.executeUpdate()
            }
            conn.commit()
        }

        // Graduate MF-01 strictly against MND_CG4_MF01 (valid_from_seq=0).
        val baseDate = LocalDate.of(2026, 11, 15)
        for (i in 0 until 200) {
            a04Engine.recordSettledOutcome(
                ent, "MF-01", "mf01.internal_wo_resequence", "div_r4m04_${(i % 20) + 1}",
                exposureMinor = if (i < 12) 1_500_000L else 400_000L,
                settledOn = baseDate.minusDays(65L - (i.toLong() * 65L) / 200L),
                currencyCode = "KRW",
            )
        }
        for (kind in listOf("R2D_UNDO_REPLAY", "TWELVE_MONTH_REPLAY")) {
            a04Engine.recordReplayCertificate(
                ent, "MF-01", "mf01.internal_wo_resequence", kind,
                CanonicalJson.sha256Tagged("r4m04_$kind"), "MND_CG4_MF01", actors.cfo, nowUtc = nowWall.plusSeconds(2),
            )
        }
        a04Engine.recordBlindCheck(
            ent, "MF-01", "mf01.internal_wo_resequence", "QUARTERLY_N15_EXPERT_DRIFT",
            sampleSize = 15, defectCount = 0, trapSuiteSize = 50, trapSuitePassed = true, passed = true,
            checkedAtUtc = nowWall.minusSeconds(3600L), reviewerSeatId = "SEAT_CFO",
        )
        val gradReq = A04GraduationRequest(
            ent, "MF-01", "mf01.internal_wo_resequence", "MND_CG4_MF01", actors.opsLead, actors.cfo, periodNov,
            r2dUndoReplayPassed = true, twelveMonthReplayPassed = true, nowUtc = nowWall.plusSeconds(3),
        )
        val (_, gradSha) = a04Engine.previewGraduationWysiwysDoc(gradReq)
        a04Engine.graduateActionSpec(
            gradReq.copy(
                ownerPasskeyAssertion = buildAssertion("cred_r4m04_ops", kpOps, gradSha, ++opsCnt),
                cfoPasskeyAssertion = buildAssertion("cred_r4m04_cfo", kpCfo, gradSha, ++cfoCnt),
            ),
        )

        // (a) Staging TIER_A_MANDATE_CHILD under ungraduated Mandate B MUST fail ERR_A04_GRADUATION_BAR_UNMET.
        assertEquals(
            "ERR_A04_GRADUATION_BAR_UNMET",
            assertFailsWith<Layer0Error> {
                deskEngine.stagePlanFirstCard(
                    PlanFirstRequest(
                        entityId = ent, proposer = actors.opsLead, moduleId = "MF-01",
                        planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "미졸업 Mandate B 차단",
                        aggregateCap = MinorAmount(5_000_000L), parentMandateId = "MND_UNGRAD_B",
                        validFromUtc = nowWall, validToUtc = Instant.parse("2026-12-30T00:00:00Z"),
                        allowedSteps = listOf(PlanAllowedStep("manufacturing.v1", "mf01.internal_wo_resequence", null, listOf("CP_MRO"), 1_000_000L, 100)),
                        interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(4),
                    ),
                )
            }.code,
            "R3-M04(a): TIER_A_MANDATE_CHILD on OUTCOME_GATED_CRUTCH must reject ungraduated parent Mandate B at staging",
        )

        // (b) Stage two plans under graduated MND_CG4_MF01 (valid_from_seq=0); approve planExec BEFORE rotation,
        // keep planAppr pending, then rotate MND_CG4_MF01 to valid_from_seq=50 so BOTH approve & child execution reject!
        val (planExecId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "MF-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "졸업 Mandate A 실행 검증",
                aggregateCap = MinorAmount(3_000_000L), parentMandateId = "MND_CG4_MF01",
                validFromUtc = nowWall, validToUtc = Instant.parse("2026-12-30T00:00:00Z"),
                allowedSteps = listOf(PlanAllowedStep("manufacturing.v1", "mf01.internal_wo_resequence", null, listOf("CP_MRO"), 1_000_000L, 100)),
                interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(5),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, planExecId, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, planExecId, PlanTier.TIER_A_MANDATE_CHILD, 3_000_000L, "cred_r4m04_cfo", kpCfo, ++cfoCnt, actors.cfo),
            nowUtc = nowWall.plusSeconds(6),
        )
        val (planApprId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "MF-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "졸업 Mandate A 승인 검증",
                aggregateCap = MinorAmount(3_000_000L), parentMandateId = "MND_CG4_MF01",
                validFromUtc = nowWall, validToUtc = Instant.parse("2026-12-30T00:00:00Z"),
                allowedSteps = listOf(PlanAllowedStep("manufacturing.v1", "mf01.internal_wo_resequence", null, listOf("CP_MRO"), 1_000_000L, 100)),
                interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(7),
            ),
        )
        // Rotate MND_CG4_MF01 from valid_from_seq=0 -> valid_from_seq=50 (ungraduated revision).
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "UPDATE public.b3a_blanket_mandate SET valid_to_seq = 50 WHERE entity_id = ? AND mandate_id = 'MND_CG4_MF01' AND valid_to_seq IS NULL",
            ).use { ps -> ps.setString(1, ent.value); assertEquals(1, ps.executeUpdate()) }
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_CG4_MF01',?,'manufacturing.v1','MF-01','mf01.internal_wo_resequence','OUTFLOW',
                        ARRAY['CP_MRO'],NULL,2000000,30000000,'KRW',0,?,50)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(Instant.parse("2027-01-01T00:00:00Z"))); ps.executeUpdate()
            }
            conn.commit()
        }

        assertEquals(
            "ERR_A04_GRADUATION_BAR_UNMET",
            assertFailsWith<Layer0Error> {
                deskEngine.approvePlanFirstCard(
                    ent, planApprId, actors.cfo, periodNov,
                    passkeyAssertion = buildPlanAssertion(ent, planApprId, PlanTier.TIER_A_MANDATE_CHILD, 3_000_000L, "cred_r4m04_cfo", kpCfo, ++cfoCnt, actors.cfo),
                    nowUtc = nowWall.plusSeconds(8),
                )
            }.code,
            "R3-M04(b): approvePlanFirstCard must reject TIER_A_MANDATE_CHILD when parent mandate valid_from_seq drifted from graduated binding",
        )
        assertEquals(
            "ERR_A04_GRADUATION_BAR_UNMET",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = planExecId, actor = actors.agent,
                    requestedLane = ApprovalLane.COMMIT_5A, partyId = "CP_MRO",
                    amountMinor = 500_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov,
                    compartmentId = "OPS", nowUtc = nowWall.plusSeconds(9),
                )
            }.code,
            "R3-M04(c): executePlanChildStep must reject TIER_A_MANDATE_CHILD when parent mandate valid_from_seq drifted from graduated binding",
        )
    }

    @Test
    fun testR4m01MalformedBase64PasskeyUpgradeSurvivesIdempotently() {
        val ent = EntityId("ENT_CG4_R4_M01_SQL")
        val validKey = b64(genP256())
        val whitespaceKey = validKey.chunked(16).joinToString("\n")
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = false
            val badRows = listOf(
                "cred_bad_1" to "A=",
                "cred_bad_2" to "A==",
                "cred_bad_3" to "AAAAA=",
                "cred_good_ws" to whitespaceKey,
            )
            for ((idx, pair) in badRows.withIndex()) {
                conn.prepareStatement(
                    """
                    INSERT INTO approval_desk.t1_webauthn_passkey
                        (entity_id, credential_id, person_token_id, principal_key_id, rp_id, public_key_spki_b64, status)
                    VALUES (?,?,?,?,?,?,'ACTIVE')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, ent.value)
                    ps.setString(2, pair.first)
                    ps.setString(3, "pers_bad_$idx")
                    ps.setString(4, "pkey_bad_$idx")
                    ps.setString(5, rpId)
                    ps.setString(6, pair.second)
                    ps.executeUpdate()
                }
            }
            conn.commit()
        }

        // Pass 1 & Pass 2 idempotent SQL re-apply must succeed cleanly with zero base64 decode crash!
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            val stored = linkedMapOf<String, String>()
            conn.prepareStatement(
                "SELECT credential_id, public_key_spki_b64 FROM approval_desk.t1_webauthn_passkey WHERE entity_id = ?",
            ).use { ps ->
                ps.setString(1, ent.value)
                ps.executeQuery().use { rs ->
                    while (rs.next()) stored[rs.getString(1)] = rs.getString(2)
                }
            }
            assertEquals("A=", stored["cred_bad_1"])
            assertEquals("A==", stored["cred_bad_2"])
            assertEquals("AAAAA=", stored["cred_bad_3"])
            assertEquals(validKey, stored["cred_good_ws"], "R3-m01: Valid whitespace-padded passkey must still canonicalize cleanly")
        }
    }

    @Test
    fun testR4m02Prior24hExposureScaleIsolationAndLeglessCard4WonImpact() {
        val ent = EntityId("ENT_CG4_R4_M02_SCALE")
        val actors = seedTenant(ent, "r4m02sc")
        val nowWall = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            // Two distinct scales for USD on the same seat/pack/recordType: scale=2 (cents) vs scale=0 (whole dollars).
            conn.prepareStatement(
                "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,?,?,?,100000,150000,'USD',2,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, "SEAT_FIN_MGR")
                ps.setString(4, "vendor.finance.v1"); ps.setString(5, "fin.ap_voucher"); ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,?,?,?,1000,1500,'USD',0,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, "SEAT_FIN_MGR")
                ps.setString(4, "vendor.finance.v1"); ps.setString(5, "fin.ap_voucher"); ps.executeUpdate()
            }
            // KRW scale=0 matrix for leg-less Card 4 won_impact_minor cap (single=5M, 24h=6M).
            conn.prepareStatement(
                "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,?,?,?,5000000,6000000,'KRW',0,0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.setString(3, "SEAT_OPS_LEAD")
                ps.setString(4, "commercial.v1"); ps.setString(5, "ops.card4_cap"); ps.executeUpdate()
            }
            conn.commit()
        }

        // (a) Commit USD scale=2 ($800.00 = 80,000 cents). Must NOT pollute USD scale=0 24h bucket (cap 1,500)!
        val usdScale2Prop = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 80_000L, currencyCode = "USD",
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(80_000L, "USD", 2), functionalCurrency = "KRW", functionalAmount = 1_120_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-80_000L, "USD", 2), functionalCurrency = "KRW", functionalAmount = -1_120_000L),
                ),
                nowUtc = nowWall.plusSeconds(1),
            ),
        )
        deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = usdScale2Prop.stagedProposalId!!, actor = actors.finMgr,
                expectedContentSha256 = usdScale2Prop.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = nowWall.plusSeconds(2),
            ),
        )

        val usdScale0OkProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 1_000L, currencyCode = "USD",
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(1_000L, "USD", 0), functionalCurrency = "KRW", functionalAmount = 1_400_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-1_000L, "USD", 0), functionalCurrency = "KRW", functionalAmount = -1_400_000L),
                ),
                nowUtc = nowWall.plusSeconds(3),
            ),
        )
        val scale0Signed = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = usdScale0OkProp.stagedProposalId!!, actor = actors.finMgr,
                expectedContentSha256 = usdScale0OkProp.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = nowWall.plusSeconds(4),
            ),
        )
        assertNotNull(scale0Signed.eventId, "R3-m02(a): USD scale=2 raw integers (80,000) must NOT contaminate USD scale=0 24h cap (1,500)")

        val usdScale0OverProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C",
                exposureMinor = 600L, currencyCode = "USD",
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "5010_COGS", amount = MinorAmount(600L, "USD", 0), functionalCurrency = "KRW", functionalAmount = 840_000L),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "2510_AP", amount = MinorAmount(-600L, "USD", 0), functionalCurrency = "KRW", functionalAmount = -840_000L),
                ),
                nowUtc = nowWall.plusSeconds(5),
            ),
        )
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = usdScale0OverProp.stagedProposalId!!, actor = actors.finMgr,
                        expectedContentSha256 = usdScale0OverProp.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW, nowUtc = nowWall.plusSeconds(6),
                    ),
                )
            }.code,
            "R3-m02(a): Same-scale USD scale=0 commits (1,000 + 600 > 1,500) must still trip ERR_EXCEEDS_AUTHORITY_CAP",
        )

        // (b) Leg-less KRW Card 4 commits with understated sp.exposure_minor=0 must count ABS(won_impact_minor) in 24h prior exposure!
        val c4Prop1 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "commercial.v1", moduleId = "OPS-01",
                recordType = "ops.card4_cap", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "OPS", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 0L, currencyCode = "KRW",
                payload = mapOf(
                    "options" to listOf(
                        mapOf("option_code" to "OPT_A", "won_impact_minor" to -4_500_000L, "preflight_bundle_sha256" to "sha256:c4a1"),
                        mapOf("option_code" to "OPT_B", "won_impact_minor" to -1_000_000L, "preflight_bundle_sha256" to "sha256:c4b1"),
                    ),
                ),
                nowUtc = nowWall.plusSeconds(7),
            ),
        )
        deskEngine.signOptionsFirstCard(
            OptionsFirstSignRequest(
                entityId = ent, proposalId = c4Prop1.stagedProposalId!!, actor = actors.opsLead,
                expectedContentSha256 = c4Prop1.contentSha256!!, attributedPeriod = periodNov,
                moduleId = "OPS-01", packId = "commercial.v1", recordType = "ops.card4_cap", compartmentId = "OPS",
                options = listOf(
                    OptionCandidate("OPT_A", "대안 A", -4_500_000L, 0, 0, "REVERSIBLE", "low", "sha256:c4a1"),
                    OptionCandidate("OPT_B", "대안 B", -1_000_000L, 0, 0, "REVERSIBLE", "low", "sha256:c4b1"),
                ),
                chosenOptionCode = "OPT_A", outcomeWatch = OutcomeWatchSpec("W", emptyList(), 14),
                rationaleCode = "C4_CAP_1", nowUtc = nowWall.plusSeconds(8),
            ),
        )
        val c4Prop2 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "commercial.v1", moduleId = "OPS-01",
                recordType = "ops.card4_cap", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "OPS", stageAsProposal = true, uiLaneLabel = "5C", exposureMinor = 0L, currencyCode = "KRW",
                payload = mapOf(
                    "options" to listOf(
                        mapOf("option_code" to "OPT_C", "won_impact_minor" to -2_000_000L, "preflight_bundle_sha256" to "sha256:c4c2"),
                        mapOf("option_code" to "OPT_D", "won_impact_minor" to -500_000L, "preflight_bundle_sha256" to "sha256:c4d2"),
                    ),
                ),
                nowUtc = nowWall.plusSeconds(9),
            ),
        )
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                deskEngine.signOptionsFirstCard(
                    OptionsFirstSignRequest(
                        entityId = ent, proposalId = c4Prop2.stagedProposalId!!, actor = actors.opsLead,
                        expectedContentSha256 = c4Prop2.contentSha256!!, attributedPeriod = periodNov,
                        moduleId = "OPS-01", packId = "commercial.v1", recordType = "ops.card4_cap", compartmentId = "OPS",
                        options = listOf(
                            OptionCandidate("OPT_C", "대안 C", -2_000_000L, 0, 0, "REVERSIBLE", "low", "sha256:c4c2"),
                            OptionCandidate("OPT_D", "대안 D", -500_000L, 0, 0, "REVERSIBLE", "low", "sha256:c4d2"),
                        ),
                        chosenOptionCode = "OPT_C", outcomeWatch = OutcomeWatchSpec("W", emptyList(), 14),
                        rationaleCode = "C4_CAP_2", nowUtc = nowWall.plusSeconds(10),
                    ),
                )
            }.code,
            "R3-m02(b): Second leg-less Card 4 commit (4.5M + 2.0M > 6.0M 24h cap) must count prior ABS(won_impact_minor) and fail ERR_EXCEEDS_AUTHORITY_CAP",
        )
    }

    @Test
    fun testR4m03C4Week5Lane5bRejectsTwelveMonthReplayCertAlone() {
        val ent = EntityId("ENT_CG4_R4_M03_C4")
        val actors = seedTenant(ent, "r4m03c4")
        val nowWall = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val kpCfo = genP256()
        var cfoCnt = 0L
        enrollSelf(ent, "cred_r4m03c4_cfo", actors.cfo, kpCfo, nowWall.minusSeconds(120))

        val cert12mRaw = CanonicalJson.sha256Tagged("r4m03_12m_only_cert").removePrefix("sha256:")
        val cert12mSha = "sha256:$cert12mRaw"
        a04Engine.recordReplayCertificate(
            ent, "OPS-01", "ops.reclass", "TWELVE_MONTH_REPLAY", cert12mSha,
            certifier = actors.cfo, nowUtc = nowWall.plusSeconds(1),
        )
        val c4Staged12m = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "sys.core", moduleId = "OPS-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "GOV", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("module_id" to "OPS-01", "rollout_week" to 6, "replay_certificate_sha256" to cert12mRaw),
                nowUtc = nowWall.plusSeconds(2),
            ),
        )
        val c4Sign12m = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = c4Staged12m.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = c4Staged12m.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.AUTHORITY_CAP_POLICY,
                passkeyAssertion = buildCard1Assertion(ent, c4Staged12m.stagedProposalId!!, c4Staged12m.contentSha256!!, "cred_r4m03c4_cfo", kpCfo, ++cfoCnt),
                nowUtc = nowWall.plusSeconds(3),
            ),
        )
        assertEquals(
            "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.configureLane5bRolloutGate(
                    ent, "OPS-01", rolloutWeek = 6, exactUndoReplayPassed = true,
                    replayCertificateSha256 = cert12mSha, cfoUnlockActId = c4Sign12m.t3ActId,
                    enableLane5b = true, nowUtc = nowWall.plusSeconds(4),
                )
            }.code,
            "R3-m03: TWELVE_MONTH_REPLAY certificate alone must NOT unlock C4 Week-5 Lane 5B",
        )

        // Contrast: R2D_UNDO_REPLAY certificate DOES unlock C4 Week-5 Lane 5B cleanly.
        val certR2dRaw = CanonicalJson.sha256Tagged("r4m03_r2d_undo_cert").removePrefix("sha256:")
        val certR2dSha = "sha256:$certR2dRaw"
        a04Engine.recordReplayCertificate(
            ent, "OPS-01", "ops.reclass", "R2D_UNDO_REPLAY", certR2dSha,
            certifier = actors.cfo, nowUtc = nowWall.plusSeconds(5),
        )
        val c4StagedR2d = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "sys.core", moduleId = "OPS-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                compartmentId = "GOV", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("module_id" to "OPS-01", "rollout_week" to 6, "replay_certificate_sha256" to certR2dRaw),
                nowUtc = nowWall.plusSeconds(6),
            ),
        )
        val c4SignR2d = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = c4StagedR2d.stagedProposalId!!, actor = actors.cfo,
                expectedContentSha256 = c4StagedR2d.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.AUTHORITY_CAP_POLICY,
                passkeyAssertion = buildCard1Assertion(ent, c4StagedR2d.stagedProposalId!!, c4StagedR2d.contentSha256!!, "cred_r4m03c4_cfo", kpCfo, ++cfoCnt),
                nowUtc = nowWall.plusSeconds(7),
            ),
        )
        deskEngine.configureLane5bRolloutGate(
            ent, "OPS-01", rolloutWeek = 6, exactUndoReplayPassed = true,
            replayCertificateSha256 = certR2dSha, cfoUnlockActId = c4SignR2d.t3ActId,
            enableLane5b = true, nowUtc = nowWall.plusSeconds(8),
        )
    }

    @Test
    fun testR5M01RaceAPrematureSignOffBlockedAndTerminalCompensationPreserved() {
        val ent = EntityId("ENT_CG4_R5_M01_A")
        val actors = seedTenant(ent, "r5m01a")
        val nowWall = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val kpCfo = genP256()
        var cfoCnt = 0L
        enrollSelf(ent, "cred_r5m01a_cfo", actors.cfo, kpCfo, nowWall.minusSeconds(120))
        deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, caller = actors.cfo, nowUtc = nowWall.plusSeconds(1))
        deskEngine.configureEntitySplittingCapPolicy(
            entityId = ent,
            rolling24hCapMinor = 1_000_000L,
            rolling30dCapMinor = 5_000_000L,
            caller = actors.cfo,
            counterpartyId = "CP_R5M01A",
            contractId = "__ANY__",
            nowUtc = nowWall.plusSeconds(2),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_R5M01A',?,'commercial.v1','OPS-01','mro_contract_calloff','OUTFLOW',
                        ARRAY['CP_R5M01A'],NULL,2000000,10000000,'KRW',0,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(nowWall.plusSeconds(86400L * 30)))
                ps.executeUpdate()
            }
            conn.commit()
        }

        val (planId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "R5-M01 Race A 검증 계획",
                aggregateCap = MinorAmount(5_000_000L), parentMandateId = "MND_R5M01A",
                validFromUtc = nowWall, validToUtc = nowWall.plusSeconds(86400L * 10),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_R5M01A"), 2_000_000L, 100)),
                interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(3),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, planId, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, planId, PlanTier.TIER_A_MANDATE_CHILD, 5_000_000L, "cred_r5m01a_cfo", kpCfo, ++cfoCnt, actors.cfo),
            nowUtc = nowWall.plusSeconds(4),
        )

        val stepLegs = listOf(
            LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_MRO", amount = MinorAmount(600_000L), functionalAmount = 600_000L, partyId = "CP_R5M01A"),
            LedgerLegInput(compartmentId = "OPS", accountOrBinId = "2100_AP", amount = MinorAmount(-600_000L), functionalAmount = -600_000L, partyId = "CP_R5M01A"),
        )

        // (i) Pre-staged plan_child_stage_5c proposal BEFORE STAGE:PLAN_CHILD_5C commits must be blocked on Card 1 AND Card 2 (APPROVE & REJECT).
        val prematureBundle = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.agent, packId = "commercial.v1", moduleId = "OPS-01",
                recordType = "mro_contract_calloff", recordId = UUID.randomUUID(),
                occurredOn = LocalDate.of(2026, 11, 20), attributedPeriod = periodNov,
                bookId = "STATUTORY", compartmentId = "OPS", stageAsProposal = true, uiLaneLabel = "5C",
                batchGroupKey = "GRP_R5_M01A", exposureMinor = 600_000L, currencyCode = "KRW",
                payload = mapOf(
                    "plan_child_stage_5c" to true,
                    "plan_id" to planId.toString(),
                    "party_id" to "CP_R5M01A",
                    "amount_minor" to 600_000L,
                    "unit_price_drift_bps" to 0,
                ),
                legs = stepLegs, nowUtc = nowWall.plusSeconds(5),
            ),
        )
        val prematurePropId = assertNotNull(prematureBundle.stagedProposalId)
        val prematureSha = assertNotNull(prematureBundle.contentSha256)
        val (eventsBeforePremature, legsBeforePremature) = writerPool.connection.use { conn ->
            val ev = conn.prepareStatement("SELECT COUNT(*) FROM public.event WHERE entity_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) }
            }
            val lg = conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) }
            }
            ev to lg
        }
        assertEquals(
            "ERR_PLAN_CHILD_STAGE_NOT_COMMITTED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = prematurePropId, actor = actors.opsLead,
                        expectedContentSha256 = prematureSha, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                        nowUtc = nowWall.plusSeconds(6),
                    ),
                )
            }.code,
            "R5-M01 Race A(i): Card 1 sign-off before STAGE:PLAN_CHILD_5C commits must fail closed",
        )
        assertEquals(
            "ERR_PLAN_CHILD_STAGE_NOT_COMMITTED",
            assertFailsWith<Layer0Error> {
                deskEngine.signBatchCard(
                    entityId = ent,
                    itemDecisions = listOf(BatchItemDecision(prematurePropId, "APPROVE", prematureSha)),
                    actor = actors.opsLead,
                    nowUtc = nowWall.plusSeconds(7),
                )
            }.code,
            "R5-M01 Race A(i): Card 2 batch APPROVE before STAGE:PLAN_CHILD_5C commits must fail closed",
        )
        assertEquals(
            "ERR_PLAN_CHILD_STAGE_NOT_COMMITTED",
            assertFailsWith<Layer0Error> {
                deskEngine.signBatchCard(
                    entityId = ent,
                    itemDecisions = listOf(BatchItemDecision(prematurePropId, "REJECT", prematureSha)),
                    actor = actors.opsLead,
                    nowUtc = nowWall.plusSeconds(8),
                )
            }.code,
            "R5-M01 Race A(i): Card 2 batch REJECT before STAGE:PLAN_CHILD_5C commits must fail closed",
        )
        val (eventsAfterPremature, legsAfterPremature, prematureStatus) = writerPool.connection.use { conn ->
            val ev = conn.prepareStatement("SELECT COUNT(*) FROM public.event WHERE entity_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) }
            }
            val lg = conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) }
            }
            val st = conn.prepareStatement("SELECT status FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, prematurePropId); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
            Triple(ev, lg, st)
        }
        assertEquals(eventsBeforePremature, eventsAfterPremature, "R5-M01 Race A(i): Blocked premature sign-off must commit 0 events")
        assertEquals(legsBeforePremature, legsAfterPremature, "R5-M01 Race A(i): Blocked premature sign-off must commit 0 ledger legs")
        assertEquals("PENDING_APPROVAL", prematureStatus, "R5-M01 Race A(i): Blocked premature proposal must remain PENDING_APPROVAL")

        // (ii) If staged_proposal is already APPROVED_COMMITTED when compensation runs, sealPlanChildCompensationInTx preserves APPROVED_COMMITTED and seals 0 compensation acts.
        val executor = java.util.concurrent.Executors.newSingleThreadExecutor()
        var racedPropId: UUID? = null
        try {
            DriverManager.getConnection(cfg.jdbcUrl(), cfg.writerRole, cfg.writerPassword).use { blockerConn ->
                blockerConn.autoCommit = false
                ApprovalDeskRls.setEntityContextInTx(blockerConn, ent)
                blockerConn.prepareStatement(
                    "SELECT 1 FROM approval_desk.execution_plan WHERE entity_id = ? AND plan_id = ? FOR UPDATE",
                ).use { ps ->
                    ps.setString(1, ent.value); ps.setObject(2, planId)
                    ps.executeQuery().use { rs -> assertTrue(rs.next()) }
                }
                val fut = executor.submit<Throwable?> {
                    try {
                        deskEngine.executePlanChildStep(
                            entityId = ent, planId = planId, actor = actors.agent,
                            requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_R5M01A",
                            amountMinor = 600_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov,
                            compartmentId = "OPS", legs = stepLegs, nowUtc = nowWall.plusSeconds(9),
                        )
                        null
                    } catch (t: Throwable) {
                        t
                    }
                }
                try {
                    val deadline = System.currentTimeMillis() + 3_000L
                    while (System.currentTimeMillis() < deadline && racedPropId == null) {
                        writerPool.connection.use { probeConn ->
                            probeConn.prepareStatement(
                                """
                                SELECT proposal_id FROM public.staged_proposal
                                WHERE entity_id = ? AND proposal_id <> ?
                                  AND record_type = 'mro_contract_calloff'
                                  AND bundle_payload_json->'payload'->>'plan_id' = ?
                                  AND status = 'PENDING_APPROVAL'
                                ORDER BY created_at_utc DESC LIMIT 1
                                """.trimIndent(),
                            ).use { ps ->
                                ps.setString(1, ent.value); ps.setObject(2, prematurePropId); ps.setString(3, planId.toString())
                                ps.executeQuery().use { rs -> if (rs.next()) racedPropId = rs.getObject(1) as UUID }
                            }
                        }
                        if (racedPropId == null) Thread.sleep(25)
                    }
                    assertNotNull(racedPropId, "R5-M01 Race A(ii): Tx #1 must stage proposal while Tx #2 waits on execution_plan lock")
                    blockerConn.prepareStatement(
                        "UPDATE public.staged_proposal SET status = 'APPROVED_COMMITTED', updated_at_utc = ? WHERE entity_id = ? AND proposal_id = ?",
                    ).use { ps ->
                        ps.setTimestamp(1, Timestamp.from(nowWall.plusSeconds(10)))
                        ps.setString(2, ent.value)
                        ps.setObject(3, racedPropId!!)
                        assertEquals(1, ps.executeUpdate())
                    }
                } finally {
                    blockerConn.commit()
                }
                val thrown = fut.get(15, java.util.concurrent.TimeUnit.SECONDS)
                assertTrue(
                    thrown is Layer0Error && thrown.code == "ERR_PLAN_CONCURRENT_STATE_CHANGE",
                    "R5-M01 Race A(ii): Tx #2 must fail ERR_PLAN_CONCURRENT_STATE_CHANGE when proposal is already APPROVED_COMMITTED (got $thrown)",
                )
            }
        } finally {
            executor.shutdownNow()
        }
        val (racedStatus, racedMarker, racedCompActs, racedPlanConsumed) = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val (st, mk) = conn.prepareStatement(
                "SELECT status, bundle_payload_json->'payload'->>'plan_child_stage_5c' FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?",
            ).use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, racedPropId!!)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) to rs.getString(2) }
            }
            val compActs = conn.prepareStatement(
                "SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ? AND staged_proposal_id = ? AND act_kind = 'SYS:PLAN_CHILD_5C_STAGE_COMPENSATED'",
            ).use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, racedPropId!!)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) }
            }
            val cons = conn.prepareStatement("SELECT consumed_minor FROM approval_desk.execution_plan WHERE entity_id = ? AND plan_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, planId)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            conn.rollback(); listOf(st, mk, compActs, cons)
        }
        assertEquals("true", racedMarker, "R5-M01 Race A(ii): Pre-staged Tier-A 5C proposal must carry structured marker plan_child_stage_5c=true")
        assertEquals("APPROVED_COMMITTED", racedStatus, "R5-M01 Race A(ii): Compensation must NOT overwrite APPROVED_COMMITTED to SUPERSEDED_INVALIDATED")
        assertEquals(0, racedCompActs, "R5-M01 Race A(ii): Compensation must seal 0 SYS:PLAN_CHILD_5C_STAGE_COMPENSATED acts on APPROVED_COMMITTED row")
        assertEquals(0L, racedPlanConsumed, "R5-M01 Race A(ii): Aborted Tx #2 must leave execution_plan.consumed_minor = 0")

        // (iii) After Tx #2 legitimately commits STAGE:PLAN_CHILD_5C, 60%-of-cap Card 1 sign-off succeeds with exact 1x spend and quota.
        val staged5c = deskEngine.executePlanChildStep(
            entityId = ent, planId = planId, actor = actors.agent,
            requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_R5M01A",
            amountMinor = 600_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov,
            compartmentId = "OPS", legs = stepLegs, nowUtc = nowWall.plusSeconds(11),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, staged5c.lane)
        val legitPropId = assertNotNull(staged5c.stagedProposalId)
        val (legitSha, legitMarker, stageActCount) = writerPool.connection.use { conn ->
            val (sha, mk) = conn.prepareStatement(
                "SELECT proposal_content_sha256, bundle_payload_json->'payload'->>'plan_child_stage_5c' FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?",
            ).use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, legitPropId)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) to rs.getString(2) }
            }
            val stageCnt = conn.prepareStatement(
                "SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ? AND act_kind = 'STAGE:PLAN_CHILD_5C' AND outcome = 'COMMITTED' AND staged_proposal_id = ?",
            ).use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, legitPropId)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) }
            }
            Triple(sha, mk, stageCnt)
        }
        assertEquals("true", legitMarker, "R5-M01 Race A(iii): Committed Tier-A 5C proposal must carry plan_child_stage_5c=true")
        assertEquals(1, stageActCount, "R5-M01 Race A(iii): Tx #2 must seal STAGE:PLAN_CHILD_5C linked to staged_proposal_id")

        val signedCard1 = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = legitPropId, actor = actors.opsLead,
                expectedContentSha256 = legitSha, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                nowUtc = nowWall.plusSeconds(12),
            ),
        )
        assertNotNull(signedCard1.eventId, "R5-M01 Race A(iii): Legitimate 60%-of-cap Card 1 sign-off must succeed after STAGE:PLAN_CHILD_5C commits")
        val (spendRows, spendTotal, planConsumed, planQuota, mandateQuota) = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val (spRows, spSum) = conn.prepareStatement(
                "SELECT COUNT(*), COALESCE(SUM(functional_krw_minor), 0) FROM approval_desk.splitting_spend_ledger WHERE entity_id = ? AND counterparty_id = 'CP_R5M01A'",
            ).use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) to rs.getLong(2) }
            }
            val cons = conn.prepareStatement("SELECT consumed_minor FROM approval_desk.execution_plan WHERE entity_id = ? AND plan_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, planId); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            val pQ = conn.prepareStatement("SELECT COALESCE(SUM(delta_minor), 0) FROM public.quota_ledger_entry WHERE entity_id = ? AND counter_namespace = 'EXECUTION_PLAN' AND scope_key = ?").use { ps ->
                ps.setString(1, ent.value); ps.setString(2, planId.toString()); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            val mQ = conn.prepareStatement("SELECT COALESCE(SUM(delta_minor), 0) FROM public.quota_ledger_entry WHERE entity_id = ? AND counter_namespace = 'BLANKET_MANDATE' AND scope_key = 'MND_R5M01A'").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            conn.rollback(); listOf(spRows, spSum, cons, pQ, mQ)
        }
        assertEquals(1L, spendRows, "R5-M01 Race A(iii): Exactly 1 spend row after legitimate Card 1 sign-off")
        assertEquals(600_000L, spendTotal, "R5-M01 Race A(iii): Spend total must be exact 1x (600,000 KRW)")
        assertEquals(600_000L, planConsumed, "R5-M01 Race A(iii): execution_plan.consumed_minor must be exact 1x (600,000 KRW)")
        assertEquals(600_000L, planQuota, "R5-M01 Race A(iii): EXECUTION_PLAN quota must be exact 1x (600,000 KRW)")
        assertEquals(600_000L, mandateQuota, "R5-M01 Race A(iii): BLANKET_MANDATE quota must be exact 1x (600,000 KRW)")
    }

    @Test
    fun testR5M01RaceBConcurrentRejectAndTightPreflightZeroThrowaway() {
        val ent = EntityId("ENT_CG4_R5_M01_B")
        val actors = seedTenant(ent, "r5m01b")
        val nowWall = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val kpCfo = genP256()
        val kpOps = genP256()
        var cfoCnt = 0L
        var opsCnt = 0L
        enrollSelf(ent, "cred_r5m01b_cfo", actors.cfo, kpCfo, nowWall.minusSeconds(120))
        enrollSelf(ent, "cred_r5m01b_ops", actors.opsLead, kpOps, nowWall.minusSeconds(110))
        deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, caller = actors.cfo, nowUtc = nowWall.plusSeconds(1))
        deskEngine.configureEntitySplittingCapPolicy(
            entityId = ent,
            rolling24hCapMinor = 1_000_000L,
            rolling30dCapMinor = 5_000_000L,
            caller = actors.cfo,
            counterpartyId = "CP_R5M01B",
            contractId = "__ANY__",
            nowUtc = nowWall.plusSeconds(2),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_R5M01B_KRW',?,'commercial.v1','OPS-01','mro_contract_calloff','OUTFLOW',
                        ARRAY['CP_R5M01B'],NULL,2000000,1500000,'KRW',0,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(nowWall.plusSeconds(86400L * 30)))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_R5M01B_THB',?,'commercial.v1','OPS-01','mro_contract_calloff','OUTFLOW',
                        ARRAY['CP_R5M01B'],NULL,200000,500000,'THB',2,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(nowWall.plusSeconds(86400L * 30)))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,'${ent.value}','SEAT_CFO','commercial.v1','mro_contract_calloff',50000000,150000000,'THB',2,0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.executeUpdate() }
            conn.commit()
        }

        val (krwPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "R5-M01 Race B KRW 계획",
                aggregateCap = MinorAmount(1_500_000L), parentMandateId = "MND_R5M01B_KRW",
                validFromUtc = nowWall, validToUtc = nowWall.plusSeconds(86400L * 10),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_R5M01B"), 1_500_000L, 100)),
                interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(3),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, krwPlanId, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, krwPlanId, PlanTier.TIER_A_MANDATE_CHILD, 1_500_000L, "cred_r5m01b_cfo", kpCfo, ++cfoCnt, actors.cfo),
            nowUtc = nowWall.plusSeconds(4),
        )

        // (i) Concurrent flip to REJECTED between Tx #1 and Tx #2 must throw ERR_PLAN_CONCURRENT_STATE_CHANGE with 0 quota debited and preserve REJECTED status.
        val executor = java.util.concurrent.Executors.newSingleThreadExecutor()
        var rejectedPropId: UUID? = null
        try {
            DriverManager.getConnection(cfg.jdbcUrl(), cfg.writerRole, cfg.writerPassword).use { blockerConn ->
                blockerConn.autoCommit = false
                ApprovalDeskRls.setEntityContextInTx(blockerConn, ent)
                blockerConn.prepareStatement(
                    "SELECT 1 FROM approval_desk.execution_plan WHERE entity_id = ? AND plan_id = ? FOR UPDATE",
                ).use { ps ->
                    ps.setString(1, ent.value); ps.setObject(2, krwPlanId)
                    ps.executeQuery().use { rs -> assertTrue(rs.next()) }
                }
                val fut = executor.submit<Throwable?> {
                    try {
                        deskEngine.executePlanChildStep(
                            entityId = ent, planId = krwPlanId, actor = actors.agent,
                            requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_R5M01B",
                            amountMinor = 500_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov,
                            compartmentId = "OPS", nowUtc = nowWall.plusSeconds(5),
                        )
                        null
                    } catch (t: Throwable) {
                        t
                    }
                }
                try {
                    val deadline = System.currentTimeMillis() + 3_000L
                    while (System.currentTimeMillis() < deadline && rejectedPropId == null) {
                        writerPool.connection.use { probeConn ->
                            probeConn.prepareStatement(
                                """
                                SELECT proposal_id FROM public.staged_proposal
                                WHERE entity_id = ?
                                  AND record_type = 'mro_contract_calloff'
                                  AND bundle_payload_json->'payload'->>'plan_id' = ?
                                  AND status = 'PENDING_APPROVAL'
                                ORDER BY created_at_utc DESC LIMIT 1
                                """.trimIndent(),
                            ).use { ps ->
                                ps.setString(1, ent.value); ps.setString(2, krwPlanId.toString())
                                ps.executeQuery().use { rs -> if (rs.next()) rejectedPropId = rs.getObject(1) as UUID }
                            }
                        }
                        if (rejectedPropId == null) Thread.sleep(25)
                    }
                    assertNotNull(rejectedPropId, "R5-M01 Race B(i): Tx #1 must stage proposal while Tx #2 waits on execution_plan lock")
                    blockerConn.prepareStatement(
                        "UPDATE public.staged_proposal SET status = 'REJECTED', updated_at_utc = ? WHERE entity_id = ? AND proposal_id = ?",
                    ).use { ps ->
                        ps.setTimestamp(1, Timestamp.from(nowWall.plusSeconds(6)))
                        ps.setString(2, ent.value)
                        ps.setObject(3, rejectedPropId!!)
                        assertEquals(1, ps.executeUpdate())
                    }
                } finally {
                    blockerConn.commit()
                }
                val thrown = fut.get(15, java.util.concurrent.TimeUnit.SECONDS)
                assertTrue(
                    thrown is Layer0Error && thrown.code == "ERR_PLAN_CONCURRENT_STATE_CHANGE",
                    "R5-M01 Race B(i): Tx #2 must fail ERR_PLAN_CONCURRENT_STATE_CHANGE on REJECTED proposal (got $thrown)",
                )
            }
        } finally {
            executor.shutdownNow()
        }
        data class RaceBState(
            val status: String,
            val planConsumed: Long,
            val planQuota: Long,
            val mandateQuota: Long,
            val compActs: Long,
            val stageActs: Long,
        )
        val raceBState = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, ent)
            val st = conn.prepareStatement("SELECT status FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, rejectedPropId!!); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
            val cons = conn.prepareStatement("SELECT consumed_minor FROM approval_desk.execution_plan WHERE entity_id = ? AND plan_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, krwPlanId); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            val pQ = conn.prepareStatement("SELECT COALESCE(SUM(delta_minor), 0) FROM public.quota_ledger_entry WHERE entity_id = ? AND counter_namespace = 'EXECUTION_PLAN' AND scope_key = ?").use { ps ->
                ps.setString(1, ent.value); ps.setString(2, krwPlanId.toString()); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            val mQ = conn.prepareStatement("SELECT COALESCE(SUM(delta_minor), 0) FROM public.quota_ledger_entry WHERE entity_id = ? AND counter_namespace = 'BLANKET_MANDATE' AND scope_key = 'MND_R5M01B_KRW'").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            val cActs = conn.prepareStatement("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ? AND staged_proposal_id = ? AND act_kind = 'SYS:PLAN_CHILD_5C_STAGE_COMPENSATED'").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, rejectedPropId!!); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            val sActs = conn.prepareStatement("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ? AND staged_proposal_id = ? AND act_kind = 'STAGE:PLAN_CHILD_5C'").use { ps ->
                ps.setString(1, ent.value); ps.setObject(2, rejectedPropId!!); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) }
            }
            conn.rollback(); RaceBState(st, cons, pQ, mQ, cActs, sActs)
        }
        assertEquals("REJECTED", raceBState.status, "R5-M01 Race B(i): REJECTED proposal must remain REJECTED (never overwritten to SUPERSEDED_INVALIDATED)")
        assertEquals(0L, raceBState.planConsumed, "R5-M01 Race B(i): execution_plan.consumed_minor must remain 0")
        assertEquals(0L, raceBState.planQuota, "R5-M01 Race B(i): EXECUTION_PLAN quota must remain 0")
        assertEquals(0L, raceBState.mandateQuota, "R5-M01 Race B(i): BLANKET_MANDATE quota must remain 0")
        assertEquals(0L, raceBState.compActs, "R5-M01 Race B(i): 0 contradictory SYS:PLAN_CHILD_5C_STAGE_COMPENSATED acts allowed on REJECTED proposal")
        assertEquals(0L, raceBState.stageActs, "R5-M01 Race B(i): 0 STAGE:PLAN_CHILD_5C acts allowed on REJECTED proposal")

        // (ii) Deterministic failures (unlisted FX currency, over 24h splitting cap, ungraduated crutch mandate, over parent mandate cap, unprovisioned period) fail BEFORE Tx #1 with 0 new staged_proposal rows!
        fun countStagedProposals(): Int = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT COUNT(*) FROM public.staged_proposal WHERE entity_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getInt(1) }
            }
        }

        // (ii-a) Unlisted FX currency (THB)
        val (thbPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "R5-M01 THB 계획",
                aggregateCap = MinorAmount(500_000L, "THB", 2), parentMandateId = "MND_R5M01B_THB",
                validFromUtc = nowWall, validToUtc = nowWall.plusSeconds(86400L * 10),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", null, listOf("CP_R5M01B"), 200_000L, 100)),
                interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(7),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, thbPlanId, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, thbPlanId, PlanTier.TIER_A_MANDATE_CHILD, 500_000L, "cred_r5m01b_cfo", kpCfo, ++cfoCnt, actors.cfo),
            nowUtc = nowWall.plusSeconds(8),
        )
        val propsBeforeThb = countStagedProposals()
        assertEquals(
            "ERR_INVALID_FX_CONVERSION",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = thbPlanId, actor = actors.agent,
                    requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_R5M01B",
                    amountMinor = 10_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov,
                    compartmentId = "OPS",
                    legs = listOf(
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "5100_MRO", amount = MinorAmount(10_000L, "THB", 2), functionalAmount = 4_000L, partyId = "CP_R5M01B"),
                        LedgerLegInput(compartmentId = "OPS", accountOrBinId = "2100_AP", amount = MinorAmount(-10_000L, "THB", 2), functionalAmount = -4_000L, partyId = "CP_R5M01B"),
                    ),
                    nowUtc = nowWall.plusSeconds(9),
                )
            }.code,
            "R5-M01 Race B(ii-a): Unlisted FX currency THB must fail ERR_INVALID_FX_CONVERSION",
        )
        assertEquals(propsBeforeThb, countStagedProposals(), "R5-M01 Race B(ii-a): Unlisted FX rejection must create 0 throwaway staged_proposal rows")

        // (ii-b) Over 24h splitting cap (1,200,000 > 1,000,000 cap, within plan per-step cap 1,500,000)
        val propsBeforeSplit = countStagedProposals()
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = krwPlanId, actor = actors.agent,
                    requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_R5M01B",
                    amountMinor = 1_200_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov,
                    compartmentId = "OPS", nowUtc = nowWall.plusSeconds(10),
                )
            }.code,
            "R5-M01 Race B(ii-b): Over 24h splitting cap must fail ERR_TRANSACTION_SPLITTING_BLOCKED",
        )
        assertEquals(propsBeforeSplit, countStagedProposals(), "R5-M01 Race B(ii-b): Over 24h splitting cap rejection must create 0 throwaway staged_proposal rows")

        // (ii-c) Ungraduated crutch mandate (MF-01 graduated on MND_CG4_MF01@0, then mandate rotated to valid_from_seq=50)
        val baseDate = LocalDate.of(2026, 11, 15)
        for (i in 0 until 200) {
            a04Engine.recordSettledOutcome(
                ent, "MF-01", "mf01.internal_wo_resequence", "div_r5m01b_${(i % 20) + 1}",
                exposureMinor = if (i < 12) 1_500_000L else 400_000L,
                settledOn = baseDate.minusDays(65L - (i.toLong() * 65L) / 200L),
                currencyCode = "KRW",
            )
        }
        for (kind in listOf("R2D_UNDO_REPLAY", "TWELVE_MONTH_REPLAY")) {
            a04Engine.recordReplayCertificate(
                ent, "MF-01", "mf01.internal_wo_resequence", kind,
                CanonicalJson.sha256Tagged("r5m01b_$kind"), "MND_CG4_MF01", actors.cfo, nowUtc = nowWall.plusSeconds(11),
            )
        }
        a04Engine.recordBlindCheck(
            ent, "MF-01", "mf01.internal_wo_resequence", "QUARTERLY_N15_EXPERT_DRIFT",
            sampleSize = 15, defectCount = 0, trapSuiteSize = 50, trapSuitePassed = true, passed = true,
            checkedAtUtc = nowWall.minusSeconds(3600L), reviewerSeatId = "SEAT_CFO",
        )
        val gradReq = A04GraduationRequest(
            ent, "MF-01", "mf01.internal_wo_resequence", "MND_CG4_MF01", actors.opsLead, actors.cfo, periodNov,
            r2dUndoReplayPassed = true, twelveMonthReplayPassed = true, nowUtc = nowWall.plusSeconds(12),
        )
        val (_, gradSha) = a04Engine.previewGraduationWysiwysDoc(gradReq)
        a04Engine.graduateActionSpec(
            gradReq.copy(
                ownerPasskeyAssertion = buildAssertion("cred_r5m01b_ops", kpOps, gradSha, ++opsCnt),
                cfoPasskeyAssertion = buildAssertion("cred_r5m01b_cfo", kpCfo, gradSha, ++cfoCnt),
            ),
        )
        val (crutchPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = actors.opsLead, moduleId = "MF-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "R5-M01 Crutch 5C 계획",
                aggregateCap = MinorAmount(3_000_000L), parentMandateId = "MND_CG4_MF01",
                validFromUtc = nowWall, validToUtc = Instant.parse("2026-12-30T00:00:00Z"),
                allowedSteps = listOf(PlanAllowedStep("manufacturing.v1", "mf01.internal_wo_resequence", null, listOf("CP_MRO"), 1_000_000L, 100)),
                interruptTriggers = listOf("DRIFT"), attributedPeriod = periodNov, nowUtc = nowWall.plusSeconds(13),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, crutchPlanId, actors.cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, crutchPlanId, PlanTier.TIER_A_MANDATE_CHILD, 3_000_000L, "cred_r5m01b_cfo", kpCfo, ++cfoCnt, actors.cfo),
            nowUtc = nowWall.plusSeconds(14),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "UPDATE public.b3a_blanket_mandate SET valid_to_seq = 50 WHERE entity_id = ? AND mandate_id = 'MND_CG4_MF01' AND valid_to_seq IS NULL",
            ).use { ps -> ps.setString(1, ent.value); assertEquals(1, ps.executeUpdate()) }
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_CG4_MF01',?,'manufacturing.v1','MF-01','mf01.internal_wo_resequence','OUTFLOW',
                        ARRAY['CP_MRO'],NULL,2000000,30000000,'KRW',0,?,50)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(Instant.parse("2027-01-01T00:00:00Z"))); ps.executeUpdate()
            }
            conn.commit()
        }
        val propsBeforeCrutch = countStagedProposals()
        assertEquals(
            "ERR_A04_GRADUATION_BAR_UNMET",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = crutchPlanId, actor = actors.agent,
                    requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_MRO",
                    amountMinor = 500_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov,
                    compartmentId = "OPS", nowUtc = nowWall.plusSeconds(15),
                )
            }.code,
            "R5-M01 Race B(ii-c): Ungraduated rotated crutch mandate must fail ERR_A04_GRADUATION_BAR_UNMET",
        )
        assertEquals(propsBeforeCrutch, countStagedProposals(), "R5-M01 Race B(ii-c): Ungraduated crutch mandate rejection must create 0 throwaway staged_proposal rows")

        // (ii-d) Over parent mandate rolling cap (MND_R5M01B_KRW cap = 1,500,000; pre-consume 900,000 via BLANKET_MANDATE quota, then request 700,000 within krwPlanId cap 1,500,000)
        writeGate.withEntityChainTx(ent, requestedNowUtc = nowWall.plusSeconds(16)) { tx ->
            val act = tx.sealAct(
                bundleSha256 = CanonicalJson.sha256Tagged("r5m01b_prior_parent_consume"),
                actKind = "COMMIT:PLAN_CHILD_5A",
                outcome = "COMMITTED",
                uiLaneLabel = "5A",
                authorityBasis = "BLANKET_MANDATE",
                actor = actors.agent,
                actPayloadSha256 = CanonicalJson.sha256Tagged("r5m01b_prior_parent_consume"),
                bumpRecordedSeq = true,
            )
            tx.consumeLifetimeQuotaTranche(
                counterNamespace = "BLANKET_MANDATE",
                scopeKey = "MND_R5M01B_KRW",
                windowBucket = "SLIDING_30D",
                unitCode = "KRW",
                unitScale = 0,
                deltaMinor = 900_000L,
                recordedSeq = act.recordedSeq!!,
                authorityActId = act.actId,
            )
        }
        val propsBeforeParentCap = countStagedProposals()
        assertEquals(
            "ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = krwPlanId, actor = actors.agent,
                    requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_R5M01B",
                    amountMinor = 700_000L, unitPriceDriftBps = 0, attributedPeriod = periodNov,
                    compartmentId = "OPS", nowUtc = nowWall.plusSeconds(17),
                )
            }.code,
            "R5-M01 Race B(ii-d): Over parent mandate rolling cap must fail ERR_CHILD_TRANCHE_EXCEEDS_PARENT",
        )
        assertEquals(propsBeforeParentCap, countStagedProposals(), "R5-M01 Race B(ii-d): Over parent mandate cap rejection must create 0 throwaway staged_proposal rows")

        // (ii-e) Unprovisioned period (2099-12) must fail ERR_PERIOD_PARTITION_NOT_PROVISIONED with 0 throwaway staged_proposal rows.
        val propsBeforeUnprov = countStagedProposals()
        assertEquals(
            "ERR_PERIOD_PARTITION_NOT_PROVISIONED",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = krwPlanId, actor = actors.agent,
                    requestedLane = ApprovalLane.STAGE_5C_DEPT, partyId = "CP_R5M01B",
                    amountMinor = 200_000L, unitPriceDriftBps = 0, attributedPeriod = PeriodId("2099-12"),
                    compartmentId = "OPS", nowUtc = nowWall.plusSeconds(18),
                )
            }.code,
            "R5-M01 Race B(ii-e): Unprovisioned period must fail ERR_PERIOD_PARTITION_NOT_PROVISIONED",
        )
        assertEquals(propsBeforeUnprov, countStagedProposals(), "R5-M01 Race B(ii-e): Unprovisioned period rejection must create 0 throwaway staged_proposal rows")
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private data class TenantActors(
        val staff: ActorRef,
        val opsLead: ActorRef,
        val finMgr: ActorRef,
        val cfo: ActorRef,
        val ceo: ActorRef,
        val dir: ActorRef,
        val agent: ActorRef,
    )

    private fun genP256(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private fun b64(kp: KeyPair): String = Base64.getEncoder().encodeToString(kp.public.encoded)
    private fun signP256Der(kp: KeyPair, bytes: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private); update(bytes) }.sign()

    private fun buildAssertion(credId: String, kp: KeyPair, wysiwysSha: String, nextSignCount: Long): WebAuthnAssertion {
        val challenge = T1AuthAndRecoveryService.buildWebAuthnChallengeB64Url(wysiwysSha)
        val clientData = CanonicalJson.serialize(mapOf("type" to "webauthn.get", "challenge" to challenge, "origin" to originUrl))
        val authData = T1AuthAndRecoveryService.buildAuthenticatorData(rpId, 0x05, nextSignCount)
        val cdHash = CanonicalJson.sha256Bytes(clientData.toByteArray(StandardCharsets.UTF_8))
        return WebAuthnAssertion(credId, clientData, authData, signP256Der(kp, authData + cdHash), 6144)
    }

    private fun enrollSelf(entityId: EntityId, credId: String, actor: ActorRef, kp: KeyPair, nowUtc: Instant) {
        val ch = authService.issueWebAuthnEnrollmentChallenge(entityId, rpId, actor, nowUtc = nowUtc)
        val clientData = CanonicalJson.serialize(mapOf("type" to "webauthn.create", "challenge" to ch.challengeB64, "origin" to originUrl))
        val authData = T1AuthAndRecoveryService.buildAuthenticatorData(rpId, 0x05, 0L)
        val cdHash = CanonicalJson.sha256Bytes(clientData.toByteArray(StandardCharsets.UTF_8))
        authService.registerWebAuthnPasskey(
            entityId = entityId, credentialId = credId, personTokenId = actor.personTokenId!!, principalKeyId = actor.principalKeyId!!,
            rpId = rpId, publicKeySpkiB64 = b64(kp), caller = actor, nowUtc = nowUtc,
            enrollmentProof = WebAuthnEnrollmentProof(ch.challengeId, clientData, authData, signP256Der(kp, authData + cdHash), originUrl, "TLSv1.3"),
        )
    }

    private fun buildCard1Assertion(
        entityId: EntityId,
        proposalId: UUID,
        contentSha256: String,
        credId: String,
        kp: KeyPair,
        nextSignCount: Long,
        exposureMinor: Long = 0L,
        currencyCode: String = "KRW",
        cardPattern: CardPattern = CardPattern.STANDARD,
    ): WebAuthnAssertion {
        val doc = CanonicalJson.serialize(
            linkedMapOf<String, Any?>(
                "schema" to "SignerSawCanonicalDoc_V1",
                "entity_id" to entityId.value,
                "proposal_id" to proposalId.toString(),
                "proposal_content_sha256" to contentSha256,
                "edited_payload_sha256" to null,
                "card_pattern" to cardPattern.sanitizerType,
                "exposure_minor" to exposureMinor,
                "currency_code" to currencyCode,
                "high_risk_confirmations" to HighRiskConfirmations().toCanonicalMap(),
                "rationale_code" to null,
                "precedent_rule_ko" to null,
                "precedent_valid_to_kst" to null,
            ),
        )
        return buildAssertion(credId, kp, CanonicalJson.sha256Tagged(doc), nextSignCount)
    }

    private fun buildPlanAssertion(entityId: EntityId, planId: UUID, @Suppress("UNUSED_PARAMETER") tier: PlanTier, @Suppress("UNUSED_PARAMETER") capMinor: Long, credId: String, kp: KeyPair, nextSignCount: Long, caller: ActorRef): WebAuthnAssertion {
        val (_, docSha) = deskEngine.previewPlanFirstWysiwysDoc(entityId, planId, caller)
        return buildAssertion(credId, kp, docSha, nextSignCount)
    }

    private fun reactivateCredential(entityId: EntityId, actor: ActorRef) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            val curSeq = conn.prepareStatement(
                "SELECT valid_from_seq FROM public.t1_person_credential WHERE entity_id = ? AND person_token_id = ? AND valid_to_seq IS NULL ORDER BY valid_from_seq DESC LIMIT 1",
            ).use { ps -> ps.setString(1, entityId.value); ps.setString(2, actor.personTokenId!!); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getLong(1) } }
            val nextSeq = curSeq + 1L
            conn.prepareStatement("UPDATE public.t1_person_credential SET valid_to_seq = ? WHERE entity_id = ? AND person_token_id = ? AND valid_to_seq IS NULL").use { ps ->
                ps.setLong(1, nextSeq); ps.setString(2, entityId.value); ps.setString(3, actor.personTokenId!!); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',?)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.setString(3, actor.personTokenId!!)
                ps.setString(4, actor.principalKeyId!!); ps.setString(5, "hw_reactivated"); ps.setLong(6, nextSeq); ps.executeUpdate()
            }
            conn.commit()
        }
    }

    private fun seedTenant(entityId: EntityId, tag: String, forSw01: Boolean = false, boardDirectors: Boolean = false): TenantActors {
        val staff = ActorRef(ActorKind.HUMAN, "human:staff_$tag", "SEAT_STAFF", "pers_staff_$tag", "pkey_staff_$tag")
        val opsLead = ActorRef(ActorKind.HUMAN, "human:ops_$tag", "SEAT_OPS_LEAD", "pers_ops_$tag", "pkey_ops_$tag")
        val finMgr = ActorRef(ActorKind.HUMAN, "human:fin_$tag", "SEAT_FIN_MGR", "pers_fin_$tag", "pkey_fin_$tag")
        val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_$tag", "SEAT_CFO", "pers_cfo_$tag", "pkey_cfo_$tag", hw2faVerified = true)
        val ceo = ActorRef(ActorKind.HUMAN, "human:ceo_$tag", "SEAT_CEO", "pers_ceo_$tag", "pkey_ceo_$tag", hw2faVerified = true)
        val dir = ActorRef(ActorKind.HUMAN, "human:dir_$tag", "SEAT_DIR_IND", "pers_dir_$tag", "pkey_dir_$tag", hw2faVerified = true)
        val agent = ActorRef(ActorKind.AGENT, "agent:ops_$tag", agentId = "AGENT_OPS_$tag", sponsorSeatId = "SEAT_OPS_LEAD")
        val eid = entityId.value
        val holdFrom = Timestamp.from(Instant.parse("2026-01-01T00:00:00Z"))

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING").use { ps ->
                ps.setString(1, eid); ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, functional_minor_unit_scale, external_reg_ids_json, iana_timezone, fiscal_year_end_mmdd, required_packs, attributes_json, valid_from_seq) VALUES (?,?,'KR','KRW',0,'{\"biz_reg_no\":\"110-81-99001\"}'::jsonb,'Asia/Seoul','12-31',ARRAY['vendor.finance.v1','commercial.v1'],'{\"company_name_ko\":\"CG4테스트\"}'::jsonb,0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.executeUpdate() }

            val seatDefs = listOf(
                Triple("SEAT_STAFF", "STAFF", arrayOf("FINANCE", "OPS")),
                Triple("SEAT_OPS_LEAD", "OPS_LEAD", arrayOf("OPS", "PLANT_QA")),
                Triple("SEAT_FIN_MGR", "FIN_MGR", arrayOf("FINANCE")),
                Triple("SEAT_CFO", "CFO", arrayOf("FINANCE", "OPS", "GOV", "PLANT_QA")),
                Triple("SEAT_CEO", "CEO", arrayOf("FINANCE", "OPS", "GOV")),
                Triple("SEAT_DIR_IND", "DIR_IND", arrayOf("GOV")),
            )
            for ((sid, code, comps) in seatDefs) {
                val roleTags = if (boardDirectors && sid in setOf("SEAT_CFO", "SEAT_CEO", "SEAT_DIR_IND")) arrayOf("BOARD_DIRECTOR") else emptyArray()
                conn.prepareStatement(
                    "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, sid); ps.setString(3, eid)
                    ps.setString(4, code); ps.setArray(5, conn.createArrayOf("text", comps))
                    ps.setArray(6, conn.createArrayOf("text", roleTags)); ps.executeUpdate()
                }
            }
            for (act in listOf(staff, opsLead, finMgr, cfo, ceo, dir)) {
                conn.prepareStatement(
                    "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.setString(3, act.personTokenId!!)
                    ps.setString(4, act.principalKeyId!!); ps.setString(5, "hw_${act.personTokenId}"); ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY',?,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, "hold_${eid}_${act.seatId}"); ps.setString(3, eid)
                    ps.setString(4, act.seatId!!); ps.setString(5, act.personTokenId!!); ps.setString(6, act.principalKeyId!!)
                    ps.setTimestamp(7, holdFrom); ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_agent_identity (row_id, entity_id, agent_id, module_id, sponsor_seat_id, max_auto_commit, status, valid_from_seq) VALUES (?,?,?,'OPS-01','SEAT_OPS_LEAD',TRUE,'ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.setString(3, agent.agentId!!); ps.executeUpdate() }

            conn.prepareStatement(
                "INSERT INTO public.t1_recovery_quorum (row_id, quorum_id, entity_id, recovery_seat_ids, min_approvals, timelock_hours, status, valid_from_seq) VALUES (?,'REC_CG4_2OF3',?,ARRAY['SEAT_CFO','SEAT_CEO','SEAT_DIR_IND'],2,24,'ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.executeUpdate() }

            val mods = listOf(
                arrayOf("FN-01", "vendor.finance.v1", "SEAT_FIN_MGR", "EXTERNAL_ORACLE", "RUNG_3_AUTO_STATUTORY", "ORACLE_ELIGIBLE"),
                arrayOf("FN-01-RO", "vendor.finance.v1", "SEAT_FIN_MGR", "EXTERNAL_ORACLE", "RUNG_1_READ", "ORACLE_ELIGIBLE"),
                arrayOf("OPS-01", "commercial.v1", "SEAT_OPS_LEAD", "EXTERNAL_ORACLE", "RUNG_3_AUTO_STATUTORY", "ORACLE_ELIGIBLE"),
                arrayOf("MF-01", "manufacturing.v1", "SEAT_OPS_LEAD", "EXPERT_SAMPLED", "RUNG_2_DRAFT", "OUTCOME_GATED_CRUTCH"),
            )
            for (m in mods) {
                conn.prepareStatement(
                    "INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,?,?,?,'${m[2]}','LIVE','${m[3]}','${m[4]}','${m[5]}',TRUE,0)",
                ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.setString(3, m[0]); ps.setString(4, m[1]); ps.setString(5, "core"); ps.executeUpdate() }
            }

            val matrix = listOf(
                Triple("SEAT_FIN_MGR", "vendor.finance.v1", "fin.ap_voucher" to 50_000_000L),
                Triple("SEAT_CFO", "vendor.finance.v1", "fin.ap_voucher" to 200_000_000L),
                Triple("SEAT_CFO", "commercial.v1", "mro_contract_calloff" to 50_000_000L),
                Triple("SEAT_CFO", "commercial.v1", "ops.contract_amend" to 50_000_000L),
                Triple("SEAT_CFO", "manufacturing.v1", "mf01.internal_wo_resequence" to 50_000_000L),
                Triple("SEAT_OPS_LEAD", "commercial.v1", "mro_contract_calloff" to 5_000_000L),
                Triple("SEAT_OPS_LEAD", "commercial.v1", "ops.external_bind" to 5_000_000L),
            )
            for ((sid, pack, pair) in matrix) {
                conn.prepareStatement(
                    "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,?,?,?,?,?,'KRW',0,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.setString(3, sid); ps.setString(4, pack)
                    ps.setString(5, pair.first); ps.setLong(6, pair.second); ps.setLong(7, pair.second * 3L); ps.executeUpdate()
                }
            }

            // Blanket mandates (NULL approved_item_ids = unrestricted; ARRAY[...] = restricted; ARRAY[] = deny-all per PR30-B09)
            val mf01MandateId = if (forSw01) "MND_DEF04_MF01" else "MND_CG4_MF01"
            val mandates: List<Triple<String, String, Pair<String, Array<String>?>>> = listOf(
                Triple("MND_CG4_MRO", "OPS-01", Pair("commercial.v1", null)),
                Triple("MND_CG4_ITEM_LOCKED", "OPS-01", Pair("commercial.v1", arrayOf("ITEM_ALLOWED_001"))),
                Triple(mf01MandateId, "MF-01", Pair("manufacturing.v1", null)),
            )
            for ((mid, mod, pair) in mandates) {
                conn.prepareStatement(
                    """
                    INSERT INTO public.b3a_blanket_mandate
                        (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                         approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                         currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                    VALUES (?,?,?,?,?,?,'OUTFLOW',?,?,2000000,30000000,'KRW',0,?,0)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, mid); ps.setString(3, eid)
                    ps.setString(4, pair.first); ps.setString(5, mod)
                    ps.setString(6, if (mod == "MF-01") "mf01.internal_wo_resequence" else "mro_contract_calloff")
                    ps.setArray(7, conn.createArrayOf("text", arrayOf("CP_MRO")))
                    if (pair.second != null) {
                        ps.setArray(8, conn.createArrayOf("text", pair.second))
                    } else {
                        ps.setNull(8, java.sql.Types.ARRAY)
                    }
                    ps.setTimestamp(9, Timestamp.from(Instant.parse("2027-01-01T00:00:00Z")))
                    ps.executeUpdate()
                }
            }
            conn.commit()
        }
        return TenantActors(staff, opsLead, finMgr, cfo, ceo, dir, agent)
    }

    private fun seedSw01CleanBaseline(entityId: EntityId, actors: TenantActors, baseTs: Instant) {
        val eid = entityId.value
        val periodJan = PeriodId("2026-01")
        val cpRowId = UUID.randomUUID()
        val itemRowId = UUID.randomUUID()
        val cpAttr = mapOf("relationship_kind" to "UNRELATED")
        val itemAttr = mapOf("inventory_account" to "1460_INV", "cogs_account" to "5010_COGS")
        // Seed periods + 1 counterparty + 1 item, then emit exact 1:1 T3 governance events & CHK-08 seals.
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            for (m in 1..12) {
                val p = String.format("2026-%02d", m)
                conn.prepareStatement(
                    "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?,?,'STATUTORY',?,?::date,(?::date + interval '1 month - 1 day')::date,'OPEN',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.setString(3, p)
                    ps.setString(4, "$p-01"); ps.setString(5, "$p-01"); ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?,?,'STATUTORY','2026-12-ADJ1','2026-12-31'::date,'2026-12-31'::date,'OPEN',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO public.t1_counterparty
                    (row_id, entity_id, party_id, external_reg_ids_json, canonical_name, alias_names, party_roles, bank_master_ref, attributes_json, valid_from_seq)
                VALUES (?,?,'VENDOR_DEF04','{"biz_reg_no":"110-81-30001"}'::jsonb,'(주)DEF04공급사',ARRAY[]::TEXT[],ARRAY['VENDOR'],'BANK-DEF04',?::jsonb,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, cpRowId); ps.setString(2, eid); ps.setString(3, CanonicalJson.serialize(cpAttr)); ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.t1_item
                    (row_id, entity_id, item_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq)
                VALUES (?,?,'SKU_DEF04','SKU-DEF04','EA',0,?::jsonb,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, itemRowId); ps.setString(2, eid); ps.setString(3, CanonicalJson.serialize(itemAttr)); ps.executeUpdate()
            }
            conn.commit()
        }
        var sec = 10L
        fun gov(rt: String, payload: Map<String, Any?>) {
            sec += 5L
            writeGate.submit(
                SubmitBundle(
                    entityId = entityId, actor = actors.cfo, packId = "sys.core", moduleId = "FN-01",
                    recordType = rt, occurredOn = LocalDate.of(2026, 1, 2), attributedPeriod = periodJan,
                    compartmentId = "GOV", uiLaneLabel = "DIRECT", payload = payload, nowUtc = baseTs.plusSeconds(sec),
                ),
            )
        }
        // 1:1 T3 governance events matching EVERY column checked by Sw01OfflineVerifier CHK-09!
        val leRowId = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT row_id FROM public.t1_legal_entity WHERE entity_id = ?").use { ps ->
                ps.setString(1, eid); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getObject(1).toString() }
            }
        }
        gov(
            "sys.legal_entity",
            mapOf(
                "row_id" to leRowId,
                "entity_id" to eid,
                "jurisdiction_code" to "KR",
                "functional_currency" to "KRW",
                "functional_minor_unit_scale" to 0L,
                "external_reg_ids_json" to mapOf("biz_reg_no" to "110-81-99001"),
                "iana_timezone" to "Asia/Seoul",
                "fiscal_year_end_mmdd" to "12-31",
                "required_packs" to listOf("vendor.finance.v1", "commercial.v1"),
                "attributes_json" to mapOf("company_name_ko" to "CG4테스트"),
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        gov(
            "sys.counterparty",
            mapOf(
                "row_id" to cpRowId.toString(),
                "party_id" to "VENDOR_DEF04",
                "external_reg_ids_json" to mapOf("biz_reg_no" to "110-81-30001"),
                "canonical_name" to "(주)DEF04공급사",
                "alias_names" to emptyList<String>(),
                "party_roles" to listOf("VENDOR"),
                "bank_master_ref" to "BANK-DEF04",
                "attributes_json" to cpAttr,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        gov(
            "sys.item",
            mapOf(
                "row_id" to itemRowId.toString(),
                "item_id" to "SKU_DEF04",
                "sku_code" to "SKU-DEF04",
                "unit_of_measure" to "EA",
                "unit_scale" to 0L,
                "attributes_json" to itemAttr,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        val seatPayloads = mutableListOf<Map<String, Any?>>()
        val holdingPayloads = mutableListOf<Map<String, Any?>>()
        val periodPayloads = mutableListOf<Map<String, Any?>>()
        writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT row_id, seat_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq FROM public.t1_org_seat WHERE entity_id = ? ORDER BY seat_id").use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        @Suppress("UNCHECKED_CAST")
                        val comps = (rs.getArray(5).array as Array<String>).toList()
                        @Suppress("UNCHECKED_CAST")
                        val tags = (rs.getArray(6).array as Array<String>).toList()
                        seatPayloads.add(
                            mapOf(
                                "row_id" to rs.getObject(1).toString(),
                                "seat_id" to rs.getString(2),
                                "seat_code" to rs.getString(3),
                                "seat_kind" to rs.getString(4),
                                "compartment_ids" to comps,
                                "role_tags" to tags,
                                "status" to rs.getString(7),
                                "valid_from_seq" to rs.getLong(8),
                                "valid_to_seq" to null,
                            ),
                        )
                    }
                }
            }
            conn.prepareStatement("SELECT row_id, holding_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq FROM public.t1_seat_holding WHERE entity_id = ? ORDER BY holding_id").use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        holdingPayloads.add(
                            mapOf(
                                "row_id" to rs.getObject(1).toString(),
                                "holding_id" to rs.getString(2),
                                "seat_id" to rs.getString(3),
                                "person_token_id" to rs.getString(4),
                                "principal_key_id" to rs.getString(5),
                                "holding_type" to rs.getString(6),
                                "effective_from_utc" to rs.getTimestamp(7).toInstant().toString(),
                                "valid_to_utc" to null,
                                "valid_from_seq" to rs.getLong(8),
                                "valid_to_seq" to null,
                            ),
                        )
                    }
                }
            }
            conn.prepareStatement("SELECT row_id, book_id, period_id, start_on, end_on, state, valid_from_seq FROM public.period WHERE entity_id = ? ORDER BY period_id").use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        periodPayloads.add(
                            mapOf(
                                "row_id" to rs.getObject(1).toString(),
                                "book_id" to rs.getString(2),
                                "period_id" to rs.getString(3),
                                "start_on" to rs.getDate(4).toLocalDate().toString(),
                                "end_on" to rs.getDate(5).toLocalDate().toString(),
                                "state" to rs.getString(6),
                                "closed_at_seq" to null,
                                "valid_from_seq" to rs.getLong(7),
                                "valid_to_seq" to null,
                            ),
                        )
                    }
                }
            }
        }
        seatPayloads.forEach { gov("sys.org_seat", it) }
        holdingPayloads.forEach { gov("sys.org_seat_holding", it) }
        periodPayloads.forEach { gov("sys.period_transition", it) }

        // Seal CHK-08 statutory key SMT + empty hourly read-access Merkle seal via WriteGate!
        val notary = ActorRef(ActorKind.SYSTEM_NOTARY, "notary:sw01_def04")
        val emptySmt = SparseMerkleTree256(emptyList()).rootSha256
        val emptyMerkle = PiiVault.computeMerkleRoot(emptyList())
        writeGate.withEntityChainTx(entityId, requestedNowUtc = baseTs.plusSeconds(sec + 10L)) { tx ->
            val keyMeta = CanonicalJson.serialize(
                mapOf(
                    "active_statutory_key_count" to 0,
                    "statutory_key_tokens_smt_root_sha256" to emptySmt,
                    "statutory_key_manifest_smt_root_sha256" to emptySmt,
                    "all_entity_dek_smt_root_sha256" to emptySmt,
                ),
            )
            val keyMetaSha = CanonicalJson.sha256Tagged(keyMeta)
            tx.sealAct(
                bundleSha256 = keyMetaSha,
                actKind = "SYS:STATUTORY_KEY_SMT_SEAL",
                outcome = "SEALED",
                uiLaneLabel = "DIRECT",
                authorityBasis = "SYSTEM_NOTARY",
                actMetadataJson = keyMeta,
                actor = notary,
                actPayloadSha256 = keyMetaSha,
                bumpRecordedSeq = false,
            )
            val merkleMeta = CanonicalJson.serialize(
                mapOf(
                    "hour_bucket" to "2026-01-02T00Z",
                    "log_count" to 0,
                    "merkle_root_sha256" to emptyMerkle,
                    "smt_root_sha256" to emptySmt,
                    "exported_leaves_merkle_root_sha256" to emptyMerkle,
                    "prev_batch_merkle_root" to Sw01CanonicalHash.GENESIS_HASH,
                ),
            )
            val merkleMetaSha = CanonicalJson.sha256Tagged(merkleMeta)
            tx.sealAct(
                bundleSha256 = merkleMetaSha,
                actKind = "SYS:READ_ACCESS_MERKLE_SEAL",
                outcome = "SEALED",
                uiLaneLabel = "DIRECT",
                authorityBasis = "SYSTEM_NOTARY",
                actMetadataJson = merkleMeta,
                actor = notary,
                actPayloadSha256 = merkleMetaSha,
                bumpRecordedSeq = false,
            )
        }
        // Mirror key_smt_root_sha256 onto entity_chain_head (just like PiiVault/CpaSyntheticLedgerSeeder).
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { sConn ->
            sConn.autoCommit = true
            sConn.prepareStatement("UPDATE t3.entity_chain_head SET key_state_smt_root_sha256 = ? WHERE entity_id = ? AND chain_id = 'default'").use { ps ->
                ps.setString(1, emptySmt); ps.setString(2, eid); ps.executeUpdate()
            }
        }

        // Opening balance RP06A
        writeGate.submit(
            SubmitBundle(
                entityId = entityId, actor = actors.cfo, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "gl.opening_balance_rp06a", occurredOn = LocalDate.of(2026, 1, 2), attributedPeriod = periodJan,
                compartmentId = "FINANCE", uiLaneLabel = "DIRECT", payload = mapOf("opening" to "DEF04"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "1030_BANK", amount = MinorAmount(10_000_000L), functionalAmount = 10_000_000L, isCashLeg = true),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "3110_CAPITAL", amount = MinorAmount(-10_000_000L), functionalAmount = -10_000_000L),
                ),
                nowUtc = baseTs.plusSeconds(sec + 60L),
            ),
        )
    }
}
