package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MemoryDeskTestSupportLoader
import kr.ai.os.core.MinorAmount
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
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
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
        val kpIdp = genP256()
        var cfoCnt = 0L
        var ceoCnt = 0L
        var dirCnt = 0L
        val t0 = Instant.parse("2026-10-05T01:00:00Z")

        // Record exact 1:1 T1 governance acts + RP06A opening balance via WriteGate so CHK-04/CHK-09 pass cleanly.
        seedSw01CleanBaseline(ent, actors, Instant.parse("2026-01-02T00:00:00Z"))

        enrollSelf(ent, "cred_def04_cfo", actors.cfo, kpCfo, t0)
        enrollSelf(ent, "cred_def04_ceo", actors.ceo, kpCeo, t0.plusSeconds(1))
        enrollSelf(ent, "cred_def04_dir", actors.dir, kpDir, t0.plusSeconds(2))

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
        // 6. C4_LANE_5B_VELOCITY (unlock via CFO 5D passkey + commit Lane 5B reversible internal)
        val unlockStaged = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "sys.core", moduleId = "FN-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 5),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("module_id" to "FN-01", "rollout_week" to 5, "replay_certificate_sha256" to "sha256:def04_replay_cert"),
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
        deskEngine.configureLane5bRolloutGate(ent, "FN-01", 5, true, "sha256:def04_replay_cert", unlockSign.t3ActId, true, t0.plusSeconds(22))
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
        a04Engine.graduateActionSpec(gradBaseReq.copy(cfoPasskeyAssertion = buildAssertion("cred_def04_cfo", kpCfo, gradSha, ++cfoCnt)))
        val fbRes = a04Engine.evaluateAndEnforceAutoFallback(ent, "MF-01", "mf01.internal_wo_resequence", periodNov, unreplayedUpgradeDetected = true, nowUtc = gradNow.plusSeconds(10))
        assertTrue(fbRes.triggered)

        // 8. T1_EMERGENCY_FREEZE (+1 policy_epoch) + 2-of-3 APPLICATION_FREEZE_LIFT (+1 policy_epoch)
        val freezeNow = Instant.now().plusSeconds(10)
        authService.freezeEntityApplication(ent, "DEF04_FREEZE_DRILL", actors.cfo, nowUtc = freezeNow)
        val liftReq = authService.initiateRecoveryRequest(ent, "REC_CG4_2OF3", "SEAT_CFO", "APPLICATION_FREEZE_LIFT", "DEF04_LIFT", actors.cfo, freezeNow.plusSeconds(1))
        val voteSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryVoteWysiwysDoc(ent, liftReq))
        authService.castRecoveryVote(ent, liftReq.requestId, actors.cfo, buildAssertion("cred_def04_cfo", kpCfo, voteSha, ++cfoCnt), rpId, originUrl, "TLSv1.3", freezeNow.plusSeconds(2))
        authService.castRecoveryVote(ent, liftReq.requestId, actors.ceo, buildAssertion("cred_def04_ceo", kpCeo, voteSha, ++ceoCnt), rpId, originUrl, "TLSv1.3", freezeNow.plusSeconds(3))
        val execSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(ent, liftReq))
        authService.executeRecoveryAfterTimelock(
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
        authService.castRecoveryVote(ent, recReq.requestId, actors.ceo, buildAssertion("cred_b01_ceo", kpCeo, vSha, 1L), rpId, originUrl, "TLSv1.3", t0.plusSeconds(13))
        val eSha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(ent, recReq))
        authService.executeRecoveryAfterTimelock(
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
        deskEngine.registerRelatedParty(ent, "CP_RP_B05", "SEAT_CEO", actors.ceo.personTokenId!!, actors.ceo.principalKeyId!!, "CONTROLLED_CORP", t0.plusSeconds(7))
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
        deskEngine.registerRelatedParty(ent, "CP_RP_B05", "SEAT_DIR_IND", actors.dir.personTokenId!!, actors.dir.principalKeyId!!, "DIRECTOR_SPOUSE_OR_KIN", t0.plusSeconds(11))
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
        deskEngine.registerRelatedParty(ent, "CP_RP_B05_ESC", "SEAT_CEO", actors.ceo.personTokenId!!, actors.ceo.principalKeyId!!, "CONTROLLED_CORP", t0.plusSeconds(16))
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
        val c4Staged = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "sys.core", moduleId = "FN-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 11), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("module_id" to "FN-01", "rollout_week" to 5, "replay_certificate_sha256" to "sha256:expected_cert_m5"),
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
                deskEngine.configureLane5bRolloutGate(ent, "FN-01", 6, true, "sha256:expected_cert_m5", c4Sign.t3ActId, true, t0.plusSeconds(9))
            }.code,
        )
        assertEquals(
            "ERR_C4_LANE5B_UNLOCK_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.configureLane5bRolloutGate(ent, "FN-01", 5, true, "sha256:wrong_cert_m5", c4Sign.t3ActId, true, t0.plusSeconds(9))
            }.code,
        )
        deskEngine.configureLane5bRolloutGate(ent, "FN-01", 5, true, "sha256:expected_cert_m5", c4Sign.t3ActId, true, t0.plusSeconds(10))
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
            passkeyAssertion = buildPlanAssertion(ent, taintPlanId, PlanTier.TIER_A_MANDATE_CHILD, 5_000_000L, "cred_b06_cfo", kpCfo, ++cfoCnt),
            nowUtc = t0.plusSeconds(18),
        )
        assertEquals(
            "ERR_UNTAINTED_PAYLOAD_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = taintPlanId, actor = actors.agent,
                    requestedLane = ApprovalLane.STAGE_5C_DEPT, // Spoofed requestedLane trying to dodge COMMIT_5A taint check!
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
        authService.castRecoveryVote(entA, liftGen1.requestId, actorsA.ceo, buildAssertion("cred_b09_ceo", kpCeoA, liftVSha, ++ceoCnt), rpId, originUrl, "TLSv1.3", recNow.plusSeconds(3))
        // Trigger a NEWER freeze generation (gen 2) before executing liftGen1 -> MUST fail ERR_RECOVERY_FREEZE_GENERATION_STALE!
        authService.freezeEntityApplication(entA, "FREEZE_GEN_2_WORSE", actorsA.cfo, nowUtc = recNow.plusSeconds(4))
        val liftESha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(entA, liftGen1))
        assertEquals(
            "ERR_RECOVERY_FREEZE_GENERATION_STALE",
            assertFailsWith<Layer0Error> {
                authService.executeRecoveryAfterTimelock(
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
        authService.castRecoveryVote(entA, hoReq.requestId, actorsA.ceo, buildAssertion("cred_b09_ceo", kpCeoA, hoVSha, ++ceoCnt), rpId, originUrl, "TLSv1.3", recNow.plusSeconds(13))
        val hoESha = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(entA, hoReq))
        assertEquals(
            "ERR_HANDOVER_EFFECTIVE_TIME_MISMATCH",
            assertFailsWith<Layer0Error> {
                authService.executeRecoveryAfterTimelock(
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
        var cfoCnt = 0L
        val t0 = Instant.parse("2026-11-15T01:00:00Z")
        enrollSelf(ent, "cred_b12_cfo", actors.cfo, kpCfo, t0)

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
        // B13 positive path: matching 5D signed amendment succeeds and binds signed_amendment_act_id in WYSIWYS!
        val goodAmendProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = actors.staff, packId = "commercial.v1", moduleId = "OPS-01",
                recordType = "ops.contract_amend", occurredOn = LocalDate.of(2026, 11, 15), attributedPeriod = periodNov,
                compartmentId = "OPS", stageAsProposal = true, uiLaneLabel = "5D", requires2fa = true,
                payload = mapOf("contract_id" to "MSA-TARGET-5T", "party_id" to "CP-TARGET-5T"),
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
        assertNotNull(a04Engine.graduateActionSpec(gBase.copy(cfoPasskeyAssertion = buildAssertion("cred_b12_cfo", kpCfo, gSha, ++cfoCnt))))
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

    private fun buildPlanAssertion(entityId: EntityId, planId: UUID, tier: PlanTier, capMinor: Long, credId: String, kp: KeyPair, nextSignCount: Long): WebAuthnAssertion {
        val doc = ApprovalDeskEngine.buildPlanFirstWysiwysDoc(entityId, planId, tier, capMinor)
        return buildAssertion(credId, kp, CanonicalJson.sha256Tagged(doc), nextSignCount)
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

    private fun seedTenant(entityId: EntityId, tag: String, forSw01: Boolean = false): TenantActors {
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
                conn.prepareStatement(
                    "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',?,ARRAY[]::TEXT[],'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, sid); ps.setString(3, eid)
                    ps.setString(4, code); ps.setArray(5, conn.createArrayOf("text", comps)); ps.executeUpdate()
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

            // Blanket mandates (including MF-01 crutch mandate + item-restricted MND_CG4_ITEM_LOCKED)
            val mf01MandateId = if (forSw01) "MND_DEF04_MF01" else "MND_CG4_MF01"
            val mandates = listOf(
                Triple("MND_CG4_MRO", "OPS-01", Pair("commercial.v1", arrayOf<String>())),
                Triple("MND_CG4_ITEM_LOCKED", "OPS-01", Pair("commercial.v1", arrayOf("ITEM_ALLOWED_001"))),
                Triple(mf01MandateId, "MF-01", Pair("manufacturing.v1", arrayOf<String>())),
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
                    ps.setArray(8, conn.createArrayOf("text", pair.second))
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
