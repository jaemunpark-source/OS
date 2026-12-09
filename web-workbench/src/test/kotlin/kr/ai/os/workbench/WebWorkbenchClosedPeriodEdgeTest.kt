package kr.ai.os.workbench

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PiiVault
import kr.ai.os.core.WriteGate
import kr.ai.os.cpa.CpaAuditSchemaBootstrap
import kr.ai.os.cpa.CpaAuditorPgConfig
import kr.ai.os.onboarding.Firm1ShadowScopeConfig
import kr.ai.os.onboarding.OnboardingDatabaseBootstrap
import kr.ai.os.onboarding.Sw00InputFormat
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
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.Base64
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WebWorkbenchClosedPeriodEdgeTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var sw01Dir: Path
    private lateinit var reviewerKeyPair: KeyPair

    private val testDbName = "os_wb_closed_period_edge_test"
    private val localSalt = "wb-closed-period-edge-salt-2026"

    private val makerActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:p2p_maker_edge",
        seatId = "SEAT_P2P_MAKER_EDGE",
        personTokenId = "pers_p2p_maker_edge",
        principalKeyId = "pkey_p2p_maker_edge",
        hw2faVerified = true,
    )

    private val reviewerActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:acct_mgr_edge",
        seatId = "SEAT_ACCT_MGR_EDGE",
        personTokenId = "pers_acct_mgr_edge",
        principalKeyId = "pkey_acct_mgr_edge",
        hw2faVerified = true,
    )

    private data class EdgeContext(
        val entityId: EntityId,
        val service: WebWorkbenchService,
        val stepUpRegistry: WorkbenchStepUpRegistry,
        val reviewerSession: WorkbenchSession,
    )

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cfg = baseCfg.copy(database = testDbName)
        cpaCfg = CpaAuditorPgConfig(base = cfg)
        sw01Dir = Files.createTempDirectory("os-wb-closed-edge-")

        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $testDbName WITH (FORCE)")
                st.execute("CREATE DATABASE $testDbName")
            }
        }

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(
            cfg,
            listOf(PeriodId("2026-01"), PeriodId("2026-02"), PeriodId("2026-03")),
        )
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)
        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        WebWorkbenchDatabaseBootstrap.applyForwardMigrations(cfg)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "wb-edge-writer", maxPoolSize = 8)
        writeGate = WriteGate(writerPool)
        reviewerKeyPair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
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
        if (::sw01Dir.isInitialized) sw01Dir.toFile().deleteRecursively()
    }

    private fun createContext(entityCode: String, seedPeriods: List<Triple<String, String, String>>): EdgeContext {
        val entityId = EntityId(entityCode)
        val eid = entityId.value
        val seatCompartments = listOf("FINANCE", "GOV")
        val holdIso = "2026-01-01T00:00:00Z"

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING",
            ).use { ps ->
                ps.setString(1, eid)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, functional_minor_unit_scale, external_reg_ids_json, iana_timezone, fiscal_year_end_mmdd, required_packs, attributes_json, valid_from_seq) VALUES (?, ?, 'KR', 'KRW', 0, ?::jsonb, 'Asia/Seoul', '12-31', ?, ?::jsonb, 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.setString(3, CanonicalJson.serialize(mapOf("biz_reg_no" to "110-81-66099")))
                ps.setArray(4, conn.createArrayOf("text", arrayOf("vendor.onboarding.v1")))
                ps.setString(5, CanonicalJson.serialize(mapOf("company_name_ko" to "(주)기간잠금엣지")))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_book (row_id, entity_id, book_id, book_kind, currency_code, valid_from_seq) VALUES (?, ?, 'STATUTORY', 'STATUTORY', 'KRW', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.executeUpdate()
            }
            for ((pid, startOn, endOn) in seedPeriods) {
                conn.prepareStatement(
                    "INSERT INTO period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?, ?, 'STATUTORY', ?, ?::date, ?::date, 'OPEN', 0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, eid)
                    ps.setString(3, pid)
                    ps.setString(4, startOn)
                    ps.setString(5, endOn)
                    ps.executeUpdate()
                }
            }
            for ((actor, code, holdId, hwKey) in listOf(
                listOf(reviewerActor, "ACCT_MGR", "hold_mgr_$eid", "hw_mgr_$eid"),
                listOf(makerActor, "P2P_MAKER", "hold_mkr_$eid", "hw_mkr_$eid"),
            )) {
                val a = actor as ActorRef
                conn.prepareStatement(
                    "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, ?, ?, ?, 'INDIVIDUAL_SEAT', ?, ARRAY[]::TEXT[], 'ACTIVE', 0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, a.seatId)
                    ps.setString(3, eid)
                    ps.setString(4, code as String)
                    ps.setArray(5, conn.createArrayOf("text", seatCompartments.toTypedArray()))
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, ?, 'ACTIVE', 0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, eid)
                    ps.setString(3, a.personTokenId)
                    ps.setString(4, a.principalKeyId)
                    ps.setString(5, hwKey as String)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, ?, ?, ?, ?, ?, 'PRIMARY', ?, 0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, holdId as String)
                    ps.setString(3, eid)
                    ps.setString(4, a.seatId)
                    ps.setString(5, a.personTokenId)
                    ps.setString(6, a.principalKeyId)
                    ps.setTimestamp(7, Timestamp.from(Instant.parse(holdIso)))
                    ps.executeUpdate()
                }
            }
            PiiVault.upsertPersonPii(
                conn = conn,
                entityId = entityId,
                subjectKind = "CONTACT",
                fullName = "합성엣지담당자",
                govIdNumber = "SYNTH-RRN-EDGE-01",
                piiTokenId = "pii_edge_$eid",
            )
            conn.prepareStatement(
                """
                INSERT INTO entitlement_module (
                    row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                    activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq
                ) VALUES (?, ?, 'P2P_AP_VOUCHER_SHADOW', 'vendor.onboarding.v1', 'SBS_ERP_GL', ?,
                          'LIVE', 'INTERNAL_STATE', 'RUNG_2_DRAFT', 'ORACLE_ELIGIBLE', TRUE, 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.setString(3, reviewerActor.seatId)
                ps.executeUpdate()
            }
            conn.commit()
        }

        val service = WebWorkbenchService(
            writerPool = writerPool,
            writeGate = writeGate,
            cpaCfg = cpaCfg,
            scopeConfig = Firm1ShadowScopeConfig(allowedEntityId = entityId, allowedFormat = Sw00InputFormat.CSV),
            localScrubberSalt = localSalt,
            sw01ArtifactRoot = sw01Dir,
            modelCallCounter = AtomicInteger(0),
        )
        val sessionRegistry = WorkbenchSessionRegistry()
        val stepUpRegistry = WorkbenchStepUpRegistry()
        stepUpRegistry.registerPrincipalPublicKey(reviewerActor.principalKeyId!!, reviewerKeyPair.public)
        val reviewerSession = sessionRegistry.issueSession(reviewerActor, entityId)
        return EdgeContext(entityId, service, stepUpRegistry, reviewerSession)
    }

    private fun csv(postingDate: String, voucherNo: String, amountKrw: Long = 500_000L): ByteArray = """
        회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
        $postingDate,$voucherNo,50100,상품매입,V-HANBIT-01,$amountKrw,0,매입,TAX_INVOICE
        $postingDate,$voucherNo,25100,외상매입금,V-HANBIT-01,0,$amountKrw,외상,TAX_INVOICE
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    private fun stageToDiff(ctx: EdgeContext, postingDate: String, voucherNo: String, atUtc: Instant): ShadowWorkflowCaseView {
        val bytes = csv(postingDate, voucherNo)
        val u = ctx.service.stage1UploadSourceDoc(ctx.entityId, "$voucherNo.csv", bytes, makerActor, nowUtc = atUtc)
        val d = ctx.service.stage2GenerateDraft(u.caseId, makerActor, nowUtc = atUtc.plusSeconds(1))
        return ctx.service.stage3ComputeIncumbentDiff(d.caseId, bytes, makerActor, nowUtc = atUtc.plusSeconds(2))
    }

    private fun issueStepUpProof(
        ctx: EdgeContext,
        view: ShadowWorkflowCaseView,
        decision: ReviewerDecisionKind,
    ): WorkbenchStepUpProof {
        val sha = view.diffSha256!!
        val ch = ctx.stepUpRegistry.issueChallenge(ctx.reviewerSession, view.caseId, sha, view.diffRevision, decision)
        val msg = ctx.stepUpRegistry.canonicalAssertionMessage(
            ctx.reviewerSession,
            view.caseId,
            sha,
            view.diffRevision,
            decision,
            ch.challengeNonce,
            ch.expiresAtUtc,
        )
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(reviewerKeyPair.private)
            update(msg)
        }.sign()
        val rawToken = ctx.stepUpRegistry.issueStepUp(
            ctx.reviewerSession,
            view.caseId,
            sha,
            view.diffRevision,
            decision,
            ch.challengeNonce,
            Base64.getEncoder().encodeToString(sig),
        ).token
        return ctx.stepUpRegistry.verifyAndConsume(rawToken, ctx.reviewerSession, view.caseId, sha, view.diffRevision, decision)
    }

    private fun transitionPeriod(entityId: EntityId, period: PeriodId, targetState: String, atUtc: Instant) {
        writeGate.withEntityChainTx(entityId = entityId, requestedNowUtc = atUtc) { tx ->
            tx.transitionPeriodRow(
                bookId = "STATUTORY",
                period = period,
                startOn = LocalDate.parse("${period.value}-01"),
                endOn = LocalDate.parse("${period.value}-01").withDayOfMonth(
                    LocalDate.parse("${period.value}-01").lengthOfMonth(),
                ),
                targetState = targetState,
                actor = reviewerActor,
                packId = "vendor.onboarding.v1",
                compartmentId = "FINANCE",
            )
        }
    }

    private fun countWorkbenchEventsAndLegs(entityId: EntityId): Pair<Long, Long> {
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            val evs = conn.prepareStatement(
                "SELECT COUNT(*) FROM public.event WHERE entity_id = ? AND record_type = 'fin.p2p_shadow_signed_sample'",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            val legs = conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?").use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            return evs to legs
        }
    }

    @Test
    fun test01ClosingAndUnlistedPeriodsAndNonPostingDecisionsFailClosedWithZeroWrites() {
        val ctx = createContext(
            entityCode = "FIRM1_WB_EDGE_STATES",
            seedPeriods = listOf(Triple("2026-01", "2026-01-01", "2026-01-31")),
        )

        // 1. Unlisted period 2026-03 (partitions exist, no public.period row) rejected at Stage 1 with 0 cases.
        val unlistedErr = assertFailsWith<WebWorkbenchError> {
            ctx.service.stage1UploadSourceDoc(
                entityId = ctx.entityId,
                fileName = "unlisted_mar.csv",
                contentBytes = csv("2026-03-10", "P2P-MAR-UNLISTED"),
                makerActor = makerActor,
                nowUtc = Instant.parse("2026-03-10T09:00:00Z"),
            )
        }
        assertEquals("ERR_WORKBENCH_PERIOD_NOT_OPEN", unlistedErr.code)
        assertEquals(409, unlistedErr.httpStatus)
        assertTrue(ctx.service.listCases().isEmpty(), "Rejected unlisted-period upload must write 0 workbench cases")

        // 2. Stage 2026-01 cases while OPEN, then transition 2026-01 -> CLOSING.
        val closingCase = stageToDiff(ctx, "2026-01-12", "P2P-JAN-CLOSING", Instant.parse("2026-01-12T09:00:00Z"))
        val flagCase = stageToDiff(ctx, "2026-01-14", "P2P-JAN-FLAG", Instant.parse("2026-01-14T09:00:00Z"))
        val overrideCase = stageToDiff(ctx, "2026-01-16", "P2P-JAN-OVR", Instant.parse("2026-01-16T09:00:00Z"))

        transitionPeriod(ctx.entityId, PeriodId("2026-01"), "CLOSING", Instant.parse("2026-01-31T23:00:00Z"))

        val closingErr = assertFailsWith<WebWorkbenchError> {
            ctx.service.stage4SubmitReviewerDecision(
                caseId = closingCase.caseId,
                reviewerActor = reviewerActor,
                decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                rationaleNote = "Attempt accept during CLOSING",
                expectedDiffSha256 = closingCase.diffSha256!!,
                expectedDiffRevision = closingCase.diffRevision,
                stepUpProof = issueStepUpProof(ctx, closingCase, ReviewerDecisionKind.ACCEPT_OS_DRAFT),
                nowUtc = Instant.parse("2026-02-01T00:01:00Z"),
            )
        }
        assertEquals("ERR_WORKBENCH_PERIOD_CLOSING_LOCKED", closingErr.code)
        assertEquals(409, closingErr.httpStatus)

        // 3. Close 2026-01 -> CLOSED_CORRECTION_WINDOW; FLAG_EXCEPTION & ACCEPT_INCUMBENT_OVERRIDE must also fail closed.
        transitionPeriod(ctx.entityId, PeriodId("2026-01"), "CLOSED_CORRECTION_WINDOW", Instant.parse("2026-02-01T01:00:00Z"))

        for ((targetCase, decision) in listOf(
            flagCase to ReviewerDecisionKind.FLAG_EXCEPTION,
            overrideCase to ReviewerDecisionKind.ACCEPT_INCUMBENT_OVERRIDE,
        )) {
            val err = assertFailsWith<WebWorkbenchError> {
                ctx.service.stage4SubmitReviewerDecision(
                    caseId = targetCase.caseId,
                    reviewerActor = reviewerActor,
                    decision = decision,
                    rationaleNote = "Attempt ${decision.name} into closed 2026-01",
                    expectedDiffSha256 = targetCase.diffSha256!!,
                    expectedDiffRevision = targetCase.diffRevision,
                    stepUpProof = issueStepUpProof(ctx, targetCase, decision),
                    nowUtc = Instant.parse("2026-02-02T09:00:00Z"),
                )
            }
            assertEquals("ERR_WORKBENCH_CLOSED_PERIOD_LOCKED", err.code)
            assertEquals(409, err.httpStatus)
            val reloaded = ctx.service.loadCaseOrThrow(targetCase.caseId)
            assertEquals(WorkbenchStage.DIFF_READY, reloaded.stage)
            assertNull(reloaded.signedB1Ref)
            assertNull(reloaded.signedT3Ref)
        }

        assertEquals(0L to 0L, countWorkbenchEventsAndLegs(ctx.entityId))
    }

    @Test
    fun test02ConcurrentPeriodCloseAndWorkbenchSigningSerializeWithoutToctouSlip() {
        val pool = Executors.newFixedThreadPool(2)
        try {
            for (round in 1..6) {
                val ctx = createContext(
                    entityCode = "FIRM1_WB_RACE_$round",
                    seedPeriods = listOf(Triple("2026-01", "2026-01-01", "2026-01-31")),
                )
                val staged = stageToDiff(ctx, "2026-01-20", "P2P-RACE-$round", Instant.parse("2026-01-20T09:00:00Z"))
                val proof = issueStepUpProof(ctx, staged, ReviewerDecisionKind.ACCEPT_OS_DRAFT)

                val ready = CountDownLatch(2)
                val go = CountDownLatch(1)

                val closeFuture = pool.submit(
                    Callable {
                        ready.countDown()
                        go.await()
                        transitionPeriod(
                            entityId = ctx.entityId,
                            period = PeriodId("2026-01"),
                            targetState = "CLOSED_CORRECTION_WINDOW",
                            atUtc = Instant.parse("2026-02-01T00:00:00Z"),
                        )
                    },
                )
                val signFuture = pool.submit(
                    Callable<Result<ShadowWorkflowCaseView>> {
                        ready.countDown()
                        go.await()
                        runCatching {
                            ctx.service.stage4SubmitReviewerDecision(
                                caseId = staged.caseId,
                                reviewerActor = reviewerActor,
                                decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                                rationaleNote = "Race round $round",
                                expectedDiffSha256 = staged.diffSha256!!,
                                expectedDiffRevision = staged.diffRevision,
                                stepUpProof = proof,
                                nowUtc = Instant.parse("2026-02-01T00:00:01Z"),
                            )
                        }
                    },
                )

                ready.await()
                go.countDown()
                closeFuture.get()
                val signResult = signFuture.get()

                DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
                    val closedAtSeq = conn.prepareStatement(
                        """
                        SELECT closed_at_seq FROM public.period
                        WHERE entity_id = ? AND book_id = 'STATUTORY' AND period_id = '2026-01' AND valid_to_seq IS NULL
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, ctx.entityId.value)
                        ps.executeQuery().use { rs ->
                            assertTrue(rs.next())
                            rs.getLong(1)
                        }
                    }

                    if (signResult.isSuccess) {
                        val signedView = signResult.getOrThrow()
                        val eventSeq = conn.prepareStatement(
                            "SELECT recorded_seq FROM public.event WHERE entity_id = ? AND event_id = ?",
                        ).use { ps ->
                            ps.setString(1, ctx.entityId.value)
                            ps.setObject(2, signedView.signedB1Ref)
                            ps.executeQuery().use { rs ->
                                assertTrue(rs.next())
                                rs.getLong(1)
                            }
                        }
                        assertTrue(
                            eventSeq < closedAtSeq,
                            "Round $round: committed workbench event_seq=$eventSeq MUST strictly precede closed_at_seq=$closedAtSeq",
                        )
                    } else {
                        val err = signResult.exceptionOrNull()
                        assertTrue(
                            err is WebWorkbenchError && err.code == "ERR_WORKBENCH_CLOSED_PERIOD_LOCKED",
                            "Round $round: expected ERR_WORKBENCH_CLOSED_PERIOD_LOCKED, got $err",
                        )
                        assertEquals(0L to 0L, countWorkbenchEventsAndLegs(ctx.entityId))
                    }
                }
            }
        } finally {
            pool.shutdownNow()
        }
    }
}
