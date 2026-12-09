package kr.ai.os.workbench

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.WriteGate
import kr.ai.os.cpa.CpaAuditSchemaBootstrap
import kr.ai.os.cpa.CpaAuditorPgConfig
import kr.ai.os.onboarding.Firm1ShadowScopeConfig
import kr.ai.os.onboarding.OnboardingDatabaseBootstrap
import kr.ai.os.onboarding.Sw00InputFormat
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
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
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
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

    private val testDbName = "os_wb_closed_edge_${UUID.randomUUID().toString().replace("-", "").take(12)}_test"
    private var dbCreated = false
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
        val sessionRegistry: WorkbenchSessionRegistry,
        val stepUpRegistry: WorkbenchStepUpRegistry,
        val reviewerSession: WorkbenchSession,
    )

    private data class FullRowSnapshot(
        val events: List<String>,
        val ledgerLegs: List<String>,
        val sealedActs: List<String>,
        val chainHeads: List<String>,
        val workbenchCases: List<String>,
        val workbenchAudits: List<String>,
    )

    private data class ChainHeadRow(
        val entityId: String,
        val chainId: String,
        val timelineEpoch: Long,
        val policyEpoch: Long,
        val lastRecordedSeq: Long,
        val lastT3Seq: Long,
        val lastRecordedAt: Instant,
        val lastEntrySha256: String,
        val keyStateSmtRootSha256: String,
        val forkHalted: Boolean,
    )

    private data class ExpectedPostCloseState(
        val events: List<String>,
        val ledgerLegs: List<String>,
        val sealedActs: List<String>,
        val chainHead: ChainHeadRow,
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
                st.execute("CREATE DATABASE $testDbName")
            }
        }
        dbCreated = true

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
        var cleanupFailure: Throwable? = null
        fun recordFailure(err: Throwable) {
            if (cleanupFailure == null) {
                cleanupFailure = err
            } else {
                cleanupFailure!!.addSuppressed(err)
            }
        }

        if (::writerPool.isInitialized) {
            try {
                writerPool.close()
            } catch (t: Throwable) {
                recordFailure(t)
            }
        }

        if (dbCreated && ::baseCfg.isInitialized) {
            try {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $testDbName WITH (FORCE)")
                    }
                }
            } catch (t: Throwable) {
                recordFailure(t)
            }
        }

        if (::sw01Dir.isInitialized) {
            try {
                if (!sw01Dir.toFile().deleteRecursively() && Files.exists(sw01Dir)) {
                    recordFailure(IllegalStateException("Failed to delete temporary directory $sw01Dir"))
                }
            } catch (t: Throwable) {
                recordFailure(t)
            }
        }

        cleanupFailure?.let { throw it }
    }

    private fun createContext(entityCode: String, seedPeriods: List<Triple<String, String, String>>): EdgeContext {
        val entityId = EntityId(entityCode)
        val eid = entityId.value
        val seatCompartments = listOf("FINANCE", "GOV")
        val holdIso = "2026-01-01T00:00:00Z"

        // Provision t3.entity_chain_head strictly through WriteGate (single-writer core boundary).
        writeGate.withEntityChainTx(
            entityId = entityId,
            requestedNowUtc = Instant.parse(holdIso),
        ) { }

        writerPool.connection.use { conn ->
            conn.autoCommit = false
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
        return EdgeContext(entityId, service, sessionRegistry, stepUpRegistry, reviewerSession)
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

    private fun issueStepUpToken(
        ctx: EdgeContext,
        view: ShadowWorkflowCaseView,
        decision: ReviewerDecisionKind,
    ): String {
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
        return ctx.stepUpRegistry.issueStepUp(
            ctx.reviewerSession,
            view.caseId,
            sha,
            view.diffRevision,
            decision,
            ch.challengeNonce,
            Base64.getEncoder().encodeToString(sig),
        ).token
    }

    private fun issueStepUpProof(
        ctx: EdgeContext,
        view: ShadowWorkflowCaseView,
        decision: ReviewerDecisionKind,
    ): WorkbenchStepUpProof {
        val sha = view.diffSha256!!
        val rawToken = issueStepUpToken(ctx, view, decision)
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

    private fun snapshotAllRows(entityId: EntityId): FullRowSnapshot {
        fun queryRows(conn: java.sql.Connection, sql: String): List<String> {
            val out = mutableListOf<String>()
            conn.prepareStatement(sql).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    while (rs.next()) out.add(rs.getString(1))
                }
            }
            return out
        }

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            return FullRowSnapshot(
                events = queryRows(
                    conn,
                    "SELECT row_to_json(t)::text FROM public.event t WHERE entity_id = ? ORDER BY recorded_seq ASC, event_id ASC",
                ),
                ledgerLegs = queryRows(
                    conn,
                    "SELECT row_to_json(t)::text FROM public.ledger_leg t WHERE entity_id = ? ORDER BY recorded_seq ASC, leg_id ASC",
                ),
                sealedActs = queryRows(
                    conn,
                    "SELECT row_to_json(t)::text FROM t3.sealed_act t WHERE entity_id = ? ORDER BY t3_seq ASC, act_id ASC",
                ),
                chainHeads = queryRows(
                    conn,
                    "SELECT row_to_json(t)::text FROM t3.entity_chain_head t WHERE entity_id = ? ORDER BY chain_id ASC",
                ),
                workbenchCases = queryRows(
                    conn,
                    "SELECT row_to_json(t)::text FROM web_workbench.shadow_workflow_case t WHERE entity_id = ? ORDER BY case_id ASC",
                ),
                workbenchAudits = queryRows(
                    conn,
                    "SELECT row_to_json(t)::text FROM web_workbench.shadow_stage_audit t WHERE entity_id = ? ORDER BY recorded_at_utc ASC, audit_id ASC",
                ),
            )
        }
    }

    private fun readChainHeadRow(entityId: EntityId): ChainHeadRow {
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                """
                SELECT entity_id, chain_id, timeline_epoch, policy_epoch,
                       last_recorded_seq, last_t3_seq, last_recorded_at,
                       last_entry_sha256, key_state_smt_root_sha256, fork_halted
                FROM t3.entity_chain_head
                WHERE entity_id = ? AND chain_id = 'default'
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next(), "Missing t3.entity_chain_head row for ${entityId.value}")
                    return ChainHeadRow(
                        entityId = rs.getString("entity_id"),
                        chainId = rs.getString("chain_id"),
                        timelineEpoch = rs.getLong("timeline_epoch"),
                        policyEpoch = rs.getLong("policy_epoch"),
                        lastRecordedSeq = rs.getLong("last_recorded_seq"),
                        lastT3Seq = rs.getLong("last_t3_seq"),
                        lastRecordedAt = rs.getTimestamp("last_recorded_at").toInstant(),
                        lastEntrySha256 = rs.getString("last_entry_sha256"),
                        keyStateSmtRootSha256 = rs.getString("key_state_smt_root_sha256"),
                        forkHalted = rs.getBoolean("fork_halted"),
                    )
                }
            }
        }
    }

    private fun encodeForm(params: Map<String, String>): String =
        params.entries.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, StandardCharsets.UTF_8)}=${URLEncoder.encode(v, StandardCharsets.UTF_8)}"
        }

    @Test
    fun test01ExactErrorCodesHttp409FullRowImmutabilityAndNonPostingDecisionsOnClosedPeriods() {
        val ctx = createContext(
            entityCode = "FIRM1_WB_EDGE_STATES",
            seedPeriods = listOf(Triple("2026-01", "2026-01-01", "2026-01-31")),
        )

        // 1. Unlisted period 2026-03 (partitions exist, no public.period row) rejected at Stage 1 with exact error & 0 rows.
        val beforeUnlisted = snapshotAllRows(ctx.entityId)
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
        assertEquals(beforeUnlisted, snapshotAllRows(ctx.entityId), "Rejected unlisted-period upload must write 0 rows")

        // 2. Stage 2026-01 cases while OPEN, then transition 2026-01 -> CLOSING.
        val closingCase = stageToDiff(ctx, "2026-01-12", "P2P-JAN-CLOSING", Instant.parse("2026-01-12T09:00:00Z"))
        val flagCase = stageToDiff(ctx, "2026-01-14", "P2P-JAN-FLAG", Instant.parse("2026-01-14T09:00:00Z"))
        val overrideCase = stageToDiff(ctx, "2026-01-16", "P2P-JAN-OVR", Instant.parse("2026-01-16T09:00:00Z"))
        val httpCase = stageToDiff(ctx, "2026-01-18", "P2P-JAN-HTTP", Instant.parse("2026-01-18T09:00:00Z"))

        transitionPeriod(ctx.entityId, PeriodId("2026-01"), "CLOSING", Instant.parse("2026-01-31T23:00:00Z"))
        val beforeClosingAttempt = snapshotAllRows(ctx.entityId)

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
        assertEquals(beforeClosingAttempt, snapshotAllRows(ctx.entityId), "CLOSING rejection must leave every row byte-identical")

        // 3. Close 2026-01 -> CLOSED_CORRECTION_WINDOW; FLAG_EXCEPTION, ACCEPT_INCUMBENT_OVERRIDE & HTTP /review must fail with exact 409 code.
        transitionPeriod(ctx.entityId, PeriodId("2026-01"), "CLOSED_CORRECTION_WINDOW", Instant.parse("2026-02-01T01:00:00Z"))
        val beforeClosedAttempts = snapshotAllRows(ctx.entityId)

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
        assertEquals(beforeClosedAttempts, snapshotAllRows(ctx.entityId), "CLOSED_CORRECTION_WINDOW rejections must leave every row byte-identical")

        // 4. Verify exact HTTP 409 & error_code over /review for CLOSED_CORRECTION_WINDOW, then FILED_LOCKED.
        val server = WebWorkbenchServer(
            service = ctx.service,
            sessionRegistry = ctx.sessionRegistry,
            port = 0,
            stepUpRegistry = ctx.stepUpRegistry,
        )
        try {
            val port = server.start()
            val baseUrl = "http://127.0.0.1:$port"
            val http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()

            fun postReview(expectedCode: String, note: String) {
                val token = issueStepUpToken(ctx, httpCase, ReviewerDecisionKind.ACCEPT_OS_DRAFT)
                val params = linkedMapOf(
                    "_csrf" to ctx.reviewerSession.csrfToken,
                    "decision" to ReviewerDecisionKind.ACCEPT_OS_DRAFT.name,
                    "rationale" to note,
                    "step_up_token" to token,
                    "diff_sha256" to httpCase.diffSha256!!,
                    "diff_revision" to httpCase.diffRevision.toString(),
                )
                val req = HttpRequest.newBuilder(URI.create("$baseUrl/cases/${httpCase.caseId}/review"))
                    .header("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
                    .header("Cookie", "${WebWorkbenchServer.SESSION_COOKIE_NAME}=${ctx.reviewerSession.sessionId}")
                    .header("Origin", baseUrl)
                    .header("Sec-Fetch-Site", "same-origin")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(encodeForm(params), StandardCharsets.UTF_8))
                    .build()
                val resp = http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
                assertEquals(409, resp.statusCode(), "Expected exact HTTP 409 for $expectedCode, got ${resp.statusCode()} body=${resp.body()}")
                val body = CanonicalJson.mapper.readTree(resp.body())
                assertEquals("REFUSED", body.path("status").asText())
                assertEquals(expectedCode, body.path("error_code").asText())
            }

            postReview("ERR_WORKBENCH_CLOSED_PERIOD_LOCKED", "HTTP review during CLOSED_CORRECTION_WINDOW")
            assertEquals(beforeClosedAttempts, snapshotAllRows(ctx.entityId), "HTTP CLOSED_CORRECTION_WINDOW rejection must leave every row byte-identical")

            transitionPeriod(ctx.entityId, PeriodId("2026-01"), "FILED_LOCKED", Instant.parse("2026-02-10T00:00:00Z"))
            val beforeFiledHttp = snapshotAllRows(ctx.entityId)

            postReview("ERR_WORKBENCH_PERIOD_FILED_LOCKED", "HTTP review during FILED_LOCKED")
            assertEquals(beforeFiledHttp, snapshotAllRows(ctx.entityId), "HTTP FILED_LOCKED rejection must leave every row byte-identical")
        } finally {
            server.close()
        }
    }

    /**
     * Deterministic TOCTOU lock-coordination proof:
     * Thread A starts `withEntityChainTx`, executes `transitionPeriodRow(CLOSED_CORRECTION_WINDOW)`, and holds the
     * entity chain-head lock uncommitted while Thread B invokes `stage4SubmitReviewerDecision`.
     * We verify via PostgreSQL `pg_stat_activity` that Thread B is actively blocked waiting on the advisory lock held
     * by the in-progress close transaction, then release Thread A to commit. Thread B MUST wake up inside its own
     * entity-chain transaction, observe `CLOSED_CORRECTION_WINDOW`, fail closed with `ERR_WORKBENCH_CLOSED_PERIOD_LOCKED`,
     * and leave every persisted row byte-for-byte unchanged relative to the committed close state.
     */
    @Test
    fun test02CoordinatedInProgressCloseBlocksSigningUntilCommitThenRejectsWithZeroMutation() {
        val ctx = createContext(
            entityCode = "FIRM1_WB_COORD_CLOSE",
            seedPeriods = listOf(Triple("2026-01", "2026-01-01", "2026-01-31")),
        )
        // Post a legitimate 2026-01 baseline voucher while OPEN so events, legs, and sealed acts are non-empty pre-close.
        val baseline = stageToDiff(ctx, "2026-01-10", "P2P-COORD-BASE", Instant.parse("2026-01-10T09:00:00Z"))
        val signedBaseline = ctx.service.stage4SubmitReviewerDecision(
            caseId = baseline.caseId,
            reviewerActor = reviewerActor,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            rationaleNote = "Baseline open-period posting before coordinated close test",
            expectedDiffSha256 = baseline.diffSha256!!,
            expectedDiffRevision = baseline.diffRevision,
            stepUpProof = issueStepUpProof(ctx, baseline, ReviewerDecisionKind.ACCEPT_OS_DRAFT),
            nowUtc = Instant.parse("2026-01-10T09:05:00Z"),
        )
        assertEquals(WorkbenchStage.REVIEWER_SIGNED, signedBaseline.stage)

        val staged = stageToDiff(ctx, "2026-01-20", "P2P-COORD-1", Instant.parse("2026-01-20T09:00:00Z"))
        val proof = issueStepUpProof(ctx, staged, ReviewerDecisionKind.ACCEPT_OS_DRAFT)
        val beforeOverlap = snapshotAllRows(ctx.entityId)
        val headBeforeClose = readChainHeadRow(ctx.entityId)

        val closeHoldingLock = CountDownLatch(1)
        val releaseCloseCommit = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val closeFuture = pool.submit(
                Callable<ExpectedPostCloseState> {
                    writeGate.withEntityChainTx(
                        entityId = ctx.entityId,
                        requestedNowUtc = Instant.parse("2026-02-01T00:00:00Z"),
                    ) { tx ->
                        tx.transitionPeriodRow(
                            bookId = "STATUTORY",
                            period = PeriodId("2026-01"),
                            startOn = LocalDate.of(2026, 1, 1),
                            endOn = LocalDate.of(2026, 1, 31),
                            targetState = "CLOSED_CORRECTION_WINDOW",
                            actor = reviewerActor,
                            packId = "vendor.onboarding.v1",
                            compartmentId = "FINANCE",
                        )

                        fun queryInTx(sql: String): List<String> = tx.queryReadOnly(
                            sql = sql,
                            binder = { ps -> ps.setString(1, ctx.entityId.value) },
                            mapper = { rs ->
                                val out = mutableListOf<String>()
                                while (rs.next()) out.add(rs.getString(1))
                                out
                            },
                        )

                        val postCloseEvents = queryInTx(
                            "SELECT row_to_json(t)::text FROM public.event t WHERE entity_id = ? ORDER BY recorded_seq ASC, event_id ASC",
                        )
                        val postCloseLegs = queryInTx(
                            "SELECT row_to_json(t)::text FROM public.ledger_leg t WHERE entity_id = ? ORDER BY recorded_seq ASC, leg_id ASC",
                        )
                        val postCloseSealedActs = queryInTx(
                            "SELECT row_to_json(t)::text FROM t3.sealed_act t WHERE entity_id = ? ORDER BY t3_seq ASC, act_id ASC",
                        )
                        val (lastT3Seq, lastEntrySha256) = tx.queryReadOnly(
                            sql = """
                                SELECT t3_seq, entry_sha256
                                FROM t3.sealed_act
                                WHERE entity_id = ?
                                ORDER BY t3_seq DESC
                                LIMIT 1
                            """.trimIndent(),
                            binder = { ps -> ps.setString(1, ctx.entityId.value) },
                            mapper = { rs ->
                                assertTrue(rs.next(), "Expected post-close sealed_act row inside close tx")
                                rs.getLong("t3_seq") to rs.getString("entry_sha256")
                            },
                        )
                        val expectedHead = headBeforeClose.copy(
                            lastRecordedSeq = tx.currentRecordedSeq(),
                            lastT3Seq = lastT3Seq,
                            lastRecordedAt = tx.effNow,
                            lastEntrySha256 = lastEntrySha256,
                        )
                        val expectedState = ExpectedPostCloseState(
                            events = postCloseEvents,
                            ledgerLegs = postCloseLegs,
                            sealedActs = postCloseSealedActs,
                            chainHead = expectedHead,
                        )

                        closeHoldingLock.countDown()
                        assertTrue(
                            releaseCloseCommit.await(15, TimeUnit.SECONDS),
                            "Timed out waiting for signing thread to encounter in-progress close lock",
                        )
                        expectedState
                    }
                },
            )

            assertTrue(closeHoldingLock.await(10, TimeUnit.SECONDS), "Close transaction did not acquire entity chain lock in time")

            val signFuture = pool.submit(
                Callable<Result<ShadowWorkflowCaseView>> {
                    runCatching {
                        ctx.service.stage4SubmitReviewerDecision(
                            caseId = staged.caseId,
                            reviewerActor = reviewerActor,
                            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                            rationaleNote = "Concurrent signing overlapping uncommitted period close",
                            expectedDiffSha256 = staged.diffSha256!!,
                            expectedDiffRevision = staged.diffRevision,
                            stepUpProof = proof,
                            nowUtc = Instant.parse("2026-02-01T00:00:01Z"),
                        )
                    }
                },
            )

            // Wait until PostgreSQL confirms the signing backend is blocked waiting on the entity chain advisory lock.
            val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            var observedLockWait = false
            DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { obsConn ->
                obsConn.autoCommit = true
                while (!observedLockWait && System.nanoTime() < deadlineNanos) {
                    obsConn.prepareStatement(
                        """
                        SELECT COUNT(*)
                        FROM pg_stat_activity
                        WHERE datname = ?
                          AND state = 'active'
                          AND wait_event_type = 'Lock'
                          AND wait_event = 'advisory'
                          AND query LIKE '%pg_advisory_xact_lock%'
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, testDbName)
                        ps.executeQuery().use { rs ->
                            if (rs.next() && rs.getInt(1) >= 1) {
                                observedLockWait = true
                            }
                        }
                    }
                    if (!observedLockWait) {
                        Thread.sleep(25)
                    }
                }
            }

            assertTrue(observedLockWait, "Expected signing transaction to block on PG advisory lock held by in-progress close")
            assertFalse(signFuture.isDone, "Signing transaction must remain blocked until close transaction commits")

            releaseCloseCommit.countDown()
            val expectedAfterCloseOnly = closeFuture.get(15, TimeUnit.SECONDS)
            val signResult = signFuture.get(15, TimeUnit.SECONDS)

            assertTrue(signResult.isFailure, "Signing overlapping an in-progress close MUST fail once close commits")
            val err = signResult.exceptionOrNull()
            assertTrue(err is WebWorkbenchError, "Expected WebWorkbenchError, got $err")
            assertEquals("ERR_WORKBENCH_CLOSED_PERIOD_LOCKED", err.code)
            assertEquals(409, err.httpStatus)

            // Compare complete persisted event, ledger-leg, sealed-act, chain-head, and workbench rows against close-only state.
            val snap = snapshotAllRows(ctx.entityId)
            assertEquals(
                expectedAfterCloseOnly.events,
                snap.events,
                "Complete public.event table must match the close-only transaction output with zero added or mutated rows",
            )
            assertEquals(
                expectedAfterCloseOnly.ledgerLegs,
                snap.ledgerLegs,
                "Complete public.ledger_leg table must match the close-only transaction output",
            )
            assertEquals(
                beforeOverlap.ledgerLegs,
                snap.ledgerLegs,
                "Pre-existing 2026-01 ledger legs must remain byte-for-byte immutable",
            )
            assertEquals(
                expectedAfterCloseOnly.sealedActs,
                snap.sealedActs,
                "Complete t3.sealed_act table must match the close-only transaction output with zero added or mutated seals",
            )
            assertEquals(
                expectedAfterCloseOnly.chainHead,
                readChainHeadRow(ctx.entityId),
                "Complete t3.entity_chain_head row must match the close-only state with zero extra sequence or hash advancement",
            )
            assertEquals(beforeOverlap.workbenchCases, snap.workbenchCases, "Rejected overlapping signing must leave shadow_workflow_case byte-identical")
            assertEquals(beforeOverlap.workbenchAudits, snap.workbenchAudits, "Rejected overlapping signing must leave shadow_stage_audit byte-identical")
            val reloaded = ctx.service.loadCaseOrThrow(staged.caseId)
            assertEquals(WorkbenchStage.DIFF_READY, reloaded.stage)
            assertNull(reloaded.signedB1Ref)
            assertNull(reloaded.signedT3Ref)
        } finally {
            releaseCloseCommit.countDown()
            pool.shutdownNow()
        }
    }
}
