package kr.ai.os.workbench

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PiiVault
import kr.ai.os.core.SubmitBundle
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
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Clean-room locked acceptance test for `ACC-001` against live PostgreSQL 18:
 * - Closed accounting period (`2026-01`, in `CLOSED_CORRECTION_WINDOW` or `FILED_LOCKED`) rejects
 *   direct `:web-workbench` draft acceptance and statutory posting with an explicit domain error and
 *   writes `0` event, `0` ledger_leg, `0` sealed_act, and `0` workbench-posted rows while leaving
 *   all previously posted `2026-01` rows unmutated and undeleted.
 * - A reversing/adjusting entry dated in the next open period (`2026-02`) succeeds and attributes
 *   strictly to `2026-02` without silently backdating into `2026-01`.
 */
class ClosedPeriodWorkbenchAcceptanceLockedTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var sw01Dir: Path
    private lateinit var reviewerKeyPair: KeyPair

    private val testDbName = "os_wb_closed_period_acc_test"
    private val localSalt = "acc001-closed-period-workbench-salt-2026"

    private val makerActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:p2p_maker_acc001",
        seatId = "SEAT_P2P_MAKER_ACC001",
        personTokenId = "pers_p2p_maker_acc001",
        principalKeyId = "pkey_p2p_maker_acc001",
        hw2faVerified = true,
    )

    private val reviewerActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:acct_mgr_acc001",
        seatId = "SEAT_ACCT_MGR_ACC001",
        personTokenId = "pers_acct_mgr_acc001",
        principalKeyId = "pkey_acct_mgr_acc001",
        hw2faVerified = true,
    )

    private data class EventSnapshotRow(
        val eventId: UUID,
        val attributedPeriod: String,
        val occurredOn: LocalDate,
        val recordType: String,
        val status: String,
        val payloadJson: String,
    )

    private data class LegSnapshotRow(
        val legId: UUID,
        val eventId: UUID,
        val attributedPeriod: String,
        val occurredOn: LocalDate,
        val accountOrBinId: String,
        val functionalAmount: Long,
    )

    private data class EntityLedgerSnapshot(
        val allEvents: List<EventSnapshotRow>,
        val janEvents: List<EventSnapshotRow>,
        val allLegs: List<LegSnapshotRow>,
        val janLegs: List<LegSnapshotRow>,
        val sealedActCount: Long,
        val signedCaseCount: Long,
    )

    private data class WorkbenchTestContext(
        val entityId: EntityId,
        val service: WebWorkbenchService,
        val sessionRegistry: WorkbenchSessionRegistry,
        val stepUpRegistry: WorkbenchStepUpRegistry,
        val makerSession: WorkbenchSession,
        val reviewerSession: WorkbenchSession,
    )

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cfg = baseCfg.copy(database = testDbName)
        cpaCfg = CpaAuditorPgConfig(base = cfg)
        sw01Dir = Files.createTempDirectory("os-wb-acc001-")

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

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "wb-acc001-writer", maxPoolSize = 8)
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

    private fun createSeededEntityContext(entityCode: String): WorkbenchTestContext {
        val entityId = EntityId(entityCode)
        seedTenant(entityId)
        val scope = Firm1ShadowScopeConfig(
            allowedEntityId = entityId,
            allowedFormat = Sw00InputFormat.CSV,
        )
        val service = WebWorkbenchService(
            writerPool = writerPool,
            writeGate = writeGate,
            cpaCfg = cpaCfg,
            scopeConfig = scope,
            localScrubberSalt = localSalt,
            sw01ArtifactRoot = sw01Dir,
            modelCallCounter = AtomicInteger(0),
        )
        val sessionRegistry = WorkbenchSessionRegistry()
        val stepUpRegistry = WorkbenchStepUpRegistry()
        stepUpRegistry.registerPrincipalPublicKey(reviewerActor.principalKeyId!!, reviewerKeyPair.public)
        val makerSession = sessionRegistry.issueSession(makerActor, entityId)
        val reviewerSession = sessionRegistry.issueSession(reviewerActor, entityId)
        return WorkbenchTestContext(
            entityId = entityId,
            service = service,
            sessionRegistry = sessionRegistry,
            stepUpRegistry = stepUpRegistry,
            makerSession = makerSession,
            reviewerSession = reviewerSession,
        )
    }

    private fun seedTenant(targetEntity: EntityId) {
        val eid = targetEntity.value
        val periodJan = PeriodId("2026-01")
        val periodFeb = PeriodId("2026-02")
        val leRowId = UUID.randomUUID()
        val leExt = mapOf("biz_reg_no" to "110-81-55099")
        val leAttr = mapOf("company_name_ko" to "(주)폐쇄기간검증")
        val reqPacks = listOf("vendor.onboarding.v1")
        val reviewerSeatRowId = UUID.randomUUID()
        val makerSeatRowId = UUID.randomUUID()
        val seatCompartments = listOf("FINANCE", "GOV")
        val reviewerHoldRowId = UUID.randomUUID()
        val makerHoldRowId = UUID.randomUUID()
        val holdIso = "2026-01-01T00:00:00Z"
        val cpRowId = UUID.randomUUID()
        val cpExt = mapOf("biz_reg_no" to "220-81-55088")
        val cpAttr = mapOf("is_related_party" to false, "relationship_kind" to "UNRELATED")
        val itemRowId = UUID.randomUUID()
        val itemAttr = mapOf("inventory_account" to "14600", "cogs_account" to "50100", "valuation_method" to "MOVING_AVG")
        val periodJanRowId = UUID.randomUUID()
        val periodFebRowId = UUID.randomUUID()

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
                ps.setObject(1, leRowId)
                ps.setString(2, eid)
                ps.setString(3, CanonicalJson.serialize(leExt))
                ps.setArray(4, conn.createArrayOf("text", reqPacks.toTypedArray()))
                ps.setString(5, CanonicalJson.serialize(leAttr))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_book (row_id, entity_id, book_id, book_kind, currency_code, valid_from_seq) VALUES (?, ?, 'STATUTORY', 'STATUTORY', 'KRW', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.executeUpdate()
            }
            for ((pRid, pid, startOn, endOn) in listOf(
                listOf(periodJanRowId, periodJan.value, "2026-01-01", "2026-01-31"),
                listOf(periodFebRowId, periodFeb.value, "2026-02-01", "2026-02-28"),
            )) {
                conn.prepareStatement(
                    "INSERT INTO period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?, ?, 'STATUTORY', ?, ?::date, ?::date, 'OPEN', 0)",
                ).use { ps ->
                    ps.setObject(1, pRid as UUID)
                    ps.setString(2, eid)
                    ps.setString(3, pid as String)
                    ps.setString(4, startOn as String)
                    ps.setString(5, endOn as String)
                    ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, ?, ?, 'ACCT_MGR', 'INDIVIDUAL_SEAT', ?, ARRAY[]::TEXT[], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, reviewerSeatRowId)
                ps.setString(2, reviewerActor.seatId)
                ps.setString(3, eid)
                ps.setArray(4, conn.createArrayOf("text", seatCompartments.toTypedArray()))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, ?, ?, 'P2P_MAKER', 'INDIVIDUAL_SEAT', ?, ARRAY[]::TEXT[], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, makerSeatRowId)
                ps.setString(2, makerActor.seatId)
                ps.setString(3, eid)
                ps.setArray(4, conn.createArrayOf("text", seatCompartments.toTypedArray()))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, 'hw_acct_mgr_acc001', 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.setString(3, reviewerActor.personTokenId)
                ps.setString(4, reviewerActor.principalKeyId)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, 'hw_p2p_maker_acc001', 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.setString(3, makerActor.personTokenId)
                ps.setString(4, makerActor.principalKeyId)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, 'hold_acct_mgr_acc001', ?, ?, ?, ?, 'PRIMARY', ?, 0)",
            ).use { ps ->
                ps.setObject(1, reviewerHoldRowId)
                ps.setString(2, eid)
                ps.setString(3, reviewerActor.seatId)
                ps.setString(4, reviewerActor.personTokenId)
                ps.setString(5, reviewerActor.principalKeyId)
                ps.setTimestamp(6, Timestamp.from(Instant.parse(holdIso)))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, 'hold_p2p_maker_acc001', ?, ?, ?, ?, 'PRIMARY', ?, 0)",
            ).use { ps ->
                ps.setObject(1, makerHoldRowId)
                ps.setString(2, eid)
                ps.setString(3, makerActor.seatId)
                ps.setString(4, makerActor.personTokenId)
                ps.setString(5, makerActor.principalKeyId)
                ps.setTimestamp(6, Timestamp.from(Instant.parse(holdIso)))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_counterparty (row_id, entity_id, party_id, canonical_name, external_reg_ids_json, alias_names, party_roles, attributes_json, valid_from_seq) VALUES (?, ?, 'V-HANBIT-01', '(주)한빛부품', ?::jsonb, ARRAY[]::TEXT[], ARRAY['VENDOR'], ?::jsonb, 0)",
            ).use { ps ->
                ps.setObject(1, cpRowId)
                ps.setString(2, eid)
                ps.setString(3, CanonicalJson.serialize(cpExt))
                ps.setString(4, CanonicalJson.serialize(cpAttr))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (?, 'SKU_ACC001_01', ?, 'SKU-ACC-01', 'EA', 0, ?::jsonb, 0)",
            ).use { ps ->
                ps.setObject(1, itemRowId)
                ps.setString(2, eid)
                ps.setString(3, CanonicalJson.serialize(itemAttr))
                ps.executeUpdate()
            }
            PiiVault.upsertPersonPii(
                conn = conn,
                entityId = targetEntity,
                subjectKind = "CONTACT",
                fullName = "합성검증담당자",
                govIdNumber = "SYNTH-RRN-ACC001-01",
                piiTokenId = "pii_acc001_$eid",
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

        val t0 = Instant.parse("2026-01-01T00:00:00Z")
        var step = 10L
        fun commitGov(rt: String, payload: Map<String, Any?>) {
            step += 10L
            writeGate.submit(
                SubmitBundle(
                    entityId = targetEntity,
                    actor = reviewerActor,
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
        for ((pRid, pid, startOn, endOn) in listOf(
            listOf(periodJanRowId, periodJan.value, "2026-01-01", "2026-01-31"),
            listOf(periodFebRowId, periodFeb.value, "2026-02-01", "2026-02-28"),
        )) {
            commitGov(
                "sys.period_transition",
                mapOf(
                    "row_id" to (pRid as UUID).toString(),
                    "book_id" to "STATUTORY",
                    "period_id" to (pid as String),
                    "start_on" to (startOn as String),
                    "end_on" to (endOn as String),
                    "state" to "OPEN",
                    "closed_at_seq" to null,
                    "valid_from_seq" to 0L,
                    "valid_to_seq" to null,
                ),
            )
        }
        step += 10L
        val ob = writeGate.submit(
            SubmitBundle(
                entityId = targetEntity,
                actor = reviewerActor,
                packId = "vendor.onboarding.v1",
                moduleId = "P2P_AP_VOUCHER_SHADOW",
                recordType = "gl.opening_balance_acc001",
                occurredOn = LocalDate.of(2026, 1, 1),
                attributedPeriod = periodJan,
                compartmentId = "FINANCE",
                uiLaneLabel = "DIRECT",
                payload = mapOf("opening" to "ACC001_BASELINE_$eid"),
                legs = listOf(
                    LedgerLegInput(
                        compartmentId = "FINANCE",
                        accountOrBinId = "10300",
                        amount = MinorAmount(10_000_000L, "KRW", 0),
                        isCashLeg = true,
                    ),
                    LedgerLegInput(
                        compartmentId = "FINANCE",
                        accountOrBinId = "31100",
                        amount = MinorAmount(-10_000_000L, "KRW", 0),
                    ),
                ),
                nowUtc = t0.plusSeconds(step),
            ),
        )
        assertEquals("COMMITTED", ob.outcome)
    }

    private fun transitionPeriodState(
        entityId: EntityId,
        period: PeriodId,
        startOn: LocalDate,
        endOn: LocalDate,
        targetState: String,
        atUtc: Instant,
    ) {
        writeGate.withEntityChainTx(
            entityId = entityId,
            requestedNowUtc = atUtc,
        ) { tx ->
            tx.transitionPeriodRow(
                bookId = "STATUTORY",
                period = period,
                startOn = startOn,
                endOn = endOn,
                targetState = targetState,
                actor = reviewerActor,
                packId = "vendor.onboarding.v1",
                compartmentId = "FINANCE",
            )
        }
    }

    private fun buildP2pVoucherCsv(
        postingDate: String,
        voucherNo: String,
        purchaseKrw: Long,
        vatKrw: Long,
        memoPrefix: String,
        reversed: Boolean = false,
    ): String {
        val totalAp = Math.addExact(purchaseKrw, vatKrw)
        return if (!reversed) {
            """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            $postingDate,$voucherNo,50100,상품매입,V-HANBIT-01,$purchaseKrw,0,$memoPrefix 매입,TAX_INVOICE
            $postingDate,$voucherNo,13500,부가세대급금,V-HANBIT-01,$vatKrw,0,$memoPrefix 부가세,TAX_INVOICE
            $postingDate,$voucherNo,25100,외상매입금,V-HANBIT-01,0,$totalAp,$memoPrefix 외상,TAX_INVOICE
            """.trimIndent()
        } else {
            """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            $postingDate,$voucherNo,25100,외상매입금,V-HANBIT-01,$totalAp,0,$memoPrefix 역분개 외상,TAX_INVOICE
            $postingDate,$voucherNo,50100,상품매입,V-HANBIT-01,0,$purchaseKrw,$memoPrefix 역분개 매입,TAX_INVOICE
            $postingDate,$voucherNo,13500,부가세대급금,V-HANBIT-01,0,$vatKrw,$memoPrefix 역분개 부가세,TAX_INVOICE
            """.trimIndent()
        }
    }

    private fun stageVoucherToDiffReady(
        ctx: WorkbenchTestContext,
        fileName: String,
        sourceCsv: String,
        incumbentCsv: String,
        atUtc: Instant,
    ): ShadowWorkflowCaseView {
        val uploaded = ctx.service.stage1UploadSourceDoc(
            entityId = ctx.entityId,
            fileName = fileName,
            contentBytes = sourceCsv.toByteArray(StandardCharsets.UTF_8),
            makerActor = makerActor,
            nowUtc = atUtc,
        )
        val drafted = ctx.service.stage2GenerateDraft(
            caseId = uploaded.caseId,
            actor = makerActor,
            nowUtc = atUtc.plusSeconds(5),
        )
        return ctx.service.stage3ComputeIncumbentDiff(
            caseId = drafted.caseId,
            incumbentErpCsvBytes = incumbentCsv.toByteArray(StandardCharsets.UTF_8),
            actor = makerActor,
            nowUtc = atUtc.plusSeconds(10),
        )
    }

    private fun signStepUpAssertion(
        stepUpRegistry: WorkbenchStepUpRegistry,
        session: WorkbenchSession,
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind,
        challengeNonce: String,
        challengeExpiresAtUtc: Instant,
    ): String {
        val msg = stepUpRegistry.canonicalAssertionMessage(
            session = session,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            challengeNonce = challengeNonce,
            challengeExpiresAtUtc = challengeExpiresAtUtc,
        )
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(reviewerKeyPair.private)
        sig.update(msg)
        return Base64.getEncoder().encodeToString(sig.sign())
    }

    private fun issueStepUpToken(
        ctx: WorkbenchTestContext,
        view: ShadowWorkflowCaseView,
        decision: ReviewerDecisionKind,
    ): String {
        val diffSha = view.diffSha256 ?: error("Case ${view.caseId} missing diffSha256")
        val challenge = ctx.stepUpRegistry.issueChallenge(
            session = ctx.reviewerSession,
            caseId = view.caseId,
            diffSha256 = diffSha,
            diffRevision = view.diffRevision,
            decision = decision,
        )
        val sig = signStepUpAssertion(
            stepUpRegistry = ctx.stepUpRegistry,
            session = ctx.reviewerSession,
            caseId = view.caseId,
            diffSha256 = diffSha,
            diffRevision = view.diffRevision,
            decision = decision,
            challengeNonce = challenge.challengeNonce,
            challengeExpiresAtUtc = challenge.expiresAtUtc,
        )
        return ctx.stepUpRegistry.issueStepUp(
            session = ctx.reviewerSession,
            caseId = view.caseId,
            diffSha256 = diffSha,
            diffRevision = view.diffRevision,
            decision = decision,
            challengeNonce = challenge.challengeNonce,
            assertionSignatureBase64 = sig,
        ).token
    }

    private fun issueConsumedStepUpProof(
        ctx: WorkbenchTestContext,
        view: ShadowWorkflowCaseView,
        decision: ReviewerDecisionKind,
    ): WorkbenchStepUpProof {
        val diffSha = view.diffSha256 ?: error("Case ${view.caseId} missing diffSha256")
        val rawToken = issueStepUpToken(ctx, view, decision)
        return ctx.stepUpRegistry.verifyAndConsume(
            rawToken = rawToken,
            session = ctx.reviewerSession,
            caseId = view.caseId,
            diffSha256 = diffSha,
            diffRevision = view.diffRevision,
            decision = decision,
        )
    }

    private fun acceptDraftViaService(
        ctx: WorkbenchTestContext,
        view: ShadowWorkflowCaseView,
        rationale: String,
        atUtc: Instant,
    ): ShadowWorkflowCaseView {
        val diffSha = view.diffSha256 ?: error("Case ${view.caseId} missing diffSha256")
        val proof = issueConsumedStepUpProof(ctx, view, ReviewerDecisionKind.ACCEPT_OS_DRAFT)
        return ctx.service.stage4SubmitReviewerDecision(
            caseId = view.caseId,
            reviewerActor = reviewerActor,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            rationaleNote = rationale,
            expectedDiffSha256 = diffSha,
            expectedDiffRevision = view.diffRevision,
            stepUpProof = proof,
            nowUtc = atUtc,
        )
    }

    private fun snapshotEntityLedger(entityId: EntityId): EntityLedgerSnapshot {
        val eid = entityId.value
        val allEvents = mutableListOf<EventSnapshotRow>()
        val allLegs = mutableListOf<LegSnapshotRow>()
        var sealedActs = 0L
        var signedCases = 0L

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                """
                SELECT event_id, attributed_period, occurred_on, record_type, status, payload_json::text
                FROM public.event
                WHERE entity_id = ?
                ORDER BY recorded_seq ASC, event_id ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        allEvents.add(
                            EventSnapshotRow(
                                eventId = rs.getObject("event_id") as UUID,
                                attributedPeriod = rs.getString("attributed_period"),
                                occurredOn = rs.getObject("occurred_on", LocalDate::class.java),
                                recordType = rs.getString("record_type"),
                                status = rs.getString("status"),
                                payloadJson = rs.getString(6),
                            ),
                        )
                    }
                }
            }
            conn.prepareStatement(
                """
                SELECT leg_id, event_id, attributed_period, occurred_on, account_or_bin_id, functional_amount
                FROM public.ledger_leg
                WHERE entity_id = ?
                ORDER BY recorded_seq ASC, leg_id ASC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        allLegs.add(
                            LegSnapshotRow(
                                legId = rs.getObject("leg_id") as UUID,
                                eventId = rs.getObject("event_id") as UUID,
                                attributedPeriod = rs.getString("attributed_period"),
                                occurredOn = rs.getObject("occurred_on", LocalDate::class.java),
                                accountOrBinId = rs.getString("account_or_bin_id"),
                                functionalAmount = rs.getLong("functional_amount"),
                            ),
                        )
                    }
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ?").use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs ->
                    rs.next()
                    sealedActs = rs.getLong(1)
                }
            }
            conn.prepareStatement(
                """
                SELECT COUNT(*) FROM web_workbench.shadow_workflow_case
                WHERE entity_id = ? AND (stage = 'REVIEWER_SIGNED' OR signed_b1_ref IS NOT NULL OR signed_t3_ref IS NOT NULL)
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs ->
                    rs.next()
                    signedCases = rs.getLong(1)
                }
            }
        }
        return EntityLedgerSnapshot(
            allEvents = allEvents,
            janEvents = allEvents.filter { it.attributedPeriod == "2026-01" },
            allLegs = allLegs,
            janLegs = allLegs.filter { it.attributedPeriod == "2026-01" },
            sealedActCount = sealedActs,
            signedCaseCount = signedCases,
        )
    }

    private fun assertClosedPeriodDomainRejection(block: () -> Unit) {
        try {
            block()
            fail("Expected explicit closed-period rejection error, but operation succeeded")
        } catch (err: WebWorkbenchError) {
            val combined = "${err.code} ${err.message}".uppercase()
            assertTrue(
                combined.contains("CLOSED") || combined.contains("LOCKED") || combined.contains("FILED") || combined.contains("PERIOD"),
                "Expected closed-period error code/message, got WebWorkbenchError(${err.code}): ${err.message}",
            )
            assertTrue(
                err.httpStatus in 400..499,
                "Expected 4xx HTTP status for closed-period WebWorkbenchError, got ${err.httpStatus}",
            )
        } catch (err: Layer0Error) {
            val combined = "${err.code} ${err.message}".uppercase()
            assertTrue(
                combined.contains("CLOSED") || combined.contains("LOCKED") || combined.contains("FILED") || combined.contains("PERIOD"),
                "Expected closed-period error code/message, got Layer0Error(${err.code}): ${err.message}",
            )
        }
    }

    private fun encodeForm(params: Map<String, String>): String =
        params.entries.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, StandardCharsets.UTF_8)}=${URLEncoder.encode(v, StandardCharsets.UTF_8)}"
        }

    /**
     * ACC-001 (in-transaction lock / TOCTOU defense):
     * A voucher dated in `2026-01` is staged through Stage 3 while `2026-01` is OPEN,
     * then `2026-01` transitions to `CLOSED_CORRECTION_WINDOW`.
     * Attempting Stage 4 acceptance MUST fail closed with an explicit error and `0` inserted/mutated
     * event, ledger_leg, sealed_act, or workbench-posted rows.
     */
    @Test
    fun test01RejectAcceptingStagedDraftWhenPeriod202601ClosesBeforeSigning() {
        val ctx = createSeededEntityContext("FIRM1_ACC001_CLOSED")

        // 1. Post a legitimate baseline voucher in 2026-01 while OPEN so closed-period immutability is also proven.
        val baselineCsv = buildP2pVoucherCsv(
            postingDate = "2026-01-10",
            voucherNo = "P2P-JAN-BASE-001",
            purchaseKrw = 1_000_000L,
            vatKrw = 100_000L,
            memoPrefix = "1월기초매입",
        )
        val baselineCase = stageVoucherToDiffReady(
            ctx = ctx,
            fileName = "jan_baseline.csv",
            sourceCsv = baselineCsv,
            incumbentCsv = baselineCsv,
            atUtc = Instant.parse("2026-01-10T09:00:00Z"),
        )
        val signedBaseline = acceptDraftViaService(
            ctx = ctx,
            view = baselineCase,
            rationale = "Approved while 2026-01 is OPEN",
            atUtc = Instant.parse("2026-01-10T09:05:00Z"),
        )
        assertEquals(WorkbenchStage.REVIEWER_SIGNED, signedBaseline.stage)
        assertNotNull(signedBaseline.signedB1Ref)

        // 2. Stage a second 2026-01 voucher to DIFF_READY while 2026-01 is still OPEN.
        val lateJanCsv = buildP2pVoucherCsv(
            postingDate = "2026-01-20",
            voucherNo = "P2P-JAN-LATE-002",
            purchaseKrw = 2_000_000L,
            vatKrw = 200_000L,
            memoPrefix = "1월지연매입",
        )
        val lateJanCase = stageVoucherToDiffReady(
            ctx = ctx,
            fileName = "jan_late_staged.csv",
            sourceCsv = lateJanCsv,
            incumbentCsv = lateJanCsv,
            atUtc = Instant.parse("2026-01-20T09:00:00Z"),
        )
        assertEquals(WorkbenchStage.DIFF_READY, lateJanCase.stage)

        // 3. Close 2026-01 (bi-temporal transition: prior OPEN row gets valid_to_seq, new row is CLOSED_CORRECTION_WINDOW).
        transitionPeriodState(
            entityId = ctx.entityId,
            period = PeriodId("2026-01"),
            startOn = LocalDate.of(2026, 1, 1),
            endOn = LocalDate.of(2026, 1, 31),
            targetState = "CLOSED_CORRECTION_WINDOW",
            atUtc = Instant.parse("2026-02-01T00:00:00Z"),
        )

        val before = snapshotEntityLedger(ctx.entityId)
        assertTrue(before.janLegs.isNotEmpty(), "Expected baseline 2026-01 ledger legs before closed-period attempt")

        // 4. Attempting to accept and post the staged 2026-01 draft MUST fail closed inside the committing transaction.
        assertClosedPeriodDomainRejection {
            acceptDraftViaService(
                ctx = ctx,
                view = lateJanCase,
                rationale = "Attempt to post into closed 2026-01",
                atUtc = Instant.parse("2026-02-02T09:00:00Z"),
            )
        }

        // 5. Verify 0 mutated/inserted/deleted events, ledger legs, sealed acts, and workbench-posted rows.
        val after = snapshotEntityLedger(ctx.entityId)
        assertEquals(before.allEvents, after.allEvents, "Closed-period rejection must write 0 public.event rows and mutate 0 existing rows")
        assertEquals(before.janEvents, after.janEvents, "Closed 2026-01 events must remain completely immutable")
        assertEquals(before.allLegs, after.allLegs, "Closed-period rejection must write 0 public.ledger_leg rows and mutate 0 existing rows")
        assertEquals(before.janLegs, after.janLegs, "Closed 2026-01 ledger legs must remain completely immutable")
        assertEquals(before.sealedActCount, after.sealedActCount, "Closed-period rejection must write 0 t3.sealed_act rows")
        assertEquals(before.signedCaseCount, after.signedCaseCount, "Closed-period rejection must leave 0 new workbench-posted cases")

        val reloaded = ctx.service.loadCaseOrThrow(lateJanCase.caseId)
        assertEquals(WorkbenchStage.DIFF_READY, reloaded.stage, "Rejected case must remain in DIFF_READY stage")
        assertNull(reloaded.signedB1Ref, "Rejected case must not record signed_b1_ref")
        assertNull(reloaded.signedT3Ref, "Rejected case must not record signed_t3_ref")
    }

    /**
     * ACC-001 (`FILED_LOCKED` state + HTTP `/review` endpoint + post-close new voucher attempt):
     * When `2026-01` is `FILED_LOCKED`, both accepting an already-staged `2026-01` voucher over HTTP
     * and submitting a brand-new voucher dated in `2026-01` fail closed with `0` ledger/event/act/signed writes.
     */
    @Test
    fun test02RejectVoucherDatedInFiledLockedPeriod202601OverHttpWithZeroMutation() {
        val ctx = createSeededEntityContext("FIRM1_ACC001_FILED")

        // Stage a 2026-01 voucher while OPEN.
        val stagedJanCsv = buildP2pVoucherCsv(
            postingDate = "2026-01-25",
            voucherNo = "P2P-JAN-FILED-001",
            purchaseKrw = 1_200_000L,
            vatKrw = 120_000L,
            memoPrefix = "1월신고확정전표",
        )
        val stagedCase = stageVoucherToDiffReady(
            ctx = ctx,
            fileName = "jan_filed_staged.csv",
            sourceCsv = stagedJanCsv,
            incumbentCsv = stagedJanCsv,
            atUtc = Instant.parse("2026-01-25T09:00:00Z"),
        )

        // Transition 2026-01: OPEN -> CLOSED_CORRECTION_WINDOW -> FILED_LOCKED.
        transitionPeriodState(
            entityId = ctx.entityId,
            period = PeriodId("2026-01"),
            startOn = LocalDate.of(2026, 1, 1),
            endOn = LocalDate.of(2026, 1, 31),
            targetState = "CLOSED_CORRECTION_WINDOW",
            atUtc = Instant.parse("2026-02-01T00:00:00Z"),
        )
        transitionPeriodState(
            entityId = ctx.entityId,
            period = PeriodId("2026-01"),
            startOn = LocalDate.of(2026, 1, 1),
            endOn = LocalDate.of(2026, 1, 31),
            targetState = "FILED_LOCKED",
            atUtc = Instant.parse("2026-02-10T00:00:00Z"),
        )

        val before = snapshotEntityLedger(ctx.entityId)

        // 1. Attempt HTTP POST /cases/{caseId}/review on the FILED_LOCKED 2026-01 case.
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
            val stepUpToken = issueStepUpToken(ctx, stagedCase, ReviewerDecisionKind.ACCEPT_OS_DRAFT)

            val params = linkedMapOf(
                "_csrf" to ctx.reviewerSession.csrfToken,
                "decision" to ReviewerDecisionKind.ACCEPT_OS_DRAFT.name,
                "rationale" to "Attempt HTTP posting into FILED_LOCKED 2026-01",
                "step_up_token" to stepUpToken,
                "diff_sha256" to stagedCase.diffSha256!!,
                "diff_revision" to stagedCase.diffRevision.toString(),
            )
            val req = HttpRequest.newBuilder(URI.create("$baseUrl/cases/${stagedCase.caseId}/review"))
                .header("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
                .header("Cookie", "${WebWorkbenchServer.SESSION_COOKIE_NAME}=${ctx.reviewerSession.sessionId}")
                .header("Origin", baseUrl)
                .header("Sec-Fetch-Site", "same-origin")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(encodeForm(params), StandardCharsets.UTF_8))
                .build()
            val resp = http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))

            assertTrue(
                resp.statusCode() in 400..499,
                "Expected 4xx HTTP rejection for FILED_LOCKED 2026-01 /review, got status=${resp.statusCode()} body=${resp.body()}",
            )
            val bodyUpper = resp.body().uppercase()
            assertTrue(
                bodyUpper.contains("CLOSED") || bodyUpper.contains("LOCKED") || bodyUpper.contains("FILED") || bodyUpper.contains("PERIOD"),
                "Expected closed/filed period refusal payload, got: ${resp.body()}",
            )
        } finally {
            server.close()
        }

        val afterHttp = snapshotEntityLedger(ctx.entityId)
        assertEquals(before.allEvents, afterHttp.allEvents, "HTTP FILED_LOCKED rejection must write 0 public.event rows")
        assertEquals(before.allLegs, afterHttp.allLegs, "HTTP FILED_LOCKED rejection must write 0 public.ledger_leg rows")
        assertEquals(before.sealedActCount, afterHttp.sealedActCount, "HTTP FILED_LOCKED rejection must write 0 t3.sealed_act rows")
        assertEquals(before.signedCaseCount, afterHttp.signedCaseCount, "HTTP FILED_LOCKED rejection must write 0 workbench-posted rows")

        // 2. Submitting a brand-new voucher dated in FILED_LOCKED 2026-01 must also fail closed with 0 statutory writes.
        val postCloseJanCsv = buildP2pVoucherCsv(
            postingDate = "2026-01-28",
            voucherNo = "P2P-JAN-POSTCLOSE-002",
            purchaseKrw = 500_000L,
            vatKrw = 50_000L,
            memoPrefix = "1월마감후신규시도",
        )
        assertClosedPeriodDomainRejection {
            val newCase = stageVoucherToDiffReady(
                ctx = ctx,
                fileName = "jan_post_close.csv",
                sourceCsv = postCloseJanCsv,
                incumbentCsv = postCloseJanCsv,
                atUtc = Instant.parse("2026-02-12T09:00:00Z"),
            )
            acceptDraftViaService(
                ctx = ctx,
                view = newCase,
                rationale = "Attempt brand-new posting into FILED_LOCKED 2026-01",
                atUtc = Instant.parse("2026-02-12T09:05:00Z"),
            )
        }

        val afterNewAttempt = snapshotEntityLedger(ctx.entityId)
        assertEquals(before.allEvents, afterNewAttempt.allEvents, "Post-close 2026-01 attempt must write 0 public.event rows")
        assertEquals(before.allLegs, afterNewAttempt.allLegs, "Post-close 2026-01 attempt must write 0 public.ledger_leg rows")
        assertEquals(before.sealedActCount, afterNewAttempt.sealedActCount, "Post-close 2026-01 attempt must write 0 t3.sealed_act rows")
        assertEquals(before.signedCaseCount, afterNewAttempt.signedCaseCount, "Post-close 2026-01 attempt must leave 0 new signed workbench cases")
    }

    /**
     * ACC-001 (next open period reversal/adjustment succeeds, zero silent backdating):
     * After `2026-01` is closed, posting a reversing/adjusting voucher dated in the next open period
     * (`2026-02`) succeeds, posts statutory legs strictly under `attributed_period = '2026-02'`, and
     * leaves all `2026-01` events and ledger legs 100% immutable.
     */
    @Test
    fun test03NextOpenPeriod202602ReversalAndAdjustmentSucceedsWhile202601StaysImmutable() {
        val ctx = createSeededEntityContext("FIRM1_ACC001_ADJ")

        // 1. Post original voucher in 2026-01 while OPEN.
        val originalJanCsv = buildP2pVoucherCsv(
            postingDate = "2026-01-15",
            voucherNo = "P2P-JAN-ORIG-001",
            purchaseKrw = 1_500_000L,
            vatKrw = 150_000L,
            memoPrefix = "1월원본매입",
        )
        val origCase = stageVoucherToDiffReady(
            ctx = ctx,
            fileName = "jan_original.csv",
            sourceCsv = originalJanCsv,
            incumbentCsv = originalJanCsv,
            atUtc = Instant.parse("2026-01-15T09:00:00Z"),
        )
        val signedOrig = acceptDraftViaService(
            ctx = ctx,
            view = origCase,
            rationale = "Original January purchase posted while OPEN",
            atUtc = Instant.parse("2026-01-15T09:05:00Z"),
        )
        assertEquals(WorkbenchStage.REVIEWER_SIGNED, signedOrig.stage)

        // 2. Close 2026-01 while keeping 2026-02 OPEN.
        transitionPeriodState(
            entityId = ctx.entityId,
            period = PeriodId("2026-01"),
            startOn = LocalDate.of(2026, 1, 1),
            endOn = LocalDate.of(2026, 1, 31),
            targetState = "CLOSED_CORRECTION_WINDOW",
            atUtc = Instant.parse("2026-02-01T00:00:00Z"),
        )
        val snapshotAfterJanClose = snapshotEntityLedger(ctx.entityId)

        // 3. Post the reversing/adjusting entry in the next open period (2026-02).
        val febReversalCsv = buildP2pVoucherCsv(
            postingDate = "2026-02-05",
            voucherNo = "P2P-FEB-REV-001",
            purchaseKrw = 1_500_000L,
            vatKrw = 150_000L,
            memoPrefix = "1월오류2월역분개",
            reversed = true,
        )
        val febCase = stageVoucherToDiffReady(
            ctx = ctx,
            fileName = "feb_reversal_adj.csv",
            sourceCsv = febReversalCsv,
            incumbentCsv = febReversalCsv,
            atUtc = Instant.parse("2026-02-05T09:00:00Z"),
        )
        val signedFeb = acceptDraftViaService(
            ctx = ctx,
            view = febCase,
            rationale = "Reversal/adjustment entry for closed 2026-01 posted in next open period 2026-02",
            atUtc = Instant.parse("2026-02-05T09:05:00Z"),
        )
        assertEquals(WorkbenchStage.REVIEWER_SIGNED, signedFeb.stage)
        assertNotNull(signedFeb.signedB1Ref, "Next-open-period reversal must commit B1 event")
        assertNotNull(signedFeb.signedT3Ref, "Next-open-period reversal must commit T3 sealed act")

        val snapshotAfterFebReversal = snapshotEntityLedger(ctx.entityId)

        // 4. Closed 2026-01 events & legs MUST remain byte-for-byte identical (zero mutation, zero backdating).
        assertEquals(
            snapshotAfterJanClose.janEvents,
            snapshotAfterFebReversal.janEvents,
            "Posting a 2026-02 reversal must never insert, mutate, or delete any 2026-01 event rows",
        )
        assertEquals(
            snapshotAfterJanClose.janLegs,
            snapshotAfterFebReversal.janLegs,
            "Posting a 2026-02 reversal must never insert, mutate, or delete any 2026-01 ledger_leg rows",
        )

        // 5. Reversal event & legs MUST land strictly in 2026-02 with exact ₩0 conservation.
        val febEvents = snapshotAfterFebReversal.allEvents.filter { it.eventId == signedFeb.signedB1Ref }
        assertEquals(1, febEvents.size, "Expected exactly 1 committed event for 2026-02 reversal")
        assertEquals("2026-02", febEvents.single().attributedPeriod, "Reversal must attribute to open period 2026-02")
        assertEquals(LocalDate.of(2026, 2, 5), febEvents.single().occurredOn, "Reversal occurred_on must be 2026-02-05")

        val febLegs = snapshotAfterFebReversal.allLegs.filter { it.eventId == signedFeb.signedB1Ref }
        assertEquals(3, febLegs.size, "Expected 3 reversing statutory legs in 2026-02")
        assertTrue(febLegs.all { it.attributedPeriod == "2026-02" }, "All reversal legs must attribute to 2026-02")
        assertTrue(febLegs.all { it.occurredOn == LocalDate.of(2026, 2, 5) }, "All reversal legs must preserve 2026-02-05")
        assertEquals(0L, febLegs.sumOf { it.functionalAmount }, "Reversal legs must conserve ₩0 exactly")
        val byAccount = febLegs.associate { it.accountOrBinId to it.functionalAmount }
        assertEquals(1_650_000L, byAccount["25100"])
        assertEquals(-1_500_000L, byAccount["50100"])
        assertEquals(-150_000L, byAccount["13500"])
    }
}
