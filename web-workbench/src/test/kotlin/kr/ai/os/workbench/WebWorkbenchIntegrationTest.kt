package kr.ai.os.workbench

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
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
import java.sql.DriverManager
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Automated headless HTTP/DOM integration smoke test for `:web-workbench` against live PostgreSQL 18.
 * Exercises all 5 clickable stages end-to-end (`Source Doc -> Draft -> Incumbent ERP Diff -> Reviewer Decision ->
 * Signed Sample + SW01 Verification Receipt`), verifies visible `DISABLED_VERIFIED` rendering and fail-closed HTTP 403
 * refusals (`0` DB rows, `0` model calls), verifies `FB-Skip-Update` isolation, role isolation, and `G5-3` `web_workbench`
 * forward v1->v2 schema evolution + projection rebuild drill.
 */
class WebWorkbenchIntegrationTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var readerPool: HikariDataSource
    private lateinit var auditorPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var service: WebWorkbenchService
    private lateinit var server: WebWorkbenchServer
    private lateinit var http: HttpClient
    private lateinit var sw01Dir: Path

    private val testDbName = "os_web_workbench_integ_test"
    private val firm1Entity = EntityId("FIRM1_KR_P2P")
    private val localSalt = "firm1-web-workbench-local-salt-2026"
    private val modelCallSpy = AtomicInteger(0)
    private var baseUrl: String = ""

    private val acctMgrActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:acct_mgr_firm1",
        seatId = "SEAT_ACCT_MGR",
        personTokenId = "pers_acct_mgr_firm1",
        principalKeyId = "pkey_acct_mgr_firm1",
        hw2faVerified = true,
    )

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cfg = baseCfg.copy(database = testDbName)
        cpaCfg = CpaAuditorPgConfig(base = cfg)
        sw01Dir = Files.createTempDirectory("os-wb-sw01-")

        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $testDbName WITH (FORCE)")
                st.execute("CREATE DATABASE $testDbName")
            }
        }

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, (1..12).map { PeriodId("2026-%02d".format(it)) })
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)
        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        WebWorkbenchDatabaseBootstrap.applyForwardMigrations(cfg)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "wb-writer", maxPoolSize = 6)
        readerPool = DatabasePool.createPool(cfg, cfg.readerRole, cfg.readerPassword, "wb-reader", maxPoolSize = 2, autoCommit = true)
        auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "wb-auditor", maxPoolSize = 2)
        writeGate = WriteGate(writerPool)

        seedFirm1Tenant()

        val scope = Firm1ShadowScopeConfig(
            allowedEntityId = firm1Entity,
            allowedFormat = Sw00InputFormat.CSV,
        )
        service = WebWorkbenchService(
            writerPool = writerPool,
            writeGate = writeGate,
            cpaCfg = cpaCfg,
            scopeConfig = scope,
            localScrubberSalt = localSalt,
            sw01ArtifactRoot = sw01Dir,
            modelCallCounter = modelCallSpy,
        )
        server = WebWorkbenchServer(service, defaultReviewerActor = acctMgrActor, port = 0)
        val port = server.start()
        baseUrl = "http://127.0.0.1:$port"
        http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::server.isInitialized) server.close()
        if (::auditorPool.isInitialized) auditorPool.close()
        if (::readerPool.isInitialized) readerPool.close()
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

    private fun seedFirm1Tenant() {
        val eid = firm1Entity.value
        val periodJan = PeriodId("2026-01")
        val leRowId = UUID.randomUUID()
        val leExt = mapOf("biz_reg_no" to "110-81-55001")
        val leAttr = mapOf("company_name_ko" to "(주)퍼스트섀도우")
        val reqPacks = listOf("vendor.onboarding.v1")
        val seatRowId = UUID.randomUUID()
        val seatCompartments = listOf("FINANCE", "GOV")
        val holdRowId = UUID.randomUUID()
        val holdIso = "2026-01-01T00:00:00Z"
        val cpRowId = UUID.randomUUID()
        val cpExt = mapOf("biz_reg_no" to "220-81-55002")
        val cpAttr = mapOf("is_related_party" to false, "relationship_kind" to "UNRELATED")
        val itemRowId = UUID.randomUUID()
        val itemAttr = mapOf("inventory_account" to "14600", "cogs_account" to "50100", "valuation_method" to "MOVING_AVG")
        val periodJanRowId = UUID.randomUUID()
        val periodNovRowId = UUID.randomUUID()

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
                listOf(periodJanRowId, "2026-01", "2026-01-01", "2026-01-31"),
                listOf(periodNovRowId, "2026-11", "2026-11-01", "2026-11-30"),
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
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, 'SEAT_ACCT_MGR', ?, 'ACCT_MGR', 'INDIVIDUAL_SEAT', ?, ARRAY[]::TEXT[], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, seatRowId)
                ps.setString(2, eid)
                ps.setArray(3, conn.createArrayOf("text", seatCompartments.toTypedArray()))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, 'pers_acct_mgr_firm1', 'pkey_acct_mgr_firm1', 'hw_acct_mgr_firm1', 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, 'hold_acct_mgr', ?, 'SEAT_ACCT_MGR', 'pers_acct_mgr_firm1', 'pkey_acct_mgr_firm1', 'PRIMARY', ?, 0)",
            ).use { ps ->
                ps.setObject(1, holdRowId)
                ps.setString(2, eid)
                ps.setTimestamp(3, Timestamp.from(Instant.parse(holdIso)))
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
                "INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (?, 'SKU_FIRM1_01', ?, 'SKU-F1-01', 'EA', 0, ?::jsonb, 0)",
            ).use { ps ->
                ps.setObject(1, itemRowId)
                ps.setString(2, eid)
                ps.setString(3, CanonicalJson.serialize(itemAttr))
                ps.executeUpdate()
            }
            PiiVault.upsertPersonPii(
                conn = conn,
                entityId = firm1Entity,
                subjectKind = "CONTACT",
                fullName = "합성회계팀장",
                govIdNumber = "SYNTH-RRN-FIRM1-01",
                piiTokenId = "pii_firm1_contact_01",
            )
            conn.prepareStatement(
                """
                INSERT INTO entitlement_module (
                    row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                    activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq
                ) VALUES (?, ?, 'P2P_AP_VOUCHER_SHADOW', 'vendor.onboarding.v1', 'SBS_ERP_GL', 'SEAT_ACCT_MGR',
                          'LIVE', 'INTERNAL_STATE', 'RUNG_2_DRAFT', 'ORACLE_ELIGIBLE', TRUE, 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.executeUpdate()
            }
            conn.commit()
        }

        // Commit 1:1 T3 governance events + 2026-01-01 RP06A opening balance + sealed PII read-access hour bucket via real WriteGate.
        val t0 = Instant.parse("2026-01-01T00:00:00Z")
        var step = 10L
        fun commitGov(rt: String, payload: Map<String, Any?>) {
            step += 10L
            writeGate.submit(
                SubmitBundle(
                    entityId = firm1Entity,
                    actor = acctMgrActor,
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
        commitGov(
            "sys.org_seat",
            mapOf(
                "row_id" to seatRowId.toString(),
                "seat_id" to "SEAT_ACCT_MGR",
                "seat_code" to "ACCT_MGR",
                "seat_kind" to "INDIVIDUAL_SEAT",
                "compartment_ids" to seatCompartments,
                "role_tags" to emptyList<String>(),
                "status" to "ACTIVE",
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        commitGov(
            "sys.org_seat_holding",
            mapOf(
                "row_id" to holdRowId.toString(),
                "holding_id" to "hold_acct_mgr",
                "seat_id" to "SEAT_ACCT_MGR",
                "person_token_id" to "pers_acct_mgr_firm1",
                "principal_key_id" to "pkey_acct_mgr_firm1",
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
                "row_id" to cpRowId.toString(),
                "party_id" to "V-HANBIT-01",
                "external_reg_ids_json" to cpExt,
                "canonical_name" to "(주)한빛부품",
                "alias_names" to emptyList<String>(),
                "party_roles" to listOf("VENDOR"),
                "bank_master_ref" to null,
                "attributes_json" to cpAttr,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        commitGov(
            "sys.item",
            mapOf(
                "row_id" to itemRowId.toString(),
                "item_id" to "SKU_FIRM1_01",
                "sku_code" to "SKU-F1-01",
                "unit_of_measure" to "EA",
                "unit_scale" to 0L,
                "attributes_json" to itemAttr,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        for ((pRid, pid, startOn, endOn) in listOf(
            listOf(periodJanRowId, "2026-01", "2026-01-01", "2026-01-31"),
            listOf(periodNovRowId, "2026-11", "2026-11-01", "2026-11-30"),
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
        val glOb = writeGate.submit(
            SubmitBundle(
                entityId = firm1Entity,
                actor = acctMgrActor,
                packId = "vendor.onboarding.v1",
                moduleId = "P2P_AP_VOUCHER_SHADOW",
                recordType = "gl.opening_balance_rp06a",
                occurredOn = LocalDate.of(2026, 1, 1),
                attributedPeriod = periodJan,
                compartmentId = "FINANCE",
                uiLaneLabel = "DIRECT",
                payload = mapOf("opening" to "RP06A_FIRM1_2026"),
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
        assertEquals("COMMITTED", glOb.outcome)

        val readAuditTs = Instant.parse("2026-11-02T08:05:00Z")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            PiiVault.recordReadAccess(
                conn = conn,
                entityId = firm1Entity,
                actor = acctMgrActor,
                targetKind = "PERSON_PII",
                targetIds = listOf("pii_firm1_contact_01"),
                piiVaultRefs = listOf("pii_firm1_contact_01"),
                accessAction = "VIEW",
                reasonCode = "FIRM1_SHADOW_BASELINE_AUDIT",
                nowUtc = readAuditTs,
            )
            conn.commit()
        }
        val readBuckets = writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT DISTINCT sealed_hour_bucket FROM pii_vault.read_access_log WHERE entity_id = ? ORDER BY sealed_hour_bucket ASC",
            ).use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs ->
                    val list = mutableListOf<String>()
                    while (rs.next()) list.add(rs.getString(1))
                    list
                }
            }
        }
        assertTrue(readBuckets.isNotEmpty())
        for (bucket in readBuckets) {
            writeGate.sealReadAccessHour(firm1Entity, bucket)
        }
    }

    private fun encodeForm(params: Map<String, String>): String =
        params.entries.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, StandardCharsets.UTF_8)}=${URLEncoder.encode(v, StandardCharsets.UTF_8)}"
        }

    private fun postForm(path: String, params: Map<String, String>, acceptJson: Boolean = false): HttpResponse<String> {
        val builder = HttpRequest.newBuilder(URI.create("$baseUrl$path"))
            .header("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
            .POST(HttpRequest.BodyPublishers.ofString(encodeForm(params), StandardCharsets.UTF_8))
        if (acceptJson) builder.header("Accept", "application/json")
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
    }

    private fun getPage(path: String, acceptJson: Boolean = false): HttpResponse<String> {
        val builder = HttpRequest.newBuilder(URI.create("$baseUrl$path")).GET()
        if (acceptJson) builder.header("Accept", "application/json")
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
    }

    private fun countWorkbenchAndCoreRows(): Long {
        var total = 0L
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            for (tbl in listOf("web_workbench.shadow_workflow_case", "web_workbench.shadow_stage_audit", "t3.sealed_act", "public.event", "public.ledger_leg")) {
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

    @Test
    fun test01AllFiveClickableStagesEndToEndHeadlessHttpDomAgainstLivePg18() {
        // Home page DOM renders BT-05 scope, zero <script> tags, and all 5+ DISABLED_VERIFIED branches visibly.
        val home = getPage("/")
        assertEquals(200, home.statusCode())
        val homeHtml = home.body()
        assertFalse(homeHtml.contains("<script", ignoreCase = true), "Workbench HTML must contain zero JavaScript")
        assertTrue(homeHtml.contains("DISABLED_VERIFIED"))
        assertTrue(homeHtml.contains("bt02_ocr_image_pdf_intake"))
        assertTrue(homeHtml.contains("fixed_assets_ledger_and_depreciation_20xx_8180"))
        assertTrue(homeHtml.contains("multi_entity_rollup_consolidation"))
        assertTrue(homeHtml.contains("multi_stage_plant_standard_costing_tx03b"))
        assertTrue(homeHtml.contains("employee_wage_payroll_hr03"))
        assertTrue(homeHtml.contains("SIMULATED_ONLY"))
        assertTrue(homeHtml.contains("Staff AI (M4): <strong>OFF</strong>"))

        val sourceCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            2026-11-15,P2P-WB-001,50100,상품매입,V-HANBIT-01,2000000,0,부품 매입 정산,TAX_INVOICE
            2026-11-15,P2P-WB-001,13500,부가세대급금,V-HANBIT-01,200000,0,부품 매입 부가세,TAX_INVOICE
            2026-11-15,P2P-WB-001,25100,외상매입금,V-HANBIT-01,0,2200000,부품 매입 외상,TAX_INVOICE
        """.trimIndent()

        // Stage 1 click: Upload flat CSV Source Doc -> redirects to /cases/{caseId}
        val uploadResp = postForm(
            "/cases/upload",
            mapOf(
                "entity_id" to firm1Entity.value,
                "workflow_code" to Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
                "file_name" to "firm1_p2p_202611.csv",
                "csv_payload" to sourceCsv,
            ),
        )
        assertEquals(303, uploadResp.statusCode())
        val casePath = uploadResp.headers().firstValue("Location").orElseThrow()
        assertTrue(casePath.startsWith("/cases/"))
        val caseHtml1 = getPage(casePath).body()
        assertTrue(caseHtml1.contains("btn-stage2-draft"))
        assertTrue(caseHtml1.contains("SIMULATED_ONLY"))
        assertTrue(caseHtml1.contains("OFF_PRE_R1"))
        assertTrue(caseHtml1.contains("DISABLED_SHADOW_DIFF_ONLY"))

        // Stage 2 click: Generate deterministic Draft (Lane 5A simulated only)
        val draftResp = postForm("$casePath/draft", emptyMap())
        assertEquals(303, draftResp.statusCode())
        val caseHtml2 = getPage(casePath).body()
        assertTrue(caseHtml2.contains("btn-stage3-diff"))
        assertTrue(caseHtml2.contains("P2P-WB-001"))

        // Stage 3 click: Compute Incumbent ERP Diff (introduce a ₩50,000 drift on 50100 so BT-03 surfaces exception!)
        val incumbentCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
            2026-11-15,P2P-WB-001,50100,상품매입,V-HANBIT-01,1950000,0,기존ERP 기표
            2026-11-15,P2P-WB-001,13500,부가세대급금,V-HANBIT-01,200000,0,기존ERP 부가세
            2026-11-15,P2P-WB-001,25100,외상매입금,V-HANBIT-01,0,2150000,기존ERP 외상
        """.trimIndent()
        val diffResp = postForm("$casePath/diff", mapOf("incumbent_csv" to incumbentCsv))
        assertEquals(303, diffResp.statusCode())
        val caseHtml3 = getPage(casePath).body()
        assertTrue(caseHtml3.contains("AMOUNT_DRIFT"))
        assertTrue(caseHtml3.contains("btn-stage4-review"))

        // Stage 4 click: Operator Diff/Exception Review (BT-03) -> commits real signed sample through WriteGate!
        val reviewResp = postForm(
            "$casePath/review",
            mapOf(
                "decision" to "ACCEPT_OS_DRAFT",
                "rationale" to "Confirmed 50,000 KRW incumbent ERP omission on 50100; OS draft accurate",
            ),
        )
        assertEquals(303, reviewResp.statusCode(), "Stage 4 review failed: ${reviewResp.body()}")
        val caseHtml4 = getPage(casePath).body()
        assertTrue(caseHtml4.contains("ACCEPT_OS_DRAFT"))
        assertTrue(caseHtml4.contains("signed-t3-ref"))
        assertTrue(caseHtml4.contains("btn-stage5-sw01"))

        // Stage 5 click: Export zero-PII SW01 bundle under l0_auditor_readonly & run real Sw01OfflineVerifier!
        val sw01Resp = postForm("$casePath/verify-sw01", emptyMap())
        assertEquals(303, sw01Resp.statusCode(), "Stage 5 SW01 verify failed: ${sw01Resp.body()}")
        val caseHtml5 = getPage(casePath).body()
        val sw01ReceiptDb = writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, firm1Entity.value)
            conn.prepareStatement("SELECT sw01_receipt_json::text FROM web_workbench.shadow_workflow_case WHERE entity_id = ? ORDER BY created_at_utc DESC LIMIT 1").use { ps ->
                ps.setString(1, firm1Entity.value)
                ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else "" }
            }
        }
        assertTrue(
            caseHtml5.contains("""data-testid="sw01-verdict">PASS</strong>"""),
            "SW01 offline verifier did not return PASS: $sw01ReceiptDb",
        )
        assertTrue(caseHtml5.contains("link-sw01-receipt"))

        // Receipt HTML & JSON endpoints return real cryptographic PASS receipt.
        val receiptHtml = getPage("$casePath/receipt")
        assertEquals(200, receiptHtml.statusCode())
        assertTrue(receiptHtml.body().contains("""data-testid="receipt-verdict">PASS</strong>"""))

        val receiptJsonResp = getPage("$casePath/receipt", acceptJson = true)
        assertEquals(200, receiptJsonResp.statusCode())
        val receiptJson = CanonicalJson.mapper.readTree(receiptJsonResp.body())
        assertEquals("PASS", receiptJson.path("sw01_verdict").asText())
        assertTrue(receiptJson.path("sw01_manifest_sha256").asText().startsWith("sha256:"))
        assertEquals(
            receiptJson.path("sw01_checks_total").asInt(),
            receiptJson.path("sw01_checks_passed").asInt(),
        )
        assertNotNull(UUID.fromString(receiptJson.path("signed_t3_ref").asText()))
        assertNotNull(UUID.fromString(receiptJson.path("signed_b1_ref").asText()))
        assertEquals(0, modelCallSpy.get(), "Deterministic flat P2P workflow must execute 0 LLM calls")
    }

    @Test
    fun test02DisabledVerifiedHttpEndpointsRefuseFailClosedWithZeroDbRowsAndZeroModelCalls() {
        val beforeRows = countWorkbenchAndCoreRows()
        val beforeModelCalls = modelCallSpy.get()

        val disabledEndpoints = mapOf(
            "/api/disabled/ocr-intake" to "ERR_BT02_OCR_IMAGE_PDF_DISABLED_VERIFIED",
            "/api/disabled/fixed-assets" to "ERR_BT05_FIXED_ASSETS_DISABLED_VERIFIED",
            "/api/disabled/consolidation" to "ERR_BT05_MULTI_ENTITY_CONSOLIDATION_DISABLED_VERIFIED",
            "/api/disabled/tx03b-plant-costing" to "ERR_BT05_TX03B_PLANT_COSTING_DISABLED_VERIFIED",
            "/api/disabled/hr03-payroll" to "ERR_BT05_HR03_PAYROLL_DISABLED_VERIFIED",
            "/api/disabled/staff-ai" to "ERR_M4_STAFF_AI_DISABLED_PRE_CUTOVER",
            "/api/disabled/lane5a-live-autopost" to "ERR_BT01_LANE5A_SIMULATION_ONLY",
            "/api/disabled/daily-double-approval" to "ERR_BT03_DOUBLE_APPROVAL_DISABLED_IN_SHADOW",
        )
        for ((route, expectedErr) in disabledEndpoints) {
            val resp = postForm(route, emptyMap(), acceptJson = true)
            assertEquals(403, resp.statusCode(), "Disabled endpoint $route must return HTTP 403")
            val json = CanonicalJson.mapper.readTree(resp.body())
            assertEquals(expectedErr, json.path("error_code").asText())
        }

        // Uploading a Fixed Asset 20xx CSV via Stage 1 HTTP route must also refuse with 403 and 0 DB rows!
        val fixedAssetCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
            2026-11-20,FA-HTTP-1,20600,기계장치,V-EQ,5000000,0,설비취득
            2026-11-20,FA-HTTP-1,25100,외상매입금,V-EQ,0,5000000,설비취득
        """.trimIndent()
        val faResp = postForm(
            "/cases/upload",
            mapOf(
                "entity_id" to firm1Entity.value,
                "workflow_code" to Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
                "file_name" to "fixed_assets.csv",
                "csv_payload" to fixedAssetCsv,
            ),
            acceptJson = true,
        )
        assertEquals(403, faResp.statusCode())
        assertEquals("ERR_BT05_FIXED_ASSETS_DISABLED_VERIFIED", CanonicalJson.mapper.readTree(faResp.body()).path("error_code").asText())

        assertEquals(beforeRows, countWorkbenchAndCoreRows(), "DISABLED_VERIFIED HTTP refusals must write 0 DB rows")
        assertEquals(beforeModelCalls, modelCallSpy.get(), "DISABLED_VERIFIED HTTP refusals must execute 0 model calls")
    }

    @Test
    fun test03FbSkipUpdateIsolationRoleWallsAndG53WebWorkbenchEvolutionDrill() {
        // FB-Skip-Update: isolated customer screen allowed strictly under cust.<entity_id>.* with 0 forks & 0 UI math.
        val validScreen = IsolatedCustomerScreenSpec(
            namespace = "cust.${firm1Entity.value}.p2p_print_card",
            entityId = firm1Entity,
            screenId = "p2p_print_card",
            coreScreenFork = false,
            containsAccountingMath = false,
        )
        service.registerIsolatedCustomerScreen(validScreen)
        assertEquals(1, service.listIsolatedCustomerScreens().size)

        assertEquals(
            "ERR_FB_SKIP_UPDATE_CORE_FORK_FORBIDDEN",
            assertFailsWith<WebWorkbenchError> {
                IsolatedCustomerScreenSpec("cust.${firm1Entity.value}.forked", firm1Entity, "forked", coreScreenFork = true)
            }.code,
        )
        assertEquals(
            "ERR_FB_SKIP_UPDATE_UI_MATH_FORBIDDEN",
            assertFailsWith<WebWorkbenchError> {
                IsolatedCustomerScreenSpec("cust.${firm1Entity.value}.math", firm1Entity, "math", containsAccountingMath = true)
            }.code,
        )

        // Role walls: l0_pack_reader and l0_auditor_readonly must have ZERO access to web_workbench.*
        readerPool.connection.use { rConn ->
            assertFailsWith<SQLException> {
                rConn.createStatement().use { it.executeQuery("SELECT COUNT(*) FROM web_workbench.shadow_workflow_case") }
            }
        }
        auditorPool.connection.use { aConn ->
            assertFailsWith<SQLException> {
                aConn.createStatement().use { it.executeQuery("SELECT COUNT(*) FROM web_workbench.shadow_workflow_case") }
            }
        }

        // G5-3 12-month synthetic evolution & deterministic projection rebuild drill inside web_workbench.*
        val drillDbName = "os_wb_g53_drill_test"
        val drillCfg = baseCfg.copy(database = drillDbName)
        try {
            DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                conn.autoCommit = true
                conn.createStatement().use { st ->
                    st.execute("DROP DATABASE IF EXISTS $drillDbName WITH (FORCE)")
                    st.execute("CREATE DATABASE $drillDbName")
                }
            }
            DatabasePool.bootstrapSchemaAndRoles(drillCfg, resetSchemas = false)
            val v1Rep = WebWorkbenchDatabaseBootstrap.applyForwardMigrations(drillCfg, targetMaxVersion = 1)
            assertEquals(1, v1Rep.newlyApplied.size)

            var expectedTotal = 0L
            DatabasePool.createPool(drillCfg, drillCfg.writerRole, drillCfg.writerPassword, "wb-g53-writer", maxPoolSize = 2).use { dPool ->
                dPool.connection.use { conn ->
                    conn.autoCommit = false
                    conn.prepareStatement(
                        """
                        INSERT INTO web_workbench.g53_workbench_monthly_summary (
                            summary_id, entity_id, period_ym, cases_reviewed, diff_exceptions_resolved,
                            verified_krw_total, summary_sha256
                        ) VALUES (?,?,?,?,?,?,?)
                        """.trimIndent(),
                    ).use { ps ->
                        for (m in 1..12) {
                            val ym = "2026-%02d".format(m)
                            val krw = 12_000_000L * m.toLong()
                            expectedTotal += krw
                            ps.setObject(1, UUID.randomUUID())
                            ps.setString(2, firm1Entity.value)
                            ps.setString(3, ym)
                            ps.setInt(4, 15 + m)
                            ps.setInt(5, 2)
                            ps.setLong(6, krw)
                            ps.setString(7, CanonicalJson.sha256Tagged("wb|$ym|$krw"))
                            ps.addBatch()
                        }
                        ps.executeBatch()
                    }
                    conn.commit()
                }
            }

            // Forward v1 -> v2 + V003 FORCE RLS evolution without data loss + idempotent replay + deterministic projection rebuild.
            val v2Rep = WebWorkbenchDatabaseBootstrap.applyForwardMigrations(drillCfg)
            assertEquals(2, v2Rep.newlyApplied.size)
            assertEquals("V002__web_workbench_v2_evolution", v2Rep.newlyApplied[0].migrationId)
            assertEquals("V003__web_workbench_force_rls_and_fks", v2Rep.newlyApplied[1].migrationId)
            assertEquals(0, WebWorkbenchDatabaseBootstrap.applyForwardMigrations(drillCfg).newlyApplied.size)

            val proj1 = WebWorkbenchDatabaseBootstrap.executeTestEphemeralProjectionRebuildDrill(drillCfg, firm1Entity)
            val proj2 = WebWorkbenchDatabaseBootstrap.executeTestEphemeralProjectionRebuildDrill(drillCfg, firm1Entity)
            assertEquals(12, proj1.monthsRebuilt)
            assertEquals(expectedTotal, proj1.totalDebitKrw)
            assertEquals(proj1.projectionDigestSha256, proj2.projectionDigestSha256)
            assertTrue(proj1.elapsedMs < 300_000L)
        } finally {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $drillDbName WITH (FORCE)")
                    }
                }
            }
        }
    }

    @Test
    fun test04ForceRlsCrossTenantIsolationIdorStrictStage4GateHttp413AndCompositeFk() {
        // 1. Verify ENABLE + FORCE ROW LEVEL SECURITY on ALL 3 web_workbench.* tables in pg_class.
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.prepareStatement(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'web_workbench' AND c.relkind = 'r' AND c.relname <> 'schema_migrations'
                ORDER BY c.relname
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    val tables = mutableListOf<String>()
                    while (rs.next()) {
                        val name = rs.getString("relname")
                        assertTrue(rs.getBoolean("relrowsecurity"), "web_workbench.$name must have ENABLE RLS")
                        assertTrue(rs.getBoolean("relforcerowsecurity"), "web_workbench.$name must have FORCE RLS")
                        tables.add(name)
                    }
                    assertEquals(
                        listOf("g53_workbench_monthly_summary", "shadow_stage_audit", "shadow_workflow_case"),
                        tables,
                    )
                }
            }
        }

        // 2. Stage 1 + Stage 2 case under FIRM1; verify Stage 4 strictly rejects DRAFT_READY (must reach DIFF_READY first).
        val sampleCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            2026-11-18,P2P-GATE-1,50100,상품매입,V-HANBIT-01,1000000,0,게이트 검증,TAX_INVOICE
            2026-11-18,P2P-GATE-1,25100,외상매입금,V-HANBIT-01,0,1000000,게이트 검증,TAX_INVOICE
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val created = service.stage1UploadSourceDoc(firm1Entity, "gate_test.csv", sampleCsv)
        val drafted = service.stage2GenerateDraft(created.caseId)
        assertEquals(WorkbenchStage.DRAFT_READY, drafted.stage)

        val skipDiffErr = assertFailsWith<WebWorkbenchError> {
            service.stage4SubmitReviewerDecision(
                caseId = drafted.caseId,
                reviewerActor = acctMgrActor,
                decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                rationaleNote = "Attempting to skip Stage 3 diff",
            )
        }
        assertEquals("ERR_WORKBENCH_STAGE_ORDER", skipDiffErr.code)
        assertEquals(409, skipDiffErr.httpStatus)

        // 3. Cross-tenant FORCE RLS + IDOR proof:
        //    - Unset app.current_entity_id returns 0 rows.
        //    - Entity B cannot read/mutate FIRM1 rows directly or via WebWorkbenchService.loadCaseOrThrow.
        val otherEntity = EntityId("FIRM2_TENANT_B")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            // Unset GUC -> 0 rows
            conn.createStatement().use { st ->
                st.executeQuery("SELECT COUNT(*) FROM web_workbench.shadow_workflow_case").use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "Unset app.current_entity_id must see 0 web_workbench cases")
                }
                st.executeQuery("SELECT COUNT(*) FROM web_workbench.shadow_stage_audit").use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "Unset app.current_entity_id must see 0 shadow_stage_audit rows")
                }
            }
            // Entity B context -> 0 rows visible & 0 rows updated on Entity A's case_id
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, otherEntity.value)
            conn.prepareStatement("SELECT COUNT(*) FROM web_workbench.shadow_workflow_case WHERE case_id = ?").use { ps ->
                ps.setObject(1, drafted.caseId)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "Entity B must NOT see Entity A's shadow_workflow_case")
                }
            }
            conn.prepareStatement("UPDATE web_workbench.shadow_workflow_case SET reviewer_note = 'PWNED' WHERE case_id = ?").use { ps ->
                ps.setObject(1, drafted.caseId)
                assertEquals(0, ps.executeUpdate(), "Entity B must NOT mutate Entity A's shadow_workflow_case")
            }
            // Composite parent FK + RLS block cross-tenant/orphan audit insert
            assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO web_workbench.shadow_stage_audit (
                        audit_id, case_ref, entity_id, stage, actor_label, detail_json
                    ) VALUES (?, ?, ?, 'SOURCE_DOC', 'attacker', '{}'::jsonb)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setObject(2, drafted.caseId)
                    ps.setString(3, otherEntity.value)
                    ps.executeUpdate()
                }
            }
            conn.rollback()
        }

        // Cross-tenant IDOR check via second tenant-scoped WebWorkbenchService instance
        val otherService = WebWorkbenchService(
            writerPool = writerPool,
            writeGate = writeGate,
            cpaCfg = cpaCfg,
            scopeConfig = Firm1ShadowScopeConfig(allowedEntityId = otherEntity, allowedFormat = Sw00InputFormat.CSV),
            localScrubberSalt = localSalt,
            sw01ArtifactRoot = sw01Dir,
        )
        val idorErr = assertFailsWith<WebWorkbenchError> { otherService.loadCaseOrThrow(drafted.caseId) }
        assertEquals("ERR_WORKBENCH_CASE_NOT_FOUND", idorErr.code)
        assertEquals(404, idorErr.httpStatus)

        // 4. Composite FK check even within same tenant (orphan case_ref fails SQLSTATE 23503)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, firm1Entity.value)
            val fkErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO web_workbench.shadow_stage_audit (
                        audit_id, case_ref, entity_id, stage, actor_label, detail_json
                    ) VALUES (?, ?, ?, 'SOURCE_DOC', 'test', '{}'::jsonb)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setObject(2, UUID.randomUUID())
                    ps.setString(3, firm1Entity.value)
                    ps.executeUpdate()
                }
            }
            assertEquals("23503", fkErr.sqlState, "Orphan case_ref must trigger FK violation 23503")
            conn.rollback()
        }

        // 5. Bounded HTTP POST body limits -> HTTP 413 on upload and form actions!
        WebWorkbenchServer(
            service = service,
            defaultReviewerActor = acctMgrActor,
            port = 0,
            maxUploadBodyBytes = 512L,
            maxFormBodyBytes = 128L,
        ).use { boundedServer ->
            val bPort = boundedServer.start()
            val bBase = "http://127.0.0.1:$bPort"

            val bigUploadReq = HttpRequest.newBuilder(URI.create("$bBase/cases/upload"))
                .header("Content-Type", "text/csv; charset=utf-8")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("A".repeat(1024), StandardCharsets.UTF_8))
                .build()
            val bigUploadResp = http.send(bigUploadReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
            assertEquals(413, bigUploadResp.statusCode())
            assertEquals(
                "ERR_WORKBENCH_PAYLOAD_TOO_LARGE",
                CanonicalJson.mapper.readTree(bigUploadResp.body()).path("error_code").asText(),
            )

            val bigFormReq = HttpRequest.newBuilder(URI.create("$bBase/cases/${drafted.caseId}/review"))
                .header("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("rationale=" + "X".repeat(300), StandardCharsets.UTF_8))
                .build()
            val bigFormResp = http.send(bigFormReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
            assertEquals(413, bigFormResp.statusCode())
            assertEquals(
                "ERR_WORKBENCH_PAYLOAD_TOO_LARGE",
                CanonicalJson.mapper.readTree(bigFormResp.body()).path("error_code").asText(),
            )
        }
    }
}
