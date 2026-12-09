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
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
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
    private lateinit var sessionRegistry: WorkbenchSessionRegistry
    private lateinit var makerSession: WorkbenchSession
    private lateinit var acctMgrSession: WorkbenchSession
    private lateinit var auditorSession: WorkbenchSession
    private lateinit var acctMgrKeyPair: KeyPair
    private lateinit var server: WebWorkbenchServer
    private lateinit var http: HttpClient
    private lateinit var sw01Dir: Path

    private val testDbName = "os_web_workbench_integ_test"
    private val firm1Entity = EntityId("FIRM1_KR_P2P")
    private val localSalt = "firm1-web-workbench-local-salt-2026"
    private val modelCallSpy = AtomicInteger(0)
    private var baseUrl: String = ""

    private val makerActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:p2p_maker_firm1",
        seatId = "SEAT_P2P_MAKER",
        personTokenId = "pers_p2p_maker_firm1",
        principalKeyId = "pkey_p2p_maker_firm1",
        hw2faVerified = true,
    )

    private val acctMgrActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:acct_mgr_firm1",
        seatId = "SEAT_ACCT_MGR",
        personTokenId = "pers_acct_mgr_firm1",
        principalKeyId = "pkey_acct_mgr_firm1",
        hw2faVerified = true,
    )

    private val auditorActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:sw01_auditor_firm1",
        seatId = "SEAT_SW01_AUDITOR",
        personTokenId = "pers_sw01_auditor_firm1",
        principalKeyId = "pkey_sw01_auditor_firm1",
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
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2025-01"), PeriodId("2025-11")) + (1..12).map { PeriodId("2026-%02d".format(it)) })
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)
        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        WebWorkbenchDatabaseBootstrap.applyForwardMigrations(cfg)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "wb-writer", maxPoolSize = 10)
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
        sessionRegistry = WorkbenchSessionRegistry()
        makerSession = sessionRegistry.issueSession(makerActor, firm1Entity)
        acctMgrSession = sessionRegistry.issueSession(acctMgrActor, firm1Entity)
        auditorSession = sessionRegistry.issueSession(auditorActor, firm1Entity)
        acctMgrKeyPair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        server = WebWorkbenchServer(service, sessionRegistry = sessionRegistry, port = 0)
        server.stepUpRegistry.registerPrincipalPublicKey(acctMgrActor.principalKeyId!!, acctMgrKeyPair.public)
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
        seedTenantForFiscalYear(firm1Entity, 2026)
    }

    private fun seedTenantForFiscalYear(targetEntity: EntityId, fiscalYear: Int) {
        val eid = targetEntity.value
        val periodJan = PeriodId("$fiscalYear-01")
        val periodNov = PeriodId("$fiscalYear-11")
        val leRowId = UUID.randomUUID()
        val leExt = mapOf("biz_reg_no" to "110-81-55001")
        val leAttr = mapOf("company_name_ko" to "(주)퍼스트섀도우")
        val reqPacks = listOf("vendor.onboarding.v1")
        val seatRowId = UUID.randomUUID()
        val makerSeatRowId = UUID.randomUUID()
        val auditorSeatRowId = UUID.randomUUID()
        val seatCompartments = listOf("FINANCE", "GOV")
        val auditorRoleTags = listOf("SW01_AUDITOR")
        val holdRowId = UUID.randomUUID()
        val makerHoldRowId = UUID.randomUUID()
        val auditorHoldRowId = UUID.randomUUID()
        val holdIso = "$fiscalYear-01-01T00:00:00Z"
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
                listOf(periodJanRowId, periodJan.value, "$fiscalYear-01-01", "$fiscalYear-01-31"),
                listOf(periodNovRowId, periodNov.value, "$fiscalYear-11-01", "$fiscalYear-11-30"),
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
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, 'SEAT_P2P_MAKER', ?, 'P2P_MAKER', 'INDIVIDUAL_SEAT', ?, ARRAY[]::TEXT[], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, makerSeatRowId)
                ps.setString(2, eid)
                ps.setArray(3, conn.createArrayOf("text", seatCompartments.toTypedArray()))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, 'SEAT_SW01_AUDITOR', ?, 'SW01_AUDITOR', 'INDIVIDUAL_SEAT', ?, ?, 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, auditorSeatRowId)
                ps.setString(2, eid)
                ps.setArray(3, conn.createArrayOf("text", seatCompartments.toTypedArray()))
                ps.setArray(4, conn.createArrayOf("text", auditorRoleTags.toTypedArray()))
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
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, 'pers_p2p_maker_firm1', 'pkey_p2p_maker_firm1', 'hw_p2p_maker_firm1', 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, 'pers_sw01_auditor_firm1', 'pkey_sw01_auditor_firm1', 'hw_sw01_auditor_firm1', 'ACTIVE', 0)",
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
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, 'hold_p2p_maker', ?, 'SEAT_P2P_MAKER', 'pers_p2p_maker_firm1', 'pkey_p2p_maker_firm1', 'PRIMARY', ?, 0)",
            ).use { ps ->
                ps.setObject(1, makerHoldRowId)
                ps.setString(2, eid)
                ps.setTimestamp(3, Timestamp.from(Instant.parse(holdIso)))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, 'hold_sw01_auditor', ?, 'SEAT_SW01_AUDITOR', 'pers_sw01_auditor_firm1', 'pkey_sw01_auditor_firm1', 'PRIMARY', ?, 0)",
            ).use { ps ->
                ps.setObject(1, auditorHoldRowId)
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
                entityId = targetEntity,
                subjectKind = "CONTACT",
                fullName = "합성회계팀장",
                govIdNumber = "SYNTH-RRN-FIRM1-01",
                piiTokenId = "pii_firm1_contact_$fiscalYear",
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

        // Commit 1:1 T3 governance events + FY opening balance + sealed PII read-access hour bucket via real WriteGate.
        val t0 = Instant.parse("$fiscalYear-01-01T00:00:00Z")
        var step = 10L
        fun commitGov(rt: String, payload: Map<String, Any?>) {
            step += 10L
            writeGate.submit(
                SubmitBundle(
                    entityId = targetEntity,
                    actor = acctMgrActor,
                    packId = "sys.core",
                    moduleId = "CORE",
                    recordType = rt,
                    occurredOn = LocalDate.of(fiscalYear, 1, 1),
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
            "sys.org_seat",
            mapOf(
                "row_id" to makerSeatRowId.toString(),
                "seat_id" to "SEAT_P2P_MAKER",
                "seat_code" to "P2P_MAKER",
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
                "row_id" to makerHoldRowId.toString(),
                "holding_id" to "hold_p2p_maker",
                "seat_id" to "SEAT_P2P_MAKER",
                "person_token_id" to "pers_p2p_maker_firm1",
                "principal_key_id" to "pkey_p2p_maker_firm1",
                "holding_type" to "PRIMARY",
                "effective_from_utc" to holdIso,
                "valid_to_utc" to null,
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        commitGov(
            "sys.org_seat",
            mapOf(
                "row_id" to auditorSeatRowId.toString(),
                "seat_id" to "SEAT_SW01_AUDITOR",
                "seat_code" to "SW01_AUDITOR",
                "seat_kind" to "INDIVIDUAL_SEAT",
                "compartment_ids" to seatCompartments,
                "role_tags" to auditorRoleTags,
                "status" to "ACTIVE",
                "valid_from_seq" to 0L,
                "valid_to_seq" to null,
            ),
        )
        commitGov(
            "sys.org_seat_holding",
            mapOf(
                "row_id" to auditorHoldRowId.toString(),
                "holding_id" to "hold_sw01_auditor",
                "seat_id" to "SEAT_SW01_AUDITOR",
                "person_token_id" to "pers_sw01_auditor_firm1",
                "principal_key_id" to "pkey_sw01_auditor_firm1",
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
            listOf(periodJanRowId, periodJan.value, "$fiscalYear-01-01", "$fiscalYear-01-31"),
            listOf(periodNovRowId, periodNov.value, "$fiscalYear-11-01", "$fiscalYear-11-30"),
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
                entityId = targetEntity,
                actor = acctMgrActor,
                packId = "vendor.onboarding.v1",
                moduleId = "P2P_AP_VOUCHER_SHADOW",
                recordType = "gl.opening_balance_rp06a",
                occurredOn = LocalDate.of(fiscalYear, 1, 1),
                attributedPeriod = periodJan,
                compartmentId = "FINANCE",
                uiLaneLabel = "DIRECT",
                payload = mapOf("opening" to "RP06A_FIRM1_$fiscalYear"),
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

        val readAuditTs = Instant.parse("$fiscalYear-11-02T08:05:00Z")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            PiiVault.recordReadAccess(
                conn = conn,
                entityId = targetEntity,
                actor = acctMgrActor,
                targetKind = "PERSON_PII",
                targetIds = listOf("pii_firm1_contact_$fiscalYear"),
                piiVaultRefs = listOf("pii_firm1_contact_$fiscalYear"),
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
            writeGate.sealReadAccessHour(targetEntity, bucket)
        }
    }

    private fun encodeForm(params: Map<String, String>): String =
        params.entries.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, StandardCharsets.UTF_8)}=${URLEncoder.encode(v, StandardCharsets.UTF_8)}"
        }

    private fun postForm(
        path: String,
        params: Map<String, String>,
        acceptJson: Boolean = false,
        session: WorkbenchSession? = acctMgrSession,
        includeCsrf: Boolean = true,
        origin: String? = baseUrl,
        secFetchSite: String? = "same-origin",
        csrfOverride: String? = null,
    ): HttpResponse<String> {
        val effectiveParams = linkedMapOf<String, String>()
        effectiveParams.putAll(params)
        if (includeCsrf && session != null && "_csrf" !in effectiveParams) {
            effectiveParams["_csrf"] = csrfOverride ?: session.csrfToken
        }
        val builder = HttpRequest.newBuilder(URI.create("$baseUrl$path"))
            .header("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
            .POST(HttpRequest.BodyPublishers.ofString(encodeForm(effectiveParams), StandardCharsets.UTF_8))
        if (session != null) {
            builder.header("Cookie", "${WebWorkbenchServer.SESSION_COOKIE_NAME}=${session.sessionId}")
        }
        if (origin != null) builder.header("Origin", origin)
        if (secFetchSite != null) builder.header("Sec-Fetch-Site", secFetchSite)
        if (acceptJson) builder.header("Accept", "application/json")
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
    }

    private fun getPage(
        path: String,
        acceptJson: Boolean = false,
        session: WorkbenchSession? = acctMgrSession,
    ): HttpResponse<String> {
        val builder = HttpRequest.newBuilder(URI.create("$baseUrl$path")).GET()
        if (session != null) {
            builder.header("Cookie", "${WebWorkbenchServer.SESSION_COOKIE_NAME}=${session.sessionId}")
        }
        if (acceptJson) builder.header("Accept", "application/json")
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
    }

    private fun extractHiddenInputValue(html: String, name: String): String {
        val rx = Regex("""<input\s+type="hidden"\s+name="${Regex.escape(name)}"\s+value="([^"]*)"\s*/>""")
        return rx.find(html)?.groupValues?.get(1)
            ?: error("Missing hidden input '$name' in HTML")
    }

    private fun signStepUpAssertion(
        session: WorkbenchSession,
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind,
        challengeNonce: String,
        challengeExpiresAtUtc: Instant,
    ): String {
        val msg = server.stepUpRegistry.canonicalAssertionMessage(
            session = session,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            challengeNonce = challengeNonce,
            challengeExpiresAtUtc = challengeExpiresAtUtc,
        )
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(acctMgrKeyPair.private)
        sig.update(msg)
        return Base64.getEncoder().encodeToString(sig.sign())
    }

    private fun issueSignedStepUpToken(
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind,
        session: WorkbenchSession = acctMgrSession,
    ): String {
        val challenge = server.stepUpRegistry.issueChallenge(
            session = session,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
        )
        val assertion = signStepUpAssertion(
            session = session,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            challengeNonce = challenge.challengeNonce,
            challengeExpiresAtUtc = challenge.expiresAtUtc,
        )
        return server.stepUpRegistry.issueStepUp(
            session = session,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            challengeNonce = challenge.challengeNonce,
            assertionSignatureBase64 = assertion,
        ).token
    }

    private fun issueConsumedStepUpProof(
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind,
        session: WorkbenchSession = acctMgrSession,
    ): WorkbenchStepUpProof {
        val rawToken = issueSignedStepUpToken(
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            session = session,
        )
        return server.stepUpRegistry.verifyAndConsume(
            rawToken = rawToken,
            session = session,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
        )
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
        assertTrue(homeHtml.contains("name=\"_csrf\""), "HTML POST forms must embed per-session CSRF token")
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

        // Stage 1 click: Upload flat CSV Source Doc as Maker -> redirects to /cases/{caseId}
        val uploadResp = postForm(
            "/cases/upload",
            mapOf(
                "entity_id" to firm1Entity.value,
                "workflow_code" to Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
                "file_name" to "firm1_p2p_202611.csv",
                "csv_payload" to sourceCsv,
            ),
            session = makerSession,
        )
        assertEquals(303, uploadResp.statusCode())
        val casePath = uploadResp.headers().firstValue("Location").orElseThrow()
        assertTrue(casePath.startsWith("/cases/"))
        val caseHtml1 = getPage(casePath, session = makerSession).body()
        assertTrue(caseHtml1.contains("btn-stage2-draft"))
        assertTrue(caseHtml1.contains("SIMULATED_ONLY"))
        assertTrue(caseHtml1.contains("OFF_PRE_R1"))
        assertTrue(caseHtml1.contains("DISABLED_SHADOW_DIFF_ONLY"))

        // Stage 2 click: Generate deterministic Draft (Lane 5A simulated only)
        val draftResp = postForm("$casePath/draft", emptyMap(), session = makerSession)
        assertEquals(303, draftResp.statusCode())
        val caseHtml2 = getPage(casePath, session = makerSession).body()
        assertTrue(caseHtml2.contains("btn-stage3-diff"))
        assertTrue(caseHtml2.contains("P2P-WB-001"))

        // Stage 3 click: Compute Incumbent ERP Diff (introduce a ₩50,000 drift on 50100 so BT-03 surfaces exception!)
        val incumbentCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
            2026-11-15,P2P-WB-001,50100,상품매입,V-HANBIT-01,1950000,0,기존ERP 기표
            2026-11-15,P2P-WB-001,13500,부가세대급금,V-HANBIT-01,200000,0,기존ERP 부가세
            2026-11-15,P2P-WB-001,25100,외상매입금,V-HANBIT-01,0,2150000,기존ERP 외상
        """.trimIndent()
        val diffResp = postForm("$casePath/diff", mapOf("incumbent_csv" to incumbentCsv), session = makerSession)
        assertEquals(303, diffResp.statusCode())
        val caseHtml3 = getPage(casePath, session = acctMgrSession).body()
        assertTrue(caseHtml3.contains("AMOUNT_DRIFT"))
        assertTrue(caseHtml3.contains("btn-stage4-review"))

        // Stage 4a click (0 JS pure HTML): Fresh single-use 2FA challenge + ECDSA P-256 hardware assertion bound to (caseId, diff_sha256, diff_revision, decision)
        val caseUuid = UUID.fromString(casePath.removePrefix("/cases/"))
        val diffShaHtml = extractHiddenInputValue(caseHtml3, "diff_sha256")
        val diffRevHtml = extractHiddenInputValue(caseHtml3, "diff_revision")
        val challengeNonceHtml = extractHiddenInputValue(caseHtml3, "challenge_nonce")
        val challengeExpiresHtml = extractHiddenInputValue(caseHtml3, "challenge_expires_at_utc")
        val stepUpAssertion = signStepUpAssertion(
            session = acctMgrSession,
            caseId = caseUuid,
            diffSha256 = diffShaHtml,
            diffRevision = diffRevHtml.toInt(),
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            challengeNonce = challengeNonceHtml,
            challengeExpiresAtUtc = Instant.parse(challengeExpiresHtml),
        )
        val stepUpResp = postForm(
            "$casePath/step-up",
            mapOf(
                "decision" to "ACCEPT_OS_DRAFT",
                "diff_sha256" to diffShaHtml,
                "diff_revision" to diffRevHtml,
                "challenge_nonce" to challengeNonceHtml,
                "step_up_assertion" to stepUpAssertion,
            ),
            session = acctMgrSession,
        )
        assertEquals(200, stepUpResp.statusCode(), "Stage 4a step-up failed: ${stepUpResp.body()}")
        val stepUpTokenHtml = extractHiddenInputValue(stepUpResp.body(), "step_up_token")

        // Stage 4b click: Reviewer Decision (distinct checker != maker, BT-03) -> commits real signed sample through WriteGate!
        val reviewResp = postForm(
            "$casePath/review",
            mapOf(
                "decision" to "ACCEPT_OS_DRAFT",
                "rationale" to "Confirmed 50,000 KRW incumbent ERP omission on 50100; OS draft accurate",
                "diff_sha256" to diffShaHtml,
                "diff_revision" to diffRevHtml,
                "step_up_token" to stepUpTokenHtml,
            ),
            session = acctMgrSession,
        )
        assertEquals(303, reviewResp.statusCode(), "Stage 4 review failed: ${reviewResp.body()}")
        val caseHtml4 = getPage(casePath, session = auditorSession).body()
        assertTrue(caseHtml4.contains("ACCEPT_OS_DRAFT"))
        assertTrue(caseHtml4.contains("signed-t3-ref"))
        assertTrue(caseHtml4.contains("btn-stage5-sw01"))

        // Stage 5 click: Export zero-PII SW01 bundle under entity-scoped auditor session & run real Sw01OfflineVerifier!
        val sw01Resp = postForm("$casePath/verify-sw01", emptyMap(), session = auditorSession)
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

            // Forward v1 -> v2 + V003 FORCE RLS + V004 monotonic stage + V005 CG4 hardening evolution without data loss + idempotent replay + deterministic projection rebuild.
            val v2Rep = WebWorkbenchDatabaseBootstrap.applyForwardMigrations(drillCfg)
            assertEquals(4, v2Rep.newlyApplied.size)
            assertEquals("V002__web_workbench_v2_evolution", v2Rep.newlyApplied[0].migrationId)
            assertEquals("V003__web_workbench_force_rls_and_fks", v2Rep.newlyApplied[1].migrationId)
            assertEquals("V004__web_workbench_stage_monotonicity", v2Rep.newlyApplied[2].migrationId)
            assertEquals("V005__web_workbench_cg4_hardening", v2Rep.newlyApplied[3].migrationId)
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
        val created = service.stage1UploadSourceDoc(firm1Entity, "gate_test.csv", sampleCsv, makerActor = makerActor)
        val drafted = service.stage2GenerateDraft(created.caseId, actor = makerActor)
        assertEquals(WorkbenchStage.DRAFT_READY, drafted.stage)

        val dummyDiffSha = "sha256:" + "0".repeat(64)
        val skipDiffProof = issueConsumedStepUpProof(
            caseId = drafted.caseId,
            diffSha256 = dummyDiffSha,
            diffRevision = 1,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
        )
        val skipDiffErr = assertFailsWith<WebWorkbenchError> {
            service.stage4SubmitReviewerDecision(
                caseId = drafted.caseId,
                reviewerActor = acctMgrActor,
                decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                rationaleNote = "Attempting to skip Stage 3 diff",
                expectedDiffSha256 = dummyDiffSha,
                expectedDiffRevision = 1,
                stepUpProof = skipDiffProof,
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
            sessionRegistry = sessionRegistry,
            port = 0,
            maxUploadBodyBytes = 512L,
            maxFormBodyBytes = 128L,
        ).use { boundedServer ->
            val bPort = boundedServer.start()
            val bBase = "http://127.0.0.1:$bPort"

            val bigUploadReq = HttpRequest.newBuilder(URI.create("$bBase/cases/upload"))
                .header("Content-Type", "text/csv; charset=utf-8")
                .header("Accept", "application/json")
                .header("Authorization", "Bearer ${acctMgrSession.sessionId}")
                .header("Origin", bBase)
                .header("Sec-Fetch-Site", "same-origin")
                .header(WebWorkbenchServer.CSRF_HEADER_NAME, acctMgrSession.csrfToken)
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
                .header("Authorization", "Bearer ${acctMgrSession.sessionId}")
                .header("Origin", bBase)
                .header("Sec-Fetch-Site", "same-origin")
                .header(WebWorkbenchServer.CSRF_HEADER_NAME, acctMgrSession.csrfToken)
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

    @Test
    fun test05Bl02FlagExceptionIncumbentOverrideZeroStatutoryLegsAndConcurrentReviewRace() {
        val sampleCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            2026-11-19,P2P-BL02-1,50100,상품매입,V-HANBIT-01,1000000,0,부품 매입,TAX_INVOICE
            2026-11-19,P2P-BL02-1,13500,부가세대급금,V-HANBIT-01,100000,0,부품 부가세,TAX_INVOICE
            2026-11-19,P2P-BL02-1,25100,외상매입금,V-HANBIT-01,0,1100000,부품 외상,TAX_INVOICE
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        fun prepareDiffReadyCase(fileTag: String): ShadowWorkflowCaseView {
            val c1 = service.stage1UploadSourceDoc(firm1Entity, "$fileTag.csv", sampleCsv, makerActor = makerActor)
            service.stage2GenerateDraft(c1.caseId, actor = makerActor)
            return service.stage3ComputeIncumbentDiff(c1.caseId, sampleCsv, actor = makerActor)
        }

        // (a) FLAG_EXCEPTION MUST post 0 rows into STATUTORY public.ledger_leg and mark event status EXCEPTION_FLAGGED.
        val flagCase = prepareDiffReadyCase("bl02_flag")
        val flagDiffSha = assertNotNull(flagCase.diffSha256)
        val flagged = service.stage4SubmitReviewerDecision(
            caseId = flagCase.caseId,
            reviewerActor = acctMgrActor,
            decision = ReviewerDecisionKind.FLAG_EXCEPTION,
            rationaleNote = "Flagged discrepancy for accounting manager investigation",
            expectedDiffSha256 = flagDiffSha,
            expectedDiffRevision = flagCase.diffRevision,
            stepUpProof = issueConsumedStepUpProof(flagCase.caseId, flagDiffSha, flagCase.diffRevision, ReviewerDecisionKind.FLAG_EXCEPTION),
        )
        assertNotNull(flagged.signedB1Ref)
        writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT status FROM public.event WHERE entity_id = ? AND event_id = ?").use { ps ->
                ps.setString(1, firm1Entity.value)
                ps.setObject(2, flagged.signedB1Ref)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("EXCEPTION_FLAGGED", rs.getString("status"))
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ? AND event_id = ?").use { ps ->
                ps.setString(1, firm1Entity.value)
                ps.setObject(2, flagged.signedB1Ref)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "BL-02: FLAG_EXCEPTION must post 0 rows to public.ledger_leg")
                }
            }
        }

        // (b) ACCEPT_INCUMBENT_OVERRIDE MUST post 0 rejected OS draft legs into STATUTORY public.ledger_leg.
        val overrideCase = prepareDiffReadyCase("bl02_override")
        val overrideDiffSha = assertNotNull(overrideCase.diffSha256)
        val overridden = service.stage4SubmitReviewerDecision(
            caseId = overrideCase.caseId,
            reviewerActor = acctMgrActor,
            decision = ReviewerDecisionKind.ACCEPT_INCUMBENT_OVERRIDE,
            rationaleNote = "Incumbent ERP journal entry is authoritative; do not post rejected OS draft",
            expectedDiffSha256 = overrideDiffSha,
            expectedDiffRevision = overrideCase.diffRevision,
            stepUpProof = issueConsumedStepUpProof(overrideCase.caseId, overrideDiffSha, overrideCase.diffRevision, ReviewerDecisionKind.ACCEPT_INCUMBENT_OVERRIDE),
        )
        assertNotNull(overridden.signedB1Ref)
        writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT status FROM public.event WHERE entity_id = ? AND event_id = ?").use { ps ->
                ps.setString(1, firm1Entity.value)
                ps.setObject(2, overridden.signedB1Ref)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("INCUMBENT_OVERRIDE_RECORDED", rs.getString("status"))
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ? AND event_id = ?").use { ps ->
                ps.setString(1, firm1Entity.value)
                ps.setObject(2, overridden.signedB1Ref)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "BL-02: ACCEPT_INCUMBENT_OVERRIDE must post 0 rejected OS draft legs")
                }
            }
        }

        // (c) CountDownLatch concurrent double-POST /cases/{id}/review -> strictly ONE 200, ONE 409, ONE B1 event, 3 legs!
        val raceCase = prepareDiffReadyCase("bl02_race")
        val raceDiffSha = assertNotNull(raceCase.diffSha256)
        val raceStepUpTokens = (1..2).map {
            issueSignedStepUpToken(
                caseId = raceCase.caseId,
                diffSha256 = raceDiffSha,
                diffRevision = raceCase.diffRevision,
                decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            )
        }
        val startLatch = CountDownLatch(1)
        val readyLatch = CountDownLatch(2)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val futures = (1..2).map { idx ->
                pool.submit<Int> {
                    readyLatch.countDown()
                    startLatch.await()
                    val resp = postForm(
                        "/cases/${raceCase.caseId}/review",
                        mapOf(
                            "decision" to "ACCEPT_OS_DRAFT",
                            "rationale" to "Concurrent race attempt #$idx",
                            "diff_sha256" to raceDiffSha,
                            "diff_revision" to raceCase.diffRevision.toString(),
                            "step_up_token" to raceStepUpTokens[idx - 1],
                        ),
                        acceptJson = true,
                    )
                    resp.statusCode()
                }
            }
            readyLatch.await()
            startLatch.countDown()
            val statuses = futures.map { it.get() }.sorted()
            assertEquals(listOf(200, 409), statuses, "BL-02: Concurrent /review double-POST must yield exactly [200, 409]")
        } finally {
            pool.shutdownNow()
        }

        writerPool.connection.use { conn ->
            conn.prepareStatement(
                "SELECT event_id FROM public.event WHERE entity_id = ? AND payload_json->>'case_id' = ?",
            ).use { ps ->
                ps.setString(1, firm1Entity.value)
                ps.setString(2, raceCase.caseId.toString())
                ps.executeQuery().use { rs ->
                    val eventIds = mutableListOf<UUID>()
                    while (rs.next()) eventIds.add(rs.getObject(1) as UUID)
                    assertEquals(1, eventIds.size, "BL-02: Concurrent double-POST must commit strictly 1 B1 event")
                    conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ? AND event_id = ?").use { lps ->
                        lps.setString(1, firm1Entity.value)
                        lps.setObject(2, eventIds.single())
                        lps.executeQuery().use { lrs ->
                            lrs.next()
                            assertEquals(3, lrs.getInt(1), "BL-02: Winning ACCEPT_OS_DRAFT must post exactly 3 legs (not 6)")
                        }
                    }
                }
            }
        }
    }

    @Test
    fun test06Bl03UnauthenticatedCrossSiteCsrfAnd2faEnforcement() {
        val sampleCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            2026-11-20,P2P-BL03-1,50100,상품매입,V-HANBIT-01,500000,0,보안 검증,TAX_INVOICE
            2026-11-20,P2P-BL03-1,25100,외상매입금,V-HANBIT-01,0,500000,보안 검증,TAX_INVOICE
        """.trimIndent()
        val seededCase = service.stage1UploadSourceDoc(firm1Entity, "bl03_seed.csv", sampleCsv.toByteArray(StandardCharsets.UTF_8), makerActor = makerActor)
        service.stage2GenerateDraft(seededCase.caseId, actor = makerActor)
        service.stage3ComputeIncumbentDiff(seededCase.caseId, sampleCsv.toByteArray(StandardCharsets.UTF_8), actor = makerActor)

        val beforeRows = countWorkbenchAndCoreRows()

        // (a) Unauthenticated GET / and POST /cases/upload & POST /cases/{id}/review -> HTTP 401 with 0 DB mutations!
        assertEquals(401, getPage("/", session = null).statusCode())
        val unauthUpload = postForm(
            "/cases/upload",
            mapOf("entity_id" to firm1Entity.value, "file_name" to "unauth.csv", "csv_payload" to sampleCsv),
            acceptJson = true,
            session = null,
            includeCsrf = false,
        )
        assertEquals(401, unauthUpload.statusCode())
        val unauthReview = postForm(
            "/cases/${seededCase.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "unauth"),
            acceptJson = true,
            session = null,
            includeCsrf = false,
        )
        assertEquals(401, unauthReview.statusCode())

        // Revoked session -> HTTP 401!
        val revokedSess = sessionRegistry.issueSession(acctMgrActor, firm1Entity)
        sessionRegistry.revoke(revokedSess.sessionId)
        assertEquals(401, getPage("/", session = revokedSess).statusCode())

        // (b) Cross-site Origin & Sec-Fetch-Site -> HTTP 403 with 0 DB mutations!
        val csrfCrossOrigin = postForm(
            "/cases/upload",
            mapOf("entity_id" to firm1Entity.value, "file_name" to "evil.csv", "csv_payload" to sampleCsv),
            acceptJson = true,
            origin = "https://evil.attacker.example",
            secFetchSite = "cross-site",
        )
        assertEquals(403, csrfCrossOrigin.statusCode())
        val csrfReviewCrossOrigin = postForm(
            "/cases/${seededCase.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "csrf"),
            acceptJson = true,
            origin = "https://evil.attacker.example",
            secFetchSite = "cross-site",
        )
        assertEquals(403, csrfReviewCrossOrigin.statusCode())

        // (c) Missing or wrong per-session CSRF token on same-origin -> HTTP 403 with 0 DB mutations!
        val missingCsrfUpload = postForm(
            "/cases/upload",
            mapOf("entity_id" to firm1Entity.value, "file_name" to "nocsrf.csv", "csv_payload" to sampleCsv),
            acceptJson = true,
            includeCsrf = false,
        )
        assertEquals(403, missingCsrfUpload.statusCode())
        assertEquals("ERR_WORKBENCH_CSRF_TOKEN_INVALID", CanonicalJson.mapper.readTree(missingCsrfUpload.body()).path("error_code").asText())

        val wrongCsrfReview = postForm(
            "/cases/${seededCase.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "wrong csrf"),
            acceptJson = true,
            csrfOverride = "00000000000000000000000000000000",
        )
        assertEquals(403, wrongCsrfReview.statusCode())
        assertEquals("ERR_WORKBENCH_CSRF_TOKEN_INVALID", CanonicalJson.mapper.readTree(wrongCsrfReview.body()).path("error_code").asText())

        // (d) Authenticated session lacking hw2faVerified=true -> HTTP 403 on /review with 0 DB mutations!
        val no2faActor = acctMgrActor.copy(hw2faVerified = false)
        val no2faSession = sessionRegistry.issueSession(no2faActor, firm1Entity)
        val no2faReview = postForm(
            "/cases/${seededCase.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "missing 2fa"),
            acceptJson = true,
            session = no2faSession,
        )
        assertEquals(403, no2faReview.statusCode())
        assertEquals("ERR_WORKBENCH_REVIEWER_2FA_REQUIRED", CanonicalJson.mapper.readTree(no2faReview.body()).path("error_code").asText())

        assertEquals(beforeRows, countWorkbenchAndCoreRows(), "BL-03: All unauthenticated/CSRF/no-2FA rejections must write 0 DB rows")
    }

    @Test
    fun test07Mj01Mn01Mn02SchemaMigrationsLockdownPerVoucherBalanceDynamicFiscalYearAndDrillGuard() {
        // MJ-01: l0_core_writer and l0_mod_writer_web_workbench MUST get SQLSTATE 42501 on INSERT/UPDATE/DELETE against web_workbench.schema_migrations!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            for (dml in listOf(
                "INSERT INTO web_workbench.schema_migrations (version, migration_id, description, checksum_sha256, execution_ms) VALUES (99, 'V099__forged', 'forged', 'sha256:0', 0)",
                "UPDATE web_workbench.schema_migrations SET description = 'tampered' WHERE version = 1",
                "DELETE FROM web_workbench.schema_migrations WHERE version = 1",
            )) {
                val sp = conn.setSavepoint()
                val ex = assertFailsWith<SQLException>("l0_core_writer must fail 42501 on: $dml") {
                    conn.createStatement().use { it.executeUpdate(dml) }
                }
                assertEquals("42501", ex.sqlState)
                conn.rollback(sp)
            }
            conn.createStatement().use { it.execute("SET LOCAL ROLE l0_mod_writer_web_workbench") }
            for (dml in listOf(
                "INSERT INTO web_workbench.schema_migrations (version, migration_id, description, checksum_sha256, execution_ms) VALUES (98, 'V098__forged', 'forged', 'sha256:0', 0)",
                "UPDATE web_workbench.schema_migrations SET description = 'tampered' WHERE version = 1",
                "DELETE FROM web_workbench.schema_migrations WHERE version = 1",
            )) {
                val sp = conn.setSavepoint()
                val ex = assertFailsWith<SQLException>("l0_mod_writer_web_workbench must fail 42501 on: $dml") {
                    conn.createStatement().use { it.executeUpdate(dml) }
                }
                assertEquals("42501", ex.sqlState)
                conn.rollback(sp)
            }
            conn.rollback()
        }
        // Admin UPDATE/DELETE also blocked by trg_schema_migrations_immutable (fn_forbid_mutation).
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            assertFailsWith<SQLException>("trg_schema_migrations_immutable must block direct UPDATE on web_workbench.schema_migrations") {
                conn.createStatement().use { it.executeUpdate("UPDATE web_workbench.schema_migrations SET description = 'bad' WHERE version = 1") }
            }
        }

        // MN-01 (a): Multi-voucher unbalanced CSV (overall sum = 0, but individual vouchers imbalanced) MUST fail with ERR_WORKBENCH_UNBALANCED_VOUCHER!
        val multiVoucherImbalancedCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
            2026-11-15,V-BAD-1,50100,상품매입,V-HANBIT-01,1000000,0,차변만 있는 전표1
            2026-11-15,V-BAD-2,25100,외상매입금,V-HANBIT-01,0,1000000,대변만 있는 전표2
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val unbalErr = assertFailsWith<WebWorkbenchError> {
            service.stage1UploadSourceDoc(firm1Entity, "imbalanced_vouchers.csv", multiVoucherImbalancedCsv, makerActor = makerActor)
        }
        assertEquals("ERR_WORKBENCH_UNBALANCED_VOUCHER", unbalErr.code)
        assertEquals(422, unbalErr.httpStatus)

        // MN-01 (b): Multi-period mixed CSV MUST fail with ERR_WORKBENCH_MULTI_PERIOD_UPLOAD!
        val multiPeriodCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
            2026-01-15,V-P1,50100,상품매입,V-HANBIT-01,100000,0,1월 전표
            2026-01-15,V-P1,25100,외상매입금,V-HANBIT-01,0,100000,1월 전표
            2026-11-15,V-P2,50100,상품매입,V-HANBIT-01,200000,0,11월 전표
            2026-11-15,V-P2,25100,외상매입금,V-HANBIT-01,0,200000,11월 전표
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val multiPeriodErr = assertFailsWith<WebWorkbenchError> {
            service.stage1UploadSourceDoc(firm1Entity, "multi_period.csv", multiPeriodCsv, makerActor = makerActor)
        }
        assertEquals("ERR_WORKBENCH_MULTI_PERIOD_UPLOAD", multiPeriodErr.code)
        assertEquals(422, multiPeriodErr.httpStatus)

        // MN-01 (c): Non-2026 (FY 2025) case derives fiscalYear=2025 dynamically in Stage 5 and verifies SW01 9/9 PASS!
        val fy2025Entity = EntityId("FIRM1_KR_FY2025")
        seedTenantForFiscalYear(fy2025Entity, 2025)
        val fy2025Service = WebWorkbenchService(
            writerPool = writerPool,
            writeGate = writeGate,
            cpaCfg = cpaCfg,
            scopeConfig = Firm1ShadowScopeConfig(allowedEntityId = fy2025Entity, allowedFormat = Sw00InputFormat.CSV),
            localScrubberSalt = localSalt,
            sw01ArtifactRoot = sw01Dir,
        )
        val fy2025Csv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            2025-11-15,P2P-FY2025-1,50100,상품매입,V-HANBIT-01,800000,0,2025년 매입,TAX_INVOICE
            2025-11-15,P2P-FY2025-1,25100,외상매입금,V-HANBIT-01,0,800000,2025년 외상,TAX_INVOICE
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val c2025 = fy2025Service.stage1UploadSourceDoc(fy2025Entity, "fy2025.csv", fy2025Csv, makerActor = makerActor)
        fy2025Service.stage2GenerateDraft(c2025.caseId, actor = makerActor)
        val c2025Diff = fy2025Service.stage3ComputeIncumbentDiff(c2025.caseId, fy2025Csv, actor = makerActor)
        val fy2025ReviewerSession = sessionRegistry.issueSession(acctMgrActor, fy2025Entity)
        val fy2025DiffSha = assertNotNull(c2025Diff.diffSha256)
        fy2025Service.stage4SubmitReviewerDecision(
            caseId = c2025.caseId,
            reviewerActor = acctMgrActor,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            rationaleNote = "FY2025 signed",
            expectedDiffSha256 = fy2025DiffSha,
            expectedDiffRevision = c2025Diff.diffRevision,
            stepUpProof = issueConsumedStepUpProof(c2025.caseId, fy2025DiffSha, c2025Diff.diffRevision, ReviewerDecisionKind.ACCEPT_OS_DRAFT, session = fy2025ReviewerSession),
        )
        val (verified2025, sw01Report2025) = fy2025Service.stage5VerifySw01Receipt(c2025.caseId, auditorActor = auditorActor)
        assertEquals("PASS", verified2025.sw01Verdict, "FY2025 SW01 failed: ${sw01Report2025.defects}")
        assertEquals(sw01Report2025.checksTotal, sw01Report2025.checksPassed)
        val manifest2025 = CanonicalJson.mapper.readTree(Path.of(sw01Report2025.bundleDir).resolve("exit_manifest_v1.json").toFile())
        assertEquals(2025, manifest2025.path("fiscal_year").asInt(), "MN-01: Stage 5 must derive fiscal_year=2025 dynamically")

        // MN-02: WebWorkbenchDatabaseBootstrap drill helper rejects non-test DB & nonDestructiveSchemaMode=true!
        assertEquals(
            "ERR_DESTRUCTIVE_RESET_FORBIDDEN",
            assertFailsWith<WebWorkbenchError> {
                WebWorkbenchDatabaseBootstrap.executeTestEphemeralProjectionRebuildDrill(
                    cfg = cfg.copy(database = "os_prod"),
                    entityId = firm1Entity,
                )
            }.code,
        )
        assertEquals(
            "ERR_DESTRUCTIVE_SCHEMA_RESET_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                WebWorkbenchDatabaseBootstrap.executeTestEphemeralProjectionRebuildDrill(
                    cfg = cfg.copy(nonDestructiveSchemaMode = true),
                    entityId = firm1Entity,
                )
            }.code,
        )
    }

    @Test
    fun test08Round2Blocker1Blocker4Major1StageRewindBootOrderAndHeaderSmuggling() {
        val sampleCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            2026-11-21,P2P-R2-1,50100,상품매입,V-HANBIT-01,600000,0,2차 감사 매입,TAX_INVOICE
            2026-11-21,P2P-R2-1,13500,부가세대급금,V-HANBIT-01,60000,0,2차 감사 부가세,TAX_INVOICE
            2026-11-21,P2P-R2-1,25100,외상매입금,V-HANBIT-01,0,660000,2차 감사 외상,TAX_INVOICE
        """.trimIndent()

        // =========================================================================
        // BLOCKER-1: Stage rewind (/diff & /draft after REVIEWER_SIGNED / SW01_VERIFIED) -> HTTP 409 + DB trigger block!
        // =========================================================================
        val c1 = service.stage1UploadSourceDoc(firm1Entity, "r2_bl1.csv", sampleCsv.toByteArray(StandardCharsets.UTF_8), makerActor = makerActor)
        service.stage2GenerateDraft(c1.caseId, actor = makerActor)
        val c1Diff = service.stage3ComputeIncumbentDiff(c1.caseId, sampleCsv.toByteArray(StandardCharsets.UTF_8), actor = makerActor)
        val c1DiffSha = assertNotNull(c1Diff.diffSha256)
        val duplicateStepUpToken = issueSignedStepUpToken(
            caseId = c1.caseId,
            diffSha256 = c1DiffSha,
            diffRevision = c1Diff.diffRevision,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
        )
        val signed = service.stage4SubmitReviewerDecision(
            caseId = c1.caseId,
            reviewerActor = acctMgrActor,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            rationaleNote = "Initial single statutory posting",
            expectedDiffSha256 = c1DiffSha,
            expectedDiffRevision = c1Diff.diffRevision,
            stepUpProof = issueConsumedStepUpProof(c1.caseId, c1DiffSha, c1Diff.diffRevision, ReviewerDecisionKind.ACCEPT_OS_DRAFT),
        )
        assertEquals(WorkbenchStage.REVIEWER_SIGNED, signed.stage)
        val initialB1 = assertNotNull(signed.signedB1Ref)

        // HTTP POST /diff on REVIEWER_SIGNED case MUST fail 409 (no rewind to DIFF_READY)!
        val rewindDiffResp = postForm(
            "/cases/${c1.caseId}/diff",
            mapOf("incumbent_csv" to sampleCsv),
            acceptJson = true,
        )
        assertEquals(409, rewindDiffResp.statusCode(), "BLOCKER-1: POST /diff after REVIEWER_SIGNED must return 409")
        assertEquals("ERR_WORKBENCH_STAGE_ORDER", CanonicalJson.mapper.readTree(rewindDiffResp.body()).path("error_code").asText())

        // Second POST /review MUST also fail 409 and leave strictly 1 B1 event & 3 legs!
        val secondReviewResp = postForm(
            "/cases/${c1.caseId}/review",
            mapOf(
                "decision" to "ACCEPT_OS_DRAFT",
                "rationale" to "Duplicate attempt",
                "diff_sha256" to c1DiffSha,
                "diff_revision" to c1Diff.diffRevision.toString(),
                "step_up_token" to duplicateStepUpToken,
            ),
            acceptJson = true,
        )
        assertEquals(409, secondReviewResp.statusCode())

        // HTTP POST /draft after REVIEWER_SIGNED MUST fail 409!
        val rewindDraftResp1 = postForm("/cases/${c1.caseId}/draft", emptyMap(), acceptJson = true)
        assertEquals(409, rewindDraftResp1.statusCode(), "BLOCKER-1: POST /draft after REVIEWER_SIGNED must return 409")

        // Advance to SW01_VERIFIED, then verify BOTH /draft and /diff return 409!
        val (verified, sw01Report) = service.stage5VerifySw01Receipt(c1.caseId, auditorActor = auditorActor)
        assertEquals(WorkbenchStage.SW01_VERIFIED, verified.stage)
        assertEquals("PASS", sw01Report.verdict)
        assertEquals(409, postForm("/cases/${c1.caseId}/draft", emptyMap(), acceptJson = true).statusCode())
        assertEquals(409, postForm("/cases/${c1.caseId}/diff", mapOf("incumbent_csv" to sampleCsv), acceptJson = true).statusCode())
        assertEquals(WorkbenchStage.SW01_VERIFIED, service.loadCaseOrThrow(c1.caseId).stage)

        // Verify strictly 1 B1 event & 3 statutory ledger legs exist for this case, AND direct DB trigger blocks rewind/overwrite!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, firm1Entity.value)
            conn.prepareStatement("SELECT COUNT(*) FROM public.event WHERE entity_id = ? AND payload_json->>'case_id' = ?").use { ps ->
                ps.setString(1, firm1Entity.value)
                ps.setString(2, c1.caseId.toString())
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(1, rs.getInt(1), "BLOCKER-1: Must have strictly 1 B1 event for case")
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ? AND event_id = ?").use { ps ->
                ps.setString(1, firm1Entity.value)
                ps.setObject(2, initialB1)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(3, rs.getInt(1), "BLOCKER-1: Must have strictly 3 statutory legs (never doubled)")
                }
            }

            val sp1 = conn.setSavepoint()
            val rewindSqlErr = assertFailsWith<SQLException>("V004 trigger must block stage rewind in DB") {
                conn.prepareStatement("UPDATE web_workbench.shadow_workflow_case SET stage = 'DIFF_READY' WHERE case_id = ? AND entity_id = ?").use { ps ->
                    ps.setObject(1, c1.caseId)
                    ps.setString(2, firm1Entity.value)
                    ps.executeUpdate()
                }
            }
            assertTrue(rewindSqlErr.message.orEmpty().contains("ERR_WORKBENCH_STAGE_REWIND_FORBIDDEN"))
            conn.rollback(sp1)

            val sp2 = conn.setSavepoint()
            val clearRefErr = assertFailsWith<SQLException>("V004 trigger must block overwriting signed_b1_ref") {
                conn.prepareStatement("UPDATE web_workbench.shadow_workflow_case SET signed_b1_ref = ? WHERE case_id = ? AND entity_id = ?").use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setObject(2, c1.caseId)
                    ps.setString(3, firm1Entity.value)
                    ps.executeUpdate()
                }
            }
            assertTrue(clearRefErr.message.orEmpty().contains("ERR_WORKBENCH_SIGNED_REF_IMMUTABLE"))
            conn.rollback(sp2)
            conn.rollback()
        }

        // =========================================================================
        // BLOCKER-4: Multi-module boot order (Onboarding -> WebWorkbench AND WebWorkbench -> Onboarding)
        // MUST keep BOTH onboarding.schema_migrations & web_workbench.schema_migrations locked down for all runtime roles!
        // =========================================================================
        fun assertBothMigrationLedgersLockedDown(bootLabel: String) {
            writerPool.connection.use { conn ->
                conn.autoCommit = false
                for (role in listOf<String?>(null, "l0_mod_writer_onboarding", "l0_mod_writer_web_workbench")) {
                    val roleSp = conn.setSavepoint()
                    if (role != null) {
                        conn.createStatement().use { it.execute("SET LOCAL ROLE $role") }
                    }
                    for (schema in listOf("onboarding", "web_workbench")) {
                        for (dml in listOf(
                            "INSERT INTO $schema.schema_migrations (version, migration_id, description, checksum_sha256, execution_ms) VALUES (97, 'V097__forged_$schema', 'forged', 'sha256:0', 0)",
                            "UPDATE $schema.schema_migrations SET description = 'tampered' WHERE version = 1",
                            "DELETE FROM $schema.schema_migrations WHERE version = 1",
                        )) {
                            val sp = conn.setSavepoint()
                            val ex = assertFailsWith<SQLException>("$bootLabel role=${role ?: "l0_core_writer"} must fail 42501 on $dml") {
                                conn.createStatement().use { it.executeUpdate(dml) }
                            }
                            assertEquals("42501", ex.sqlState, "$bootLabel expected 42501 for role=${role ?: "l0_core_writer"} on $schema")
                            conn.rollback(sp)
                        }
                    }
                    conn.rollback(roleSp)
                }
                conn.rollback()
            }
        }

        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        WebWorkbenchDatabaseBootstrap.applyForwardMigrations(cfg)
        assertBothMigrationLedgersLockedDown("onboarding-then-web_workbench")

        WebWorkbenchDatabaseBootstrap.applyForwardMigrations(cfg)
        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        assertBothMigrationLedgersLockedDown("web_workbench-then-onboarding")

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            for (schema in listOf("onboarding", "web_workbench")) {
                conn.prepareStatement(
                    """
                    SELECT c.relrowsecurity, c.relforcerowsecurity
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = ? AND c.relname = 'schema_migrations'
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, schema)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next(), "$schema.schema_migrations missing")
                        assertTrue(rs.getBoolean("relrowsecurity"), "$schema.schema_migrations must have ENABLE RLS")
                        assertTrue(rs.getBoolean("relforcerowsecurity"), "$schema.schema_migrations must have FORCE RLS")
                    }
                }
            }
        }

        // =========================================================================
        // MAJOR-1: Duplicate security headers (Origin/Sec-Fetch-Site/Referer) & headerless Cookie POST -> HTTP 403!
        // =========================================================================
        val beforeRows = countWorkbenchAndCoreRows()
        val formBody = listOf(
            "_csrf=${URLEncoder.encode(acctMgrSession.csrfToken, StandardCharsets.UTF_8)}",
            "entity_id=${URLEncoder.encode(firm1Entity.value, StandardCharsets.UTF_8)}",
            "file_name=smuggle.csv",
            "csv_payload=${URLEncoder.encode(sampleCsv, StandardCharsets.UTF_8)}",
        ).joinToString("&")
        val bodyBytes = formBody.toByteArray(StandardCharsets.UTF_8)

        fun readExactHttpResponse(input: java.io.InputStream): Triple<Int, String, String> {
            val headerBuf = java.io.ByteArrayOutputStream()
            var matchState = 0
            while (true) {
                val b = input.read()
                if (b < 0) break
                headerBuf.write(b)
                matchState = when {
                    matchState == 0 && b == '\r'.code -> 1
                    matchState == 1 && b == '\n'.code -> 2
                    matchState == 2 && b == '\r'.code -> 3
                    matchState == 3 && b == '\n'.code -> 4
                    b == '\r'.code -> 1
                    else -> 0
                }
                if (matchState == 4) break
            }
            assertTrue(matchState == 4, "Expected complete HTTP header terminator CRLFCRLF")
            val headersBlock = headerBuf.toString(StandardCharsets.UTF_8).removeSuffix("\r\n\r\n")
            val statusCode = headersBlock.lineSequence().first().split(" ")[1].toInt()
            val contentLength = assertNotNull(
                headersBlock.lineSequence()
                    .drop(1)
                    .firstOrNull { it.lowercase().startsWith("content-length:") }
                    ?.substringAfter(':')
                    ?.trim()
                    ?.toIntOrNull(),
                "Expected Content-Length header on HTTP response: $headersBlock",
            )
            val buf = ByteArray(contentLength)
            var offset = 0
            while (offset < contentLength) {
                val n = input.read(buf, offset, contentLength - offset)
                assertTrue(n >= 0, "Premature EOF before Content-Length ($offset/$contentLength)")
                offset += n
            }
            assertEquals(-1, input.read(), "Expected clean TCP FIN EOF after Content-Length body (no RST or extra bytes)")
            return Triple(statusCode, headersBlock, buf.toString(StandardCharsets.UTF_8))
        }

        fun sendRawPost(extraHeaders: List<String>): Pair<Int, String> {
            val port = server.boundPort()
            java.net.Socket("127.0.0.1", port).use { sock ->
                sock.soTimeout = 5_000
                val rawReq = buildString {
                    append("POST /cases/upload HTTP/1.1\r\n")
                    append("Host: 127.0.0.1:$port\r\n")
                    append("Accept: application/json\r\n")
                    append("Content-Type: application/x-www-form-urlencoded; charset=utf-8\r\n")
                    append("Content-Length: ${bodyBytes.size}\r\n")
                    append("Connection: close\r\n")
                    for (h in extraHeaders) append("$h\r\n")
                    append("\r\n")
                }
                val headBytes = rawReq.toByteArray(StandardCharsets.UTF_8)
                val fullPacket = ByteArray(headBytes.size + bodyBytes.size)
                System.arraycopy(headBytes, 0, fullPacket, 0, headBytes.size)
                System.arraycopy(bodyBytes, 0, fullPacket, headBytes.size, bodyBytes.size)
                val out = sock.getOutputStream()
                out.write(fullPacket)
                out.flush()
                val (statusCode, _, respBody) = readExactHttpResponse(sock.getInputStream())
                return statusCode to respBody
            }
        }

        // 1. Duplicate Origin headers (valid first + evil second) -> HTTP 403!
        val (dupOriginCode, dupOriginBody) = sendRawPost(
            listOf(
                "Cookie: ${WebWorkbenchServer.SESSION_COOKIE_NAME}=${acctMgrSession.sessionId}",
                "Origin: $baseUrl",
                "Origin: https://evil.attacker.example",
                "Sec-Fetch-Site: same-origin",
            ),
        )
        assertEquals(403, dupOriginCode, "MAJOR-1: Duplicate Origin headers must return 403")
        assertEquals("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", CanonicalJson.mapper.readTree(dupOriginBody).path("error_code").asText())

        // 2. Duplicate Sec-Fetch-Site headers -> HTTP 403!
        val (dupSfsCode, dupSfsBody) = sendRawPost(
            listOf(
                "Cookie: ${WebWorkbenchServer.SESSION_COOKIE_NAME}=${acctMgrSession.sessionId}",
                "Origin: $baseUrl",
                "Sec-Fetch-Site: same-origin",
                "Sec-Fetch-Site: cross-site",
            ),
        )
        assertEquals(403, dupSfsCode, "MAJOR-1: Duplicate Sec-Fetch-Site headers must return 403")
        assertEquals("ERR_WORKBENCH_CSRF_CROSS_SITE", CanonicalJson.mapper.readTree(dupSfsBody).path("error_code").asText())

        // 3. Duplicate Referer headers -> HTTP 403!
        val (dupRefCode, dupRefBody) = sendRawPost(
            listOf(
                "Cookie: ${WebWorkbenchServer.SESSION_COOKIE_NAME}=${acctMgrSession.sessionId}",
                "Referer: $baseUrl/",
                "Referer: https://evil.attacker.example/",
            ),
        )
        assertEquals(403, dupRefCode, "MAJOR-1: Duplicate Referer headers must return 403")
        assertEquals("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", CanonicalJson.mapper.readTree(dupRefBody).path("error_code").asText())

        // 4. Headerless Cookie POST (valid cookie + valid _csrf, ZERO Origin/Referer/Sec-Fetch-Site) -> HTTP 403!
        val (headerlessCode, headerlessBody) = sendRawPost(
            listOf("Cookie: ${WebWorkbenchServer.SESSION_COOKIE_NAME}=${acctMgrSession.sessionId}"),
        )
        assertEquals(403, headerlessCode, "MAJOR-1: Headerless cookie POST must return 403")
        assertEquals("ERR_WORKBENCH_CSRF_ORIGIN_REQUIRED", CanonicalJson.mapper.readTree(headerlessBody).path("error_code").asText())

        // Confirm ZERO DB mutations across all 4 rejected requests!
        assertEquals(beforeRows, countWorkbenchAndCoreRows(), "MAJOR-1: Rejected smuggled/headerless POSTs must commit 0 DB rows")

        // 5. Same-origin Cookie POST with valid Origin + _csrf MUST succeed (HTTP 201)!
        val (validCookieCode, _) = sendRawPost(
            listOf(
                "Cookie: ${WebWorkbenchServer.SESSION_COOKIE_NAME}=${acctMgrSession.sessionId}",
                "Origin: $baseUrl",
            ),
        )
        assertEquals(201, validCookieCode, "MAJOR-1: Valid same-origin Cookie POST must return 201")
    }

    @Test
    fun test09Round3Major1SignedColumnsImmutableAndMinor1CsrfJsonOnly() {
        val sampleCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            2026-11-22,P2P-R3-1,50100,상품매입,V-HANBIT-01,400000,0,3차 감사 매입,TAX_INVOICE
            2026-11-22,P2P-R3-1,13500,부가세대급금,V-HANBIT-01,40000,0,3차 감사 부가세,TAX_INVOICE
            2026-11-22,P2P-R3-1,25100,외상매입금,V-HANBIT-01,0,440000,3차 감사 외상,TAX_INVOICE
        """.trimIndent()

        // =========================================================================
        // MAJOR-1 (R3): Signed shadow_workflow_case columns MUST be immutable via SQL UPDATE under l0_mod_writer_web_workbench,
        // while Stage 5 SW01_VERIFIED update still succeeds!
        // =========================================================================
        val c1 = service.stage1UploadSourceDoc(firm1Entity, "r3_mj1.csv", sampleCsv.toByteArray(StandardCharsets.UTF_8), makerActor = makerActor)
        service.stage2GenerateDraft(c1.caseId, actor = makerActor)
        val c1Diff = service.stage3ComputeIncumbentDiff(c1.caseId, sampleCsv.toByteArray(StandardCharsets.UTF_8), actor = makerActor)
        val c1DiffSha = assertNotNull(c1Diff.diffSha256)
        service.stage4SubmitReviewerDecision(
            caseId = c1.caseId,
            reviewerActor = acctMgrActor,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            rationaleNote = "Signed cleanly",
            expectedDiffSha256 = c1DiffSha,
            expectedDiffRevision = c1Diff.diffRevision,
            stepUpProof = issueConsumedStepUpProof(c1.caseId, c1DiffSha, c1Diff.diffRevision, ReviewerDecisionKind.ACCEPT_OS_DRAFT),
        )
        val (verified, report1) = service.stage5VerifySw01Receipt(c1.caseId, auditorActor = auditorActor)
        assertEquals(WorkbenchStage.SW01_VERIFIED, verified.stage)
        assertEquals("PASS", report1.verdict)

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, firm1Entity.value)
            conn.createStatement().use { it.execute("SET LOCAL ROLE l0_mod_writer_web_workbench") }
            val tamperUpdates = listOf(
                "UPDATE web_workbench.shadow_workflow_case SET reviewer_decision = 'FLAG_EXCEPTION', reviewer_seat_id = 'SEAT_TAMPERED' WHERE case_id = ? AND entity_id = ?",
                "UPDATE web_workbench.shadow_workflow_case SET reviewer_note = 'rewritten' WHERE case_id = ? AND entity_id = ?",
                "UPDATE web_workbench.shadow_workflow_case SET total_debit_krw = 999999, total_credit_krw = 999999 WHERE case_id = ? AND entity_id = ?",
                "UPDATE web_workbench.shadow_workflow_case SET draft_json = '[]'::jsonb WHERE case_id = ? AND entity_id = ?",
                "UPDATE web_workbench.shadow_workflow_case SET diff_exception_count = 99 WHERE case_id = ? AND entity_id = ?",
            )
            for (sql in tamperUpdates) {
                val sp = conn.setSavepoint()
                val ex = assertFailsWith<SQLException>("R3 MAJOR-1 trigger must reject signed column tamper: $sql") {
                    conn.prepareStatement(sql).use { ps ->
                        ps.setObject(1, c1.caseId)
                        ps.setString(2, firm1Entity.value)
                        ps.executeUpdate()
                    }
                }
                assertTrue(
                    ex.message.orEmpty().contains("ERR_WORKBENCH_SIGNED_CASE_IMMUTABLE"),
                    "Expected ERR_WORKBENCH_SIGNED_CASE_IMMUTABLE, got: ${ex.message}",
                )
                conn.rollback(sp)
            }
            conn.rollback()
        }

        // Re-running Stage 5 SW01 verification on SW01_VERIFIED case MUST still succeed cleanly (append-only audit, immutable original receipt)!
        val (reVerified, report2) = service.stage5VerifySw01Receipt(c1.caseId, auditorActor = auditorActor)
        assertEquals(WorkbenchStage.SW01_VERIFIED, reVerified.stage)
        assertEquals("PASS", report2.verdict)

        // =========================================================================
        // MINOR-1 (R3): Cookie-authenticated 403 CSRF refusal WITHOUT Accept: application/json
        // MUST return JSON (never dashboard HTML or csrfToken)!
        // =========================================================================
        val formBody = listOf(
            "entity_id=${URLEncoder.encode(firm1Entity.value, StandardCharsets.UTF_8)}",
            "file_name=csrf_html_probe.csv",
            "csv_payload=${URLEncoder.encode(sampleCsv, StandardCharsets.UTF_8)}",
        ).joinToString("&").toByteArray(StandardCharsets.UTF_8)

        val port = server.boundPort()
        val (statusCode, headersBlock, bodyBlock) = java.net.Socket("127.0.0.1", port).use { sock ->
            sock.soTimeout = 5_000
            val req = buildString {
                append("POST /cases/upload HTTP/1.1\r\n")
                append("Host: 127.0.0.1:$port\r\n")
                append("Accept: text/html,application/xhtml+xml\r\n")
                append("Content-Type: application/x-www-form-urlencoded; charset=utf-8\r\n")
                append("Content-Length: ${formBody.size}\r\n")
                append("Cookie: ${WebWorkbenchServer.SESSION_COOKIE_NAME}=${acctMgrSession.sessionId}\r\n")
                append("Origin: https://evil.attacker.example\r\n")
                append("Sec-Fetch-Site: cross-site\r\n")
                append("Connection: close\r\n\r\n")
            }
            val headBytes = req.toByteArray(StandardCharsets.UTF_8)
            val fullPacket = ByteArray(headBytes.size + formBody.size)
            System.arraycopy(headBytes, 0, fullPacket, 0, headBytes.size)
            System.arraycopy(formBody, 0, fullPacket, headBytes.size, formBody.size)
            sock.getOutputStream().write(fullPacket)
            sock.getOutputStream().flush()
            val input = sock.getInputStream()
            val headerBuf = java.io.ByteArrayOutputStream()
            var matchState = 0
            while (true) {
                val b = input.read()
                if (b < 0) break
                headerBuf.write(b)
                matchState = when {
                    matchState == 0 && b == '\r'.code -> 1
                    matchState == 1 && b == '\n'.code -> 2
                    matchState == 2 && b == '\r'.code -> 3
                    matchState == 3 && b == '\n'.code -> 4
                    b == '\r'.code -> 1
                    else -> 0
                }
                if (matchState == 4) break
            }
            assertTrue(matchState == 4, "Expected complete HTTP header terminator CRLFCRLF")
            val hdrs = headerBuf.toString(StandardCharsets.UTF_8).removeSuffix("\r\n\r\n")
            val code = hdrs.lineSequence().first().split(" ")[1].toInt()
            val contentLen = assertNotNull(
                hdrs.lineSequence()
                    .drop(1)
                    .firstOrNull { it.lowercase().startsWith("content-length:") }
                    ?.substringAfter(':')
                    ?.trim()
                    ?.toIntOrNull(),
                "Expected Content-Length header on HTTP response: $hdrs",
            )
            val buf = ByteArray(contentLen)
            var off = 0
            while (off < contentLen) {
                val n = input.read(buf, off, contentLen - off)
                assertTrue(n >= 0, "Premature EOF before Content-Length ($off/$contentLen)")
                off += n
            }
            assertEquals(-1, input.read(), "Expected clean TCP FIN EOF after Content-Length body (no RST or extra bytes)")
            Triple(code, hdrs, buf.toString(StandardCharsets.UTF_8))
        }
        assertEquals(403, statusCode, "R3 MINOR-1: Cross-origin cookie POST must return 403")
        assertTrue(
            headersBlock.lowercase().contains("content-type: application/json"),
            "R3 MINOR-1: 403 CSRF refusal must return application/json, got headers: $headersBlock",
        )
        assertFalse(bodyBlock.lowercase().contains("<html"), "R3 MINOR-1: 403 CSRF refusal must never render HTML")
        assertFalse(bodyBlock.contains(acctMgrSession.csrfToken), "R3 MINOR-1: 403 CSRF refusal must never echo csrfToken")
        assertTrue(
            CanonicalJson.mapper.readTree(bodyBlock).path("error_code").asText().startsWith("ERR_WORKBENCH_CSRF_"),
            "R3 MINOR-1: Expected ERR_WORKBENCH_CSRF_* JSON body, got: $bodyBlock",
        )
    }
}
