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
import java.net.Socket
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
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
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * CG4 adversarial regression test suite for `:web-workbench` against live PostgreSQL 18.7.
 * Proves fail-closed closure of all 7 verified Blockers (CG4-WB-B01..B07), 3 verified Majors, and 2 verified Minors.
 */
class Cg4WebWorkbenchHardeningTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var service: WebWorkbenchService
    private lateinit var sessionRegistry: WorkbenchSessionRegistry
    private lateinit var stepUpRegistry: WorkbenchStepUpRegistry
    private lateinit var server: WebWorkbenchServer
    private lateinit var http: HttpClient
    private lateinit var sw01Dir: Path
    private var baseUrl: String = ""

    private val testClock = AtomicReference(Instant.parse("2026-11-25T09:00:00Z"))
    private val testDbName = "os_wb_cg4_hardening_test"
    private val entityA = EntityId("FIRM1_CG4_WB")
    private val entityB = EntityId("FIRM2_CG4_OTHER")
    private val localSalt = "cg4-web-workbench-hardening-salt-2026"

    private val makerActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:maker_cg4",
        seatId = "SEAT_MAKER_CG4",
        personTokenId = "pers_maker_cg4",
        principalKeyId = "pkey_maker_cg4",
        hw2faVerified = true,
    )
    private val reviewerActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:reviewer_cg4",
        seatId = "SEAT_REVIEWER_CG4",
        personTokenId = "pers_reviewer_cg4",
        principalKeyId = "pkey_reviewer_cg4",
        hw2faVerified = true,
    )
    private val auditorActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:sw01_auditor_cg4",
        seatId = "SEAT_SW01_AUDITOR_CG4",
        personTokenId = "pers_auditor_cg4",
        principalKeyId = "pkey_auditor_cg4",
        hw2faVerified = true,
    )
    // Partial collision actors for B01: same person, same principal key, same seat (deputy)
    private val samePersonOtherSeatActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:maker_dual_seat",
        seatId = "SEAT_DUAL_CG4",
        personTokenId = "pers_maker_cg4",
        principalKeyId = "pkey_dual_alt_cg4",
        hw2faVerified = true,
    )
    private val sameKeyOtherPersonActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:shared_key_user",
        seatId = "SEAT_SHARED_KEY_CG4",
        personTokenId = "pers_shared_key_cg4",
        principalKeyId = "pkey_maker_cg4",
        hw2faVerified = true,
    )
    private val sameSeatDeputyActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:maker_deputy",
        seatId = "SEAT_MAKER_CG4",
        personTokenId = "pers_deputy_cg4",
        principalKeyId = "pkey_deputy_cg4",
        hw2faVerified = true,
    )
    private val otherEntityAuditorActor = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:other_entity_auditor",
        seatId = "SEAT_AUDITOR_OTHER",
        personTokenId = "pers_auditor_other",
        principalKeyId = "pkey_auditor_other",
        hw2faVerified = true,
    )

    private lateinit var makerSession: WorkbenchSession
    private lateinit var reviewerSession: WorkbenchSession
    private lateinit var auditorSession: WorkbenchSession

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cfg = baseCfg.copy(database = testDbName)
        cpaCfg = CpaAuditorPgConfig(base = cfg)
        sw01Dir = Files.createTempDirectory("os-wb-cg4-sw01-")

        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $testDbName WITH (FORCE)")
                st.execute("CREATE DATABASE $testDbName")
            }
        }

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-01"), PeriodId("2026-11")))
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)
        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        WebWorkbenchDatabaseBootstrap.applyForwardMigrations(cfg)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "wb-cg4-writer", maxPoolSize = 10)
        writeGate = WriteGate(writerPool)

        seedEntityA()
        seedEntityBAuditorOnly()

        service = WebWorkbenchService(
            writerPool = writerPool,
            writeGate = writeGate,
            cpaCfg = cpaCfg,
            scopeConfig = Firm1ShadowScopeConfig(allowedEntityId = entityA, allowedFormat = Sw00InputFormat.CSV),
            localScrubberSalt = localSalt,
            sw01ArtifactRoot = sw01Dir,
        )
        sessionRegistry = WorkbenchSessionRegistry(clock = { testClock.get() })
        stepUpRegistry = WorkbenchStepUpRegistry(clock = { testClock.get() }, defaultTtlSeconds = 120L)
        makerSession = sessionRegistry.issueSession(makerActor, entityA)
        reviewerSession = sessionRegistry.issueSession(reviewerActor, entityA)
        auditorSession = sessionRegistry.issueSession(auditorActor, entityA)

        server = WebWorkbenchServer(
            service = service,
            sessionRegistry = sessionRegistry,
            port = 0,
            stepUpRegistry = stepUpRegistry,
        )
        val port = server.start()
        baseUrl = "http://127.0.0.1:$port"
        http = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(java.time.Duration.ofSeconds(5))
            .build()
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::server.isInitialized) server.close()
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

    private data class SeatSeed(
        val seatId: String,
        val seatCode: String,
        val roleTags: List<String>,
        val holdingId: String,
        val personTokenId: String,
        val principalKeyId: String,
        val hwKeyId: String,
        val holdingType: String = "PRIMARY",
        val createSeat: Boolean = true,
        val createCred: Boolean = true,
    )

    private fun seedEntityA() {
        val eid = entityA.value
        val holdIso = "2026-01-01T00:00:00Z"
        val leRowId = UUID.randomUUID()
        val cpRowId = UUID.randomUUID()
        val itemRowId = UUID.randomUUID()
        val periodJanRowId = UUID.randomUUID()
        val periodNovRowId = UUID.randomUUID()
        val seatCompartments = listOf("FINANCE", "GOV")
        val leExt = mapOf("biz_reg_no" to "110-81-66001")
        val leAttr = mapOf("company_name_ko" to "(주)하드닝테스트")
        val cpExt = mapOf("biz_reg_no" to "220-81-66002")
        val cpAttr = mapOf("is_related_party" to false, "relationship_kind" to "UNRELATED")
        val itemAttr = mapOf("inventory_account" to "14600", "cogs_account" to "50100", "valuation_method" to "MOVING_AVG")
        val reqPacks = listOf("vendor.onboarding.v1")

        val seats = listOf(
            SeatSeed("SEAT_MAKER_CG4", "MAKER_CG4", emptyList(), "hold_maker_cg4", "pers_maker_cg4", "pkey_maker_cg4", "hw_maker_cg4"),
            SeatSeed("SEAT_REVIEWER_CG4", "REVIEWER_CG4", emptyList(), "hold_reviewer_cg4", "pers_reviewer_cg4", "pkey_reviewer_cg4", "hw_reviewer_cg4"),
            SeatSeed("SEAT_SW01_AUDITOR_CG4", "SW01_AUDITOR_CG4", listOf("SW01_AUDITOR"), "hold_auditor_cg4", "pers_auditor_cg4", "pkey_auditor_cg4", "hw_auditor_cg4"),
            SeatSeed("SEAT_DUAL_CG4", "DUAL_CG4", emptyList(), "hold_dual_cg4", "pers_maker_cg4", "pkey_dual_alt_cg4", "hw_dual_alt_cg4"),
            SeatSeed("SEAT_SHARED_KEY_CG4", "SHARED_KEY_CG4", emptyList(), "hold_shared_key_cg4", "pers_shared_key_cg4", "pkey_maker_cg4", "hw_shared_key_cg4"),
            SeatSeed("SEAT_MAKER_CG4", "MAKER_CG4", emptyList(), "hold_deputy_cg4", "pers_deputy_cg4", "pkey_deputy_cg4", "hw_deputy_cg4", holdingType = "ACTING_DEPUTY", createSeat = false),
        )
        val seatRowIds = seats.associate { it.holdingId to UUID.randomUUID() }
        val holdRowIds = seats.associate { it.holdingId to UUID.randomUUID() }

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING").use { ps ->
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
            for (s in seats) {
                if (s.createSeat) {
                    conn.prepareStatement(
                        "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, ?, ?, ?, 'INDIVIDUAL_SEAT', ?, ?, 'ACTIVE', 0)",
                    ).use { ps ->
                        ps.setObject(1, seatRowIds.getValue(s.holdingId))
                        ps.setString(2, s.seatId)
                        ps.setString(3, eid)
                        ps.setString(4, s.seatCode)
                        ps.setArray(5, conn.createArrayOf("text", seatCompartments.toTypedArray()))
                        ps.setArray(6, conn.createArrayOf("text", s.roleTags.toTypedArray()))
                        ps.executeUpdate()
                    }
                }
                if (s.createCred) {
                    conn.prepareStatement(
                        "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, ?, 'ACTIVE', 0)",
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, eid)
                        ps.setString(3, s.personTokenId)
                        ps.setString(4, s.principalKeyId)
                        ps.setString(5, s.hwKeyId)
                        ps.executeUpdate()
                    }
                }
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
                ).use { ps ->
                    ps.setObject(1, holdRowIds.getValue(s.holdingId))
                    ps.setString(2, s.holdingId)
                    ps.setString(3, eid)
                    ps.setString(4, s.seatId)
                    ps.setString(5, s.personTokenId)
                    ps.setString(6, s.principalKeyId)
                    ps.setString(7, s.holdingType)
                    ps.setTimestamp(8, Timestamp.from(Instant.parse(holdIso)))
                    ps.executeUpdate()
                }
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
                "INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (?, 'SKU_CG4_01', ?, 'SKU-CG4-01', 'EA', 0, ?::jsonb, 0)",
            ).use { ps ->
                ps.setObject(1, itemRowId)
                ps.setString(2, eid)
                ps.setString(3, CanonicalJson.serialize(itemAttr))
                ps.executeUpdate()
            }
            PiiVault.upsertPersonPii(
                conn = conn,
                entityId = entityA,
                subjectKind = "CONTACT",
                fullName = "합성감사대상",
                govIdNumber = "SYNTH-RRN-CG4-01",
                piiTokenId = "pii_cg4_contact",
            )
            conn.prepareStatement(
                """
                INSERT INTO entitlement_module (
                    row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                    activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq
                ) VALUES (?, ?, 'P2P_AP_VOUCHER_SHADOW', 'vendor.onboarding.v1', 'SBS_ERP_GL', 'SEAT_REVIEWER_CG4',
                          'LIVE', 'INTERNAL_STATE', 'RUNG_2_DRAFT', 'ORACLE_ELIGIBLE', TRUE, 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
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
                    entityId = entityA,
                    actor = reviewerActor,
                    packId = "sys.core",
                    moduleId = "CORE",
                    recordType = rt,
                    occurredOn = LocalDate.of(2026, 1, 1),
                    attributedPeriod = PeriodId("2026-01"),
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
        for (s in seats) {
            if (s.createSeat) {
                commitGov(
                    "sys.org_seat",
                    mapOf(
                        "row_id" to seatRowIds.getValue(s.holdingId).toString(),
                        "seat_id" to s.seatId,
                        "seat_code" to s.seatCode,
                        "seat_kind" to "INDIVIDUAL_SEAT",
                        "compartment_ids" to seatCompartments,
                        "role_tags" to s.roleTags,
                        "status" to "ACTIVE",
                        "valid_from_seq" to 0L,
                        "valid_to_seq" to null,
                    ),
                )
            }
            commitGov(
                "sys.org_seat_holding",
                mapOf(
                    "row_id" to holdRowIds.getValue(s.holdingId).toString(),
                    "holding_id" to s.holdingId,
                    "seat_id" to s.seatId,
                    "person_token_id" to s.personTokenId,
                    "principal_key_id" to s.principalKeyId,
                    "holding_type" to s.holdingType,
                    "effective_from_utc" to holdIso,
                    "valid_to_utc" to null,
                    "valid_from_seq" to 0L,
                    "valid_to_seq" to null,
                ),
            )
        }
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
                "item_id" to "SKU_CG4_01",
                "sku_code" to "SKU-CG4-01",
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
        writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = reviewerActor,
                packId = "vendor.onboarding.v1",
                moduleId = "P2P_AP_VOUCHER_SHADOW",
                recordType = "gl.opening_balance_rp06a",
                occurredOn = LocalDate.of(2026, 1, 1),
                attributedPeriod = PeriodId("2026-01"),
                compartmentId = "FINANCE",
                uiLaneLabel = "DIRECT",
                payload = mapOf("opening" to "RP06A_CG4_2026"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "10300", amount = MinorAmount(20_000_000L, "KRW", 0), isCashLeg = true),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "31100", amount = MinorAmount(-20_000_000L, "KRW", 0)),
                ),
                nowUtc = t0.plusSeconds(step),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            PiiVault.recordReadAccess(
                conn = conn,
                entityId = entityA,
                actor = reviewerActor,
                targetKind = "PERSON_PII",
                targetIds = listOf("pii_cg4_contact"),
                piiVaultRefs = listOf("pii_cg4_contact"),
                accessAction = "VIEW",
                reasonCode = "CG4_BASELINE_AUDIT",
                nowUtc = Instant.parse("2026-11-02T08:05:00Z"),
            )
            conn.commit()
        }
        val buckets = writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement("SELECT DISTINCT sealed_hour_bucket FROM pii_vault.read_access_log WHERE entity_id = ?").use { ps ->
                ps.setString(1, eid)
                ps.executeQuery().use { rs ->
                    val out = mutableListOf<String>()
                    while (rs.next()) out.add(rs.getString(1))
                    out
                }
            }
        }
        for (b in buckets) writeGate.sealReadAccessHour(entityA, b)
    }

    private fun seedEntityBAuditorOnly() {
        val eid = entityB.value
        val holdIso = "2026-01-01T00:00:00Z"
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING").use { ps ->
                ps.setString(1, eid)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, 'SEAT_AUDITOR_OTHER', ?, 'AUDITOR_OTHER', 'INDIVIDUAL_SEAT', ARRAY['FINANCE','GOV']::TEXT[], ARRAY['SW01_AUDITOR']::TEXT[], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, 'pers_auditor_other', 'pkey_auditor_other', 'hw_auditor_other', 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, 'hold_auditor_other', ?, 'SEAT_AUDITOR_OTHER', 'pers_auditor_other', 'pkey_auditor_other', 'PRIMARY', ?, 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, eid)
                ps.setTimestamp(3, Timestamp.from(Instant.parse(holdIso)))
                ps.executeUpdate()
            }
            conn.commit()
        }
    }

    private fun sampleCsv(voucherNo: String = "P2P-CG4-1", date: String = "2026-11-15", amount: Long = 1_000_000L): ByteArray = """
        회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
        $date,$voucherNo,50100,상품매입,V-HANBIT-01,$amount,0,부품 매입 정산,TAX_INVOICE
        $date,$voucherNo,25100,외상매입금,V-HANBIT-01,0,$amount,부품 매입 외상,TAX_INVOICE
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    private fun prepareDiffReadyCase(voucherNo: String = "P2P-CG4-${UUID.randomUUID().toString().take(6)}"): ShadowWorkflowCaseView {
        val csv = sampleCsv(voucherNo = voucherNo)
        val c1 = service.stage1UploadSourceDoc(entityA, "$voucherNo.csv", csv, makerActor = makerActor)
        service.stage2GenerateDraft(c1.caseId)
        return service.stage3ComputeIncumbentDiff(c1.caseId, csv)
    }

    private fun countCoreRowsForCase(caseId: UUID): Triple<Int, Int, Int> {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val evCount = conn.prepareStatement("SELECT COUNT(*) FROM public.event WHERE entity_id = ? AND payload_json->>'case_id' = ?").use { ps ->
                ps.setString(1, entityA.value)
                ps.setString(2, caseId.toString())
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            val legCount = conn.prepareStatement(
                "SELECT COUNT(*) FROM public.ledger_leg l JOIN public.event e ON e.entity_id = l.entity_id AND e.attributed_period = l.attributed_period AND e.event_id = l.event_id WHERE e.entity_id = ? AND e.payload_json->>'case_id' = ?",
            ).use { ps ->
                ps.setString(1, entityA.value)
                ps.setString(2, caseId.toString())
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            val totalT3 = conn.prepareStatement("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ?").use { ps ->
                ps.setString(1, entityA.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            return Triple(evCount, legCount, totalT3)
        }
    }

    private fun postForm(
        path: String,
        params: Map<String, String>,
        session: WorkbenchSession?,
        acceptJson: Boolean = true,
        targetBaseUrl: String = baseUrl,
    ): HttpResponse<String> {
        val effective = linkedMapOf<String, String>()
        effective.putAll(params)
        if (session != null && "_csrf" !in effective) {
            effective["_csrf"] = session.csrfToken
        }
        val body = effective.entries.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, StandardCharsets.UTF_8)}=${URLEncoder.encode(v, StandardCharsets.UTF_8)}"
        }
        val builder = HttpRequest.newBuilder(URI.create("$targetBaseUrl$path"))
            .header("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
            .header("Origin", targetBaseUrl)
            .header("Sec-Fetch-Site", "same-origin")
            .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
        if (session != null) {
            builder.header("Cookie", "${WebWorkbenchServer.SESSION_COOKIE_NAME}=${session.sessionId}")
        }
        if (acceptJson) builder.header("Accept", "application/json")
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
    }

    private fun getPage(path: String, session: WorkbenchSession?, acceptJson: Boolean = false, targetBaseUrl: String = baseUrl): HttpResponse<String> {
        val builder = HttpRequest.newBuilder(URI.create("$targetBaseUrl$path"))
            .timeout(java.time.Duration.ofSeconds(10))
            .GET()
        if (session != null) {
            builder.header("Cookie", "${WebWorkbenchServer.SESSION_COOKIE_NAME}=${session.sessionId}")
        }
        if (acceptJson) builder.header("Accept", "application/json")
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
    }

    private fun consumeStepUp(
        session: WorkbenchSession,
        caseView: ShadowWorkflowCaseView,
        decision: ReviewerDecisionKind = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
    ): WorkbenchStepUpProof {
        val diffSha = assertNotNull(caseView.diffSha256)
        val ch = stepUpRegistry.issueStepUp(session, caseView.caseId, diffSha, caseView.diffRevision, decision)
        return stepUpRegistry.verifyAndConsume(ch.token, session, caseView.caseId, diffSha, caseView.diffRevision, decision)
    }

    @Test
    fun testCg4WbB01MakerCheckerViolationAcrossPersonKeyAndSeatWithZeroCoreCommits() {
        val c = prepareDiffReadyCase("B01-SOD-1")
        assertEquals(makerActor.personTokenId, c.makerPersonTokenId)
        assertEquals(makerActor.principalKeyId, c.makerPrincipalKeyId)
        assertEquals(makerActor.seatId, c.makerSeatId)
        val diffSha = assertNotNull(c.diffSha256)
        val (_, _, t3Before) = countCoreRowsForCase(c.caseId)

        // 1. Same maker via HTTP POST /step-up -> 403 ERR_WORKBENCH_MAKER_CHECKER_VIOLATION
        val stepUpSelf = postForm(
            "/cases/${c.caseId}/step-up",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha, "diff_revision" to c.diffRevision.toString()),
            session = makerSession,
        )
        assertEquals(403, stepUpSelf.statusCode())
        assertEquals("ERR_WORKBENCH_MAKER_CHECKER_VIOLATION", CanonicalJson.mapper.readTree(stepUpSelf.body()).path("error_code").asText())

        // 2. Direct service call with same maker AND all 3 partial-collision actors (same person, same key, same seat) -> 403 + 0 B1/T3 commits!
        val collidingReviewers = listOf(
            "exact_same_human" to makerActor,
            "same_person_different_seat" to samePersonOtherSeatActor,
            "same_principal_key_different_person" to sameKeyOtherPersonActor,
            "same_seat_deputy" to sameSeatDeputyActor,
        )
        for ((label, actor) in collidingReviewers) {
            val s = sessionRegistry.issueSession(actor, entityA)
            val proof = consumeStepUp(s, c, ReviewerDecisionKind.ACCEPT_OS_DRAFT)
            val err = assertFailsWith<WebWorkbenchError>("Expected maker!=checker rejection for $label") {
                service.stage4SubmitReviewerDecision(
                    caseId = c.caseId,
                    reviewerActor = actor,
                    decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                    rationaleNote = "Self-sign attempt $label",
                    expectedDiffSha256 = diffSha,
                    expectedDiffRevision = c.diffRevision,
                    stepUpProof = proof,
                )
            }
            assertEquals("ERR_WORKBENCH_MAKER_CHECKER_VIOLATION", err.code, "Wrong code for $label")
            assertEquals(403, err.httpStatus, "Wrong status for $label")
        }

        val (evAfterReject, legsAfterReject, t3AfterReject) = countCoreRowsForCase(c.caseId)
        assertEquals(0, evAfterReject, "B01: Maker-checker rejections must commit 0 B1 events")
        assertEquals(0, legsAfterReject, "B01: Maker-checker rejections must commit 0 ledger legs")
        assertEquals(t3Before, t3AfterReject, "B01: Maker-checker rejections must commit 0 T3 sealed acts")

        // 3. Direct SQL attempt to rewrite maker_person_token_id before signing must be blocked by V005 trigger!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)
            val ex = assertFailsWith<SQLException> {
                conn.prepareStatement("UPDATE web_workbench.shadow_workflow_case SET maker_person_token_id = 'pers_forged' WHERE case_id = ? AND entity_id = ?").use { ps ->
                    ps.setObject(1, c.caseId)
                    ps.setString(2, entityA.value)
                    ps.executeUpdate()
                }
            }
            assertTrue(ex.message.orEmpty().contains("ERR_WORKBENCH_IMMUTABLE_CASE_IDENTITY"), "Unexpected error: ${ex.message}")
            conn.rollback()
        }

        // 4. Distinct reviewer (distinct personTokenId, principalKeyId, AND seatId) succeeds cleanly!
        val validProof = consumeStepUp(reviewerSession, c, ReviewerDecisionKind.ACCEPT_OS_DRAFT)
        val signed = service.stage4SubmitReviewerDecision(
            caseId = c.caseId,
            reviewerActor = reviewerActor,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            rationaleNote = "Distinct reviewer verified and signed",
            expectedDiffSha256 = diffSha,
            expectedDiffRevision = c.diffRevision,
            stepUpProof = validProof,
        )
        assertEquals(WorkbenchStage.REVIEWER_SIGNED, signed.stage)
        assertEquals(reviewerActor.personTokenId, signed.reviewerPersonTokenId)
        assertEquals(reviewerActor.principalKeyId, signed.reviewerPrincipalKeyId)
        assertEquals(reviewerActor.seatId, signed.reviewerSeatId)
    }

    @Test
    fun testCg4WbB02FreshSingleUseStepUpTokenBindingExpiryReplayAndHardwareSignature() {
        val c1 = prepareDiffReadyCase("B02-STEP-1")
        val c2 = prepareDiffReadyCase("B02-STEP-2")
        val diffSha1 = assertNotNull(c1.diffSha256)
        val diffSha2 = assertNotNull(c2.diffSha256)

        // 1. Static hw2faVerified=true session WITHOUT step_up_token -> 403 ERR_WORKBENCH_STEPUP_2FA_REQUIRED!
        val noTokenResp = postForm(
            "/cases/${c1.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "static session reuse", "diff_sha256" to diffSha1, "diff_revision" to "1"),
            session = reviewerSession,
        )
        assertEquals(403, noTokenResp.statusCode())
        assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(noTokenResp.body()).path("error_code").asText())

        // 2. Pure-HTML (0 JS) step-up endpoint renders hidden step_up_token without any <script> tags.
        val htmlStepUp = postForm(
            "/cases/${c1.caseId}/step-up",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha1, "diff_revision" to "1"),
            session = reviewerSession,
            acceptJson = false,
        )
        assertEquals(200, htmlStepUp.statusCode())
        assertFalse(htmlStepUp.body().contains("<script", ignoreCase = true))
        val tokenRx = Regex("""<input\s+type="hidden"\s+name="step_up_token"\s+value="([^"]+)"\s*/>""")
        val htmlToken = assertNotNull(tokenRx.find(htmlStepUp.body())?.groupValues?.get(1), "HTML step-up response must render step_up_token")

        // 3. Mismatched decision, mismatched caseId, tampered MAC, and wrong session all fail 403 ERR_WORKBENCH_STEPUP_2FA_REQUIRED!
        val wrongDecision = postForm(
            "/cases/${c1.caseId}/review",
            mapOf("decision" to "FLAG_EXCEPTION", "rationale" to "swap", "diff_sha256" to diffSha1, "diff_revision" to "1", "step_up_token" to htmlToken),
            session = reviewerSession,
        )
        assertEquals(403, wrongDecision.statusCode())
        assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(wrongDecision.body()).path("error_code").asText())

        val wrongCase = postForm(
            "/cases/${c2.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "cross-case", "diff_sha256" to diffSha2, "diff_revision" to "1", "step_up_token" to htmlToken),
            session = reviewerSession,
        )
        assertEquals(403, wrongCase.statusCode())
        assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(wrongCase.body()).path("error_code").asText())

        val tamperedToken = htmlToken.dropLast(2) + if (htmlToken.endsWith("ff")) "00" else "ff"
        val badMacResp = postForm(
            "/cases/${c1.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "tampered", "diff_sha256" to diffSha1, "diff_revision" to "1", "step_up_token" to tamperedToken),
            session = reviewerSession,
        )
        assertEquals(403, badMacResp.statusCode())
        assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(badMacResp.body()).path("error_code").asText())

        val otherReviewerSession = sessionRegistry.issueSession(reviewerActor, entityA)
        val wrongSessionResp = postForm(
            "/cases/${c1.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "other session", "diff_sha256" to diffSha1, "diff_revision" to "1", "step_up_token" to htmlToken),
            session = otherReviewerSession,
        )
        assertEquals(403, wrongSessionResp.statusCode())
        assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(wrongSessionResp.body()).path("error_code").asText())

        // 4. Valid first use succeeds (200 JSON), and immediate replay of the SAME token fails 403 ERR_WORKBENCH_STEPUP_2FA_REQUIRED!
        val validUse = postForm(
            "/cases/${c1.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "Valid first use", "diff_sha256" to diffSha1, "diff_revision" to "1", "step_up_token" to htmlToken),
            session = reviewerSession,
        )
        assertEquals(200, validUse.statusCode(), "Valid single-use step-up failed: ${validUse.body()}")

        val replayUse = postForm(
            "/cases/${c1.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "Replay attempt", "diff_sha256" to diffSha1, "diff_revision" to "1", "step_up_token" to htmlToken),
            session = reviewerSession,
        )
        assertEquals(403, replayUse.statusCode())
        assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(replayUse.body()).path("error_code").asText())

        // 5. Expired step-up token (advance clock +121s past 120s TTL) fails 403 ERR_WORKBENCH_STEPUP_2FA_REQUIRED!
        val expiringStepUp = postForm(
            "/cases/${c2.caseId}/step-up",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha2, "diff_revision" to "1"),
            session = reviewerSession,
        )
        assertEquals(200, expiringStepUp.statusCode())
        val expiringToken = CanonicalJson.mapper.readTree(expiringStepUp.body()).path("step_up_token").asText()
        testClock.set(testClock.get().plusSeconds(121L))
        val expiredResp = postForm(
            "/cases/${c2.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "expired", "diff_sha256" to diffSha2, "diff_revision" to "1", "step_up_token" to expiringToken),
            session = reviewerSession,
        )
        assertEquals(403, expiredResp.statusCode())
        assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(expiredResp.body()).path("error_code").asText())

        // 6. Registered ECDSA P-256 hardware key requires fresh cryptographic signature on /step-up!
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val kp = kpg.generateKeyPair()
        val hwStepUpRegistry = WorkbenchStepUpRegistry(clock = { testClock.get() }, defaultTtlSeconds = 120L)
        hwStepUpRegistry.registerPrincipalPublicKey(reviewerActor.principalKeyId!!, kp.public)
        WebWorkbenchServer(service, sessionRegistry, port = 0, stepUpRegistry = hwStepUpRegistry).use { hwServer ->
            val hwBase = "http://127.0.0.1:${hwServer.start()}"
            val missingSig = postForm(
                "/cases/${c2.caseId}/step-up",
                mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha2, "diff_revision" to "1"),
                session = reviewerSession,
                targetBaseUrl = hwBase,
            )
            assertEquals(403, missingSig.statusCode())
            assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(missingSig.body()).path("error_code").asText())

            val msg = hwStepUpRegistry.canonicalAssertionMessage(reviewerSession, c2.caseId, diffSha2, 1, ReviewerDecisionKind.ACCEPT_OS_DRAFT)
            val sigBytes = Signature.getInstance("SHA256withECDSA").apply {
                initSign(kp.private)
                update(msg)
            }.sign()
            val validSig = postForm(
                "/cases/${c2.caseId}/step-up",
                mapOf(
                    "decision" to "ACCEPT_OS_DRAFT",
                    "diff_sha256" to diffSha2,
                    "diff_revision" to "1",
                    "step_up_assertion" to Base64.getEncoder().encodeToString(sigBytes),
                ),
                session = reviewerSession,
                targetBaseUrl = hwBase,
            )
            assertEquals(200, validSig.statusCode(), "Valid hardware signature failed: ${validSig.body()}")
            val hwTok = CanonicalJson.mapper.readTree(validSig.body()).path("step_up_token").asText()
            val hwReview = postForm(
                "/cases/${c2.caseId}/review",
                mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "Hardware signed step-up", "diff_sha256" to diffSha2, "diff_revision" to "1", "step_up_token" to hwTok),
                session = reviewerSession,
                targetBaseUrl = hwBase,
            )
            assertEquals(200, hwReview.statusCode(), "Hardware-signed review failed: ${hwReview.body()}")
        }
    }

    @Test
    fun testCg4WbB03DiffSha256AndMonotonicRevisionCasBlocksConcurrentDiffToctou() {
        val osCsv = sampleCsv(voucherNo = "B03-CAS-1", amount = 1_000_000L)
        val c1 = service.stage1UploadSourceDoc(entityA, "b03_cas.csv", osCsv, makerActor = makerActor)
        assertNull(c1.diffSha256)
        assertEquals(0, c1.diffRevision)
        val c2 = service.stage2GenerateDraft(c1.caseId)
        assertNull(c2.diffSha256)
        assertEquals(0, c2.diffRevision)

        // First /diff -> rev 1
        val d1 = service.stage3ComputeIncumbentDiff(c1.caseId, osCsv)
        assertEquals(1, d1.diffRevision)
        val sha1 = assertNotNull(d1.diffSha256)
        assertTrue(sha1.startsWith("sha256:"))

        // HTML page emits hidden diff_sha256 & diff_revision inputs.
        val html = getPage("/cases/${c1.caseId}", session = reviewerSession).body()
        assertTrue(html.contains("""name="diff_sha256" value="$sha1""""))
        assertTrue(html.contains("""name="diff_revision" value="1""""))

        // Reviewer gets step-up token bound to rev=1, sha1
        val stepUpRev1 = postForm(
            "/cases/${c1.caseId}/step-up",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to sha1, "diff_revision" to "1"),
            session = reviewerSession,
        )
        assertEquals(200, stepUpRev1.statusCode())
        val tokRev1 = CanonicalJson.mapper.readTree(stepUpRev1.body()).path("step_up_token").asText()

        // Concurrent /diff runs with a ₩200,000 drift -> rev increments 1 -> 2, diff_sha256 changes!
        val driftedCsv = sampleCsv(voucherNo = "B03-CAS-1", amount = 800_000L)
        val d2 = service.stage3ComputeIncumbentDiff(c1.caseId, driftedCsv)
        assertEquals(2, d2.diffRevision)
        val sha2 = assertNotNull(d2.diffSha256)
        assertNotEquals(sha1, sha2)

        // Reviewer attempts /review using stale rev=1 / sha1 -> MUST fail 409 ERR_WORKBENCH_DIFF_STALE with 0 B1/T3 commits!
        val (_, _, t3Before) = countCoreRowsForCase(c1.caseId)
        val staleResp = postForm(
            "/cases/${c1.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "stale snapshot", "diff_sha256" to sha1, "diff_revision" to "1", "step_up_token" to tokRev1),
            session = reviewerSession,
        )
        assertEquals(409, staleResp.statusCode())
        assertEquals("ERR_WORKBENCH_DIFF_STALE", CanonicalJson.mapper.readTree(staleResp.body()).path("error_code").asText())
        val (evAfterStale, legsAfterStale, t3AfterStale) = countCoreRowsForCase(c1.caseId)
        assertEquals(0, evAfterStale)
        assertEquals(0, legsAfterStale)
        assertEquals(t3Before, t3AfterStale)

        // Direct SQL non-monotonic DIFF_READY update (diff_revision unchanged) must fail V005 trigger!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)
            val ex = assertFailsWith<SQLException> {
                conn.prepareStatement("UPDATE web_workbench.shadow_workflow_case SET diff_exception_count = 99 WHERE case_id = ? AND entity_id = ?").use { ps ->
                    ps.setObject(1, c1.caseId)
                    ps.setString(2, entityA.value)
                    ps.executeUpdate()
                }
            }
            assertTrue(ex.message.orEmpty().contains("ERR_WORKBENCH_DIFF_REVISION_NON_MONOTONIC"), "Unexpected: ${ex.message}")
            conn.rollback()
        }

        // Fresh step-up on rev=2 / sha2 succeeds and binds diff_sha256_hex & diff_revision=2 in public.event.payload_json!
        val stepUpRev2 = postForm(
            "/cases/${c1.caseId}/step-up",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to sha2, "diff_revision" to "2"),
            session = reviewerSession,
        )
        assertEquals(200, stepUpRev2.statusCode())
        val tokRev2 = CanonicalJson.mapper.readTree(stepUpRev2.body()).path("step_up_token").asText()
        val okResp = postForm(
            "/cases/${c1.caseId}/review",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "Fresh rev 2 review", "diff_sha256" to sha2, "diff_revision" to "2", "step_up_token" to tokRev2),
            session = reviewerSession,
        )
        assertEquals(200, okResp.statusCode())
        val signedEventId = UUID.fromString(CanonicalJson.mapper.readTree(okResp.body()).path("signed_b1_ref").asText())
        writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT payload_json->>'diff_sha256_hex', (payload_json->>'diff_revision')::int FROM public.event WHERE entity_id = ? AND event_id = ?").use { ps ->
                ps.setString(1, entityA.value)
                ps.setObject(2, signedEventId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(sha2.removePrefix("sha256:"), rs.getString(1))
                    assertEquals(2, rs.getInt(2))
                }
            }
        }
    }

    @Test
    fun testCg4WbB04V005BeforeInsertGuardAndTightenedSignedStageCheckConstraints() {
        val validSourceSha = "sha256:" + "a".repeat(64)
        val validDiffSha = "sha256:" + "b".repeat(64)
        val validManifestSha = "sha256:" + "c".repeat(64)
        val safeFile = "upload_aaaaaaaaaaaaaaaa.csv"

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)

            // 1. Direct INSERT straight into SW01_VERIFIED with null refs -> blocked by BEFORE INSERT trigger!
            val sp1 = conn.setSavepoint()
            val insSw01Err = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO web_workbench.shadow_workflow_case (
                        case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
                        stage, total_debit_krw, total_credit_krw, voucher_count, normalized_lines_json,
                        maker_person_token_id, maker_principal_key_id, maker_seat_id
                    ) VALUES (?, ?, 'P2P_AP_VOUCHER_SHADOW', 'CSV', ?, ?, 'SW01_VERIFIED', 1000, 1000, 1, '[]'::jsonb, 'p1', 'k1', 'S1')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityA.value)
                    ps.setString(3, safeFile)
                    ps.setString(4, validSourceSha)
                    ps.executeUpdate()
                }
            }
            assertTrue(insSw01Err.message.orEmpty().contains("ERR_WORKBENCH_INSERT_STAGE_FORBIDDEN"))
            conn.rollback(sp1)

            // 2. Direct INSERT into REVIEWER_SIGNED (even with non-null forged refs) -> blocked by BEFORE INSERT trigger!
            val sp2 = conn.setSavepoint()
            val insSignedErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO web_workbench.shadow_workflow_case (
                        case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
                        stage, total_debit_krw, total_credit_krw, voucher_count, normalized_lines_json,
                        diff_sha256, diff_revision,
                        maker_person_token_id, maker_principal_key_id, maker_seat_id,
                        reviewer_person_token_id, reviewer_principal_key_id, reviewer_seat_id, reviewer_decision,
                        signed_b1_ref, signed_t3_ref
                    ) VALUES (?, ?, 'P2P_AP_VOUCHER_SHADOW', 'CSV', ?, ?, 'REVIEWER_SIGNED', 1000, 1000, 1, '[]'::jsonb,
                              ?, 1, 'p1', 'k1', 'S1', 'p2', 'k2', 'S2', 'ACCEPT_OS_DRAFT', ?, ?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityA.value)
                    ps.setString(3, safeFile)
                    ps.setString(4, validSourceSha)
                    ps.setString(5, validDiffSha)
                    ps.setObject(6, UUID.randomUUID())
                    ps.setObject(7, UUID.randomUUID())
                    ps.executeUpdate()
                }
            }
            assertTrue(insSignedErr.message.orEmpty().contains("ERR_WORKBENCH_INSERT_STAGE_FORBIDDEN"))
            conn.rollback(sp2)

            // 3. Direct INSERT into SOURCE_DOC with null maker_person_token_id -> blocked!
            val sp3 = conn.setSavepoint()
            val insNullMakerErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO web_workbench.shadow_workflow_case (
                        case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
                        stage, total_debit_krw, total_credit_krw, voucher_count, normalized_lines_json
                    ) VALUES (?, ?, 'P2P_AP_VOUCHER_SHADOW', 'CSV', ?, ?, 'SOURCE_DOC', 1000, 1000, 1, '[]'::jsonb)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityA.value)
                    ps.setString(3, safeFile)
                    ps.setString(4, validSourceSha)
                    ps.executeUpdate()
                }
            }
            assertTrue(insNullMakerErr.message.orEmpty().contains("ERR_WORKBENCH_MAKER_IDENTITY_REQUIRED"))
            conn.rollback(sp3)

            // 4. Direct INSERT into SOURCE_DOC with non-null signed_b1_ref or sw01_verdict -> blocked!
            val sp4 = conn.setSavepoint()
            val insPrePopErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO web_workbench.shadow_workflow_case (
                        case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
                        stage, total_debit_krw, total_credit_krw, voucher_count, normalized_lines_json,
                        maker_person_token_id, maker_principal_key_id, maker_seat_id, sw01_verdict
                    ) VALUES (?, ?, 'P2P_AP_VOUCHER_SHADOW', 'CSV', ?, ?, 'SOURCE_DOC', 1000, 1000, 1, '[]'::jsonb, 'p1', 'k1', 'S1', 'PASS')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityA.value)
                    ps.setString(3, safeFile)
                    ps.setString(4, validSourceSha)
                    ps.executeUpdate()
                }
            }
            assertTrue(insPrePopErr.message.orEmpty().contains("ERR_WORKBENCH_INSERT_STAGE_FORBIDDEN"))
            conn.rollback(sp4)

            // 5. Direct INSERT with unsanitized PII filename -> blocked!
            val sp5 = conn.setSavepoint()
            val insRawFileErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO web_workbench.shadow_workflow_case (
                        case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
                        stage, total_debit_krw, total_credit_krw, voucher_count, normalized_lines_json,
                        maker_person_token_id, maker_principal_key_id, maker_seat_id
                    ) VALUES (?, ?, 'P2P_AP_VOUCHER_SHADOW', 'CSV', '김철수_900101-1234567.csv', ?, 'SOURCE_DOC', 1000, 1000, 1, '[]'::jsonb, 'p1', 'k1', 'S1')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityA.value)
                    ps.setString(3, validSourceSha)
                    ps.executeUpdate()
                }
            }
            assertTrue(insRawFileErr.message.orEmpty().contains("ERR_WORKBENCH_UNSANITIZED_FILE_NAME"))
            conn.rollback(sp5)

            // 6. Stage-skip UPDATE SOURCE_DOC -> SW01_VERIFIED & DIFF_READY -> REVIEWER_SIGNED with null refs -> blocked!
            val caseId = UUID.randomUUID()
            conn.prepareStatement(
                """
                INSERT INTO web_workbench.shadow_workflow_case (
                    case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
                    stage, total_debit_krw, total_credit_krw, voucher_count, normalized_lines_json,
                    maker_person_token_id, maker_principal_key_id, maker_seat_id
                ) VALUES (?, ?, 'P2P_AP_VOUCHER_SHADOW', 'CSV', ?, ?, 'SOURCE_DOC', 1000, 1000, 1, '[]'::jsonb, 'p1', 'k1', 'S1')
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, caseId)
                ps.setString(2, entityA.value)
                ps.setString(3, safeFile)
                ps.setString(4, validSourceSha)
                ps.executeUpdate()
            }

            val sp6 = conn.setSavepoint()
            val skipErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    "UPDATE web_workbench.shadow_workflow_case SET stage = 'SW01_VERIFIED', sw01_verdict = 'PASS', sw01_manifest_sha256 = ?, sw01_bundle_dir = '/tmp/x', sw01_verified_at_utc = now(), sw01_checks_passed = 9, sw01_checks_total = 9, sw01_receipt_json = '{}'::jsonb WHERE case_id = ? AND entity_id = ?",
                ).use { ps ->
                    ps.setString(1, validManifestSha)
                    ps.setObject(2, caseId)
                    ps.setString(3, entityA.value)
                    ps.executeUpdate()
                }
            }
            assertTrue(skipErr.message.orEmpty().contains("ERR_WORKBENCH_STAGE_SKIP_FORBIDDEN"))
            conn.rollback(sp6)

            // Advance legitimately to DIFF_READY, then attempt REVIEWER_SIGNED with null signed_b1_ref -> blocked by CHECK constraint!
            conn.prepareStatement("UPDATE web_workbench.shadow_workflow_case SET stage = 'DRAFT_READY', draft_json = '[]'::jsonb WHERE case_id = ? AND entity_id = ?").use { ps ->
                ps.setObject(1, caseId)
                ps.setString(2, entityA.value)
                ps.executeUpdate()
            }
            conn.prepareStatement("UPDATE web_workbench.shadow_workflow_case SET stage = 'DIFF_READY', diff_json = '[]'::jsonb, diff_sha256 = ?, diff_revision = 1 WHERE case_id = ? AND entity_id = ?").use { ps ->
                ps.setString(1, validDiffSha)
                ps.setObject(2, caseId)
                ps.setString(3, entityA.value)
                ps.executeUpdate()
            }
            val sp7 = conn.setSavepoint()
            val nullSignedRefErr = assertFailsWith<SQLException> {
                conn.prepareStatement("UPDATE web_workbench.shadow_workflow_case SET stage = 'REVIEWER_SIGNED' WHERE case_id = ? AND entity_id = ?").use { ps ->
                    ps.setObject(1, caseId)
                    ps.setString(2, entityA.value)
                    ps.executeUpdate()
                }
            }
            assertEquals("23514", nullSignedRefErr.sqlState, "Expected CHECK constraint violation 23514, got: ${nullSignedRefErr.message}")
            conn.rollback(sp7)
            conn.rollback()
        }
    }

    @Test
    fun testCg4WbB05AuditorRoleAuthorizationCallerAttributionImmutableSw01ReceiptAndBundleAttestation() {
        val c = prepareDiffReadyCase("B05-AUD-1")
        val diffSha = assertNotNull(c.diffSha256)
        val signed = service.stage4SubmitReviewerDecision(
            caseId = c.caseId,
            reviewerActor = reviewerActor,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            rationaleNote = "Ready for auditor SW01 check",
            expectedDiffSha256 = diffSha,
            expectedDiffRevision = c.diffRevision,
            stepUpProof = consumeStepUp(reviewerSession, c),
        )
        assertEquals(WorkbenchStage.REVIEWER_SIGNED, signed.stage)

        // 1. Maker & Reviewer sessions (lacking auditor/export role tag) MUST get 403 ERR_WORKBENCH_AUDITOR_ROLE_REQUIRED!
        val beforeFiles = Files.list(sw01Dir).use { it.count() }
        for (unauthSession in listOf(makerSession, reviewerSession)) {
            val resp = postForm("/cases/${c.caseId}/verify-sw01", emptyMap(), session = unauthSession)
            assertEquals(403, resp.statusCode())
            assertEquals("ERR_WORKBENCH_AUDITOR_ROLE_REQUIRED", CanonicalJson.mapper.readTree(resp.body()).path("error_code").asText())
        }
        // Cross-entity auditor calling service directly MUST fail 403 ERR_WORKBENCH_AUDITOR_ROLE_REQUIRED!
        val crossEntityErr = assertFailsWith<WebWorkbenchError> {
            service.stage5VerifySw01Receipt(c.caseId, auditorActor = otherEntityAuditorActor)
        }
        assertEquals("ERR_WORKBENCH_AUDITOR_ROLE_REQUIRED", crossEntityErr.code)
        assertEquals(403, crossEntityErr.httpStatus)
        assertEquals(beforeFiles, Files.list(sw01Dir).use { it.count() }, "Unauthorized verify-sw01 must export 0 files")

        // 2. Wrong explicit fiscalYear must fail closed!
        val wrongFyErr = assertFailsWith<WebWorkbenchError> {
            service.stage5VerifySw01Receipt(c.caseId, auditorActor = auditorActor, fiscalYear = 2025)
        }
        assertEquals("ERR_WORKBENCH_FISCAL_YEAR_MISMATCH", wrongFyErr.code)

        // 3. Entity-scoped auditor succeeds, records caller attribution (zero hardcoded "auditor:sw01_offline"), and seals receipt!
        val verifyResp = postForm("/cases/${c.caseId}/verify-sw01", emptyMap(), session = auditorSession)
        assertEquals(200, verifyResp.statusCode(), "Auditor verify-sw01 failed: ${verifyResp.body()}")
        val firstVerified = service.loadCaseOrThrow(c.caseId)
        assertEquals(WorkbenchStage.SW01_VERIFIED, firstVerified.stage)
        assertEquals("PASS", firstVerified.sw01Verdict)
        val origBundleDir = assertNotNull(firstVerified.sw01BundleDir)
        val origManifestSha = assertNotNull(firstVerified.sw01ManifestSha256)
        val origVerifiedAt = assertNotNull(firstVerified.sw01VerifiedAtUtc)

        // 4. Re-verification runs append-only in shadow_stage_audit WITHOUT mutating original SW01_VERIFIED receipt columns!
        val (reVerified, reReport) = service.stage5VerifySw01Receipt(
            caseId = c.caseId,
            auditorActor = auditorActor,
            nowUtc = origVerifiedAt.plusSeconds(60L),
        )
        assertEquals("PASS", reReport.verdict)
        assertEquals(origBundleDir, reVerified.sw01BundleDir, "Original sw01_bundle_dir must remain immutable")
        assertEquals(origManifestSha, reVerified.sw01ManifestSha256, "Original sw01_manifest_sha256 must remain immutable")
        assertEquals("PASS", reVerified.sw01Verdict, "Original sw01_verdict must remain immutable")
        assertEquals(origVerifiedAt, reVerified.sw01VerifiedAtUtc, "Original sw01_verified_at_utc must remain immutable")

        // Verify caller attribution in shadow_stage_audit (2 SW01_VERIFIED rows: initial + reverification, both attributed to caller!)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)
            conn.prepareStatement(
                "SELECT actor_label, detail_json->>'reverification' FROM web_workbench.shadow_stage_audit WHERE entity_id = ? AND case_ref = ? AND stage = 'SW01_VERIFIED' ORDER BY recorded_at_utc ASC",
            ).use { ps ->
                ps.setString(1, entityA.value)
                ps.setObject(2, c.caseId)
                ps.executeQuery().use { rs ->
                    val rows = mutableListOf<Pair<String, String>>()
                    while (rs.next()) rows.add(rs.getString(1) to rs.getString(2))
                    assertEquals(2, rows.size)
                    assertEquals("${auditorActor.actorId}:${auditorActor.seatId}" to "false", rows[0])
                    assertEquals("${auditorActor.actorId}:${auditorActor.seatId}" to "true", rows[1])
                    assertTrue(rows.none { it.first == "auditor:sw01_offline" })
                }
            }

            // 5. Direct SQL UPDATE attempting to mutate SW01_VERIFIED receipt columns fails via V005 trigger!
            for (sql in listOf(
                "UPDATE web_workbench.shadow_workflow_case SET sw01_verdict = 'FAIL' WHERE case_id = ? AND entity_id = ?",
                "UPDATE web_workbench.shadow_workflow_case SET sw01_manifest_sha256 = 'sha256:${"0".repeat(64)}' WHERE case_id = ? AND entity_id = ?",
                "UPDATE web_workbench.shadow_workflow_case SET sw01_bundle_dir = '/tmp/forged' WHERE case_id = ? AND entity_id = ?",
                "UPDATE web_workbench.shadow_workflow_case SET sw01_verified_at_utc = now() WHERE case_id = ? AND entity_id = ?",
            )) {
                val sp = conn.setSavepoint()
                val ex = assertFailsWith<SQLException>("V005 trigger must lock SW01 receipt: $sql") {
                    conn.prepareStatement(sql).use { ps ->
                        ps.setObject(1, c.caseId)
                        ps.setString(2, entityA.value)
                        ps.executeUpdate()
                    }
                }
                assertTrue(ex.message.orEmpty().contains("ERR_WORKBENCH_SW01_RECEIPT_IMMUTABLE"), "Unexpected: ${ex.message}")
                conn.rollback(sp)
            }
            conn.rollback()
        }

        // 6. Bundle attestation check rejects bundle that does NOT contain case's signed_b1_ref / signed_t3_ref!
        val forgedCaseView = firstVerified.copy(
            signedB1Ref = UUID.randomUUID(),
            signedT3Ref = UUID.randomUUID(),
            signedCommitRefs = listOf(SignedCommitRefDto(UUID.randomUUID(), UUID.randomUUID(), "2026-11-15")),
        )
        val attestErr = assertFailsWith<WebWorkbenchError> {
            service.verifySw01BundleAttestsCaseRefs(Path.of(origBundleDir), forgedCaseView, 2026)
        }
        assertEquals("ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING", attestErr.code)
        assertEquals(422, attestErr.httpStatus)
    }

    @Test
    fun testCg4WbB06StrictIntegralJsonbDecodingAndOverflowSafeFormatAbsKrw() {
        // 1. Overflow-safe formatAbsKrw on Long.MIN_VALUE and boundary values
        assertEquals("₩9,223,372,036,854,775,808", WebWorkbenchService.formatAbsKrw(Long.MIN_VALUE))
        assertEquals("₩9,223,372,036,854,775,807", WebWorkbenchService.formatAbsKrw(Long.MAX_VALUE))
        assertEquals("₩50,000", WebWorkbenchService.formatAbsKrw(-50_000L))
        assertEquals("₩0", WebWorkbenchService.formatAbsKrw(0L))

        // 2. deserializeLegDtos rejects fractional, string, and out-of-int64-range JSONB numbers fail-closed!
        val badLegJsons = listOf(
            """[{"voucher_no":"V1","posting_date":"2026-11-15","account_code":"50100","account_name":"상품매입","counterparty_code":"V-1","signed_amount_krw":100.5,"debit_krw":100.5,"credit_krw":0,"memo":"m"}]""",
            """[{"voucher_no":"V1","posting_date":"2026-11-15","account_code":"50100","account_name":"상품매입","counterparty_code":"V-1","signed_amount_krw":9223372036854775808,"debit_krw":9223372036854775808,"credit_krw":0,"memo":"m"}]""",
            """[{"voucher_no":"V1","posting_date":"2026-11-15","account_code":"50100","account_name":"상품매입","counterparty_code":"V-1","signed_amount_krw":"100","debit_krw":100,"credit_krw":0,"memo":"m"}]""",
        )
        for (bad in badLegJsons) {
            val err = assertFailsWith<WebWorkbenchError>("Must reject non-int64 leg JSON: $bad") {
                service.deserializeLegDtos(bad)
            }
            assertEquals("ERR_WORKBENCH_INVALID_MONETARY_JSON", err.code)
            assertEquals(422, err.httpStatus)
        }

        // 3. deserializeDiffDtos rejects fractional, string, and out-of-int64-range JSONB numbers fail-closed!
        val badDiffJsons = listOf(
            """[{"voucher_no":"V1","posting_date":"2026-11-15","account_code":"50100","counterparty_code":"V-1","os_net_krw":100.25,"incumbent_net_krw":100,"delta_krw":0.25,"status":"AMOUNT_DRIFT"}]""",
            """[{"voucher_no":"V1","posting_date":"2026-11-15","account_code":"50100","counterparty_code":"V-1","os_net_krw":9223372036854775808,"incumbent_net_krw":0,"delta_krw":9223372036854775808,"status":"AMOUNT_DRIFT"}]""",
            """[{"voucher_no":"V1","posting_date":"2026-11-15","account_code":"50100","counterparty_code":"V-1","os_net_krw":"1000","incumbent_net_krw":1000,"delta_krw":0,"status":"MATCHED"}]""",
        )
        for (bad in badDiffJsons) {
            val err = assertFailsWith<WebWorkbenchError>("Must reject non-int64 diff JSON: $bad") {
                service.deserializeDiffDtos(bad)
            }
            assertEquals("ERR_WORKBENCH_INVALID_MONETARY_JSON", err.code)
            assertEquals(422, err.httpStatus)
        }
    }

    @Test
    fun testCg4WbB07OpaquePiiFreeSourceFileNameAndSw00ScrubbedReviewerNote() {
        val csv = sampleCsv(voucherNo = "B07-PII-1")

        // 1. Path traversal filename rejected cleanly!
        val traversalErr = assertFailsWith<WebWorkbenchError> {
            service.stage1UploadSourceDoc(entityA, "../../etc/passwd.csv", csv, makerActor = makerActor)
        }
        assertEquals("ERR_WORKBENCH_INVALID_FILE_NAME", traversalErr.code)
        assertEquals(400, traversalErr.httpStatus)

        // 2. Client filename containing Korean personal name + RRN + phone -> persisted ONLY as opaque upload_<16hex>.csv!
        val rawPiiFileName = "김철수_900101-1234567_010-9876-5432_p2p.csv"
        val uploaded = service.stage1UploadSourceDoc(entityA, rawPiiFileName, csv, makerActor = makerActor)
        assertTrue(Regex("""^upload_[0-9a-f]{16}\.csv$""").matches(uploaded.sourceFileName), "Got: ${uploaded.sourceFileName}")
        assertFalse(uploaded.sourceFileName.contains("김철수"))
        assertFalse(uploaded.sourceFileName.contains("900101"))
        assertFalse(uploaded.sourceFileName.contains("9876"))

        val dashHtml = getPage("/", session = reviewerSession).body()
        assertFalse(dashHtml.contains("김철수"), "Dashboard HTML must not leak raw PII filename")
        assertFalse(dashHtml.contains("900101-1234567"), "Dashboard HTML must not leak RRN from filename")
        assertFalse(dashHtml.contains("010-9876-5432"), "Dashboard HTML must not leak phone from filename")

        // 3. Stage 4 reviewer_note with raw Class-0 PII -> scrubbed via Sw00LocalPiiScrubber BEFORE persistence!
        service.stage2GenerateDraft(uploaded.caseId)
        val diffReady = service.stage3ComputeIncumbentDiff(uploaded.caseId, csv)
        val diffSha = assertNotNull(diffReady.diffSha256)
        val syntheticEmail = listOf("synth.reviewer", "example.invalid").joinToString("@")
        val rawPiiNote = "Approved per 김철수 RRN 900101-1234567 phone (010) 9876-5432 email $syntheticEmail bank 110-123-456789"
        val signed = service.stage4SubmitReviewerDecision(
            caseId = uploaded.caseId,
            reviewerActor = reviewerActor,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            rationaleNote = rawPiiNote,
            expectedDiffSha256 = diffSha,
            expectedDiffRevision = diffReady.diffRevision,
            stepUpProof = consumeStepUp(reviewerSession, diffReady),
        )
        val storedNote = assertNotNull(signed.reviewerNote)
        assertFalse(storedNote.contains("김철수"), "Stored reviewer_note leaked Korean name: $storedNote")
        assertFalse(storedNote.contains("900101-1234567"), "Stored reviewer_note leaked RRN: $storedNote")
        assertFalse(storedNote.contains("9876-5432"), "Stored reviewer_note leaked phone: $storedNote")
        assertFalse(storedNote.contains(syntheticEmail), "Stored reviewer_note leaked email: $storedNote")
        assertFalse(storedNote.contains("110-123-456789"), "Stored reviewer_note leaked bank account: $storedNote")
        assertTrue(storedNote.contains("TOK_RRN_"), "Expected scrubbed RRN token in: $storedNote")
        assertTrue(storedNote.contains("TOK_PHONE_"), "Expected scrubbed PHONE token in: $storedNote")
        assertTrue(storedNote.contains("TOK_EMAIL_"), "Expected scrubbed EMAIL token in: $storedNote")
        assertTrue(storedNote.contains("TOK_BANK_"), "Expected scrubbed BANK token in: $storedNote")

        // Confirm shadow_stage_audit also contains zero raw PII from filename!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)
            conn.prepareStatement("SELECT detail_json::text FROM web_workbench.shadow_stage_audit WHERE entity_id = ? AND case_ref = ?").use { ps ->
                ps.setString(1, entityA.value)
                ps.setObject(2, uploaded.caseId)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        val txt = rs.getString(1)
                        assertFalse(txt.contains("김철수"))
                        assertFalse(txt.contains("900101-1234567"))
                        assertFalse(txt.contains("010-9876-5432"))
                    }
                }
            }
            conn.rollback()
        }
    }

    @Test
    fun testCg4WbMajor1PostingDateInDiffKeyAndMultiDateSingleMonthCommit() {
        val multiDateOsCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            2026-11-15,P2P-MD-1,50100,상품매입,V-HANBIT-01,1000000,0,15일 매입,TAX_INVOICE
            2026-11-15,P2P-MD-1,25100,외상매입금,V-HANBIT-01,0,1000000,15일 외상,TAX_INVOICE
            2026-11-20,P2P-MD-2,50100,상품매입,V-HANBIT-01,700000,0,20일 매입,TAX_INVOICE
            2026-11-20,P2P-MD-2,25100,외상매입금,V-HANBIT-01,0,700000,20일 외상,TAX_INVOICE
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        // Incumbent CSV shifts P2P-MD-1 from 2026-11-15 to 2026-11-18 with identical voucher/account/amount!
        val shiftedIncumbentCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
            2026-11-18,P2P-MD-1,50100,상품매입,V-HANBIT-01,1000000,0,18일 오기표 매입
            2026-11-18,P2P-MD-1,25100,외상매입금,V-HANBIT-01,0,1000000,18일 오기표 외상
            2026-11-20,P2P-MD-2,50100,상품매입,V-HANBIT-01,700000,0,20일 매입
            2026-11-20,P2P-MD-2,25100,외상매입금,V-HANBIT-01,0,700000,20일 외상
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val c1 = service.stage1UploadSourceDoc(entityA, "multi_date.csv", multiDateOsCsv, makerActor = makerActor)
        service.stage2GenerateDraft(c1.caseId)
        val diffCase = service.stage3ComputeIncumbentDiff(c1.caseId, shiftedIncumbentCsv)

        // Diff key includes postingDate -> P2P-MD-1 date shift MUST surface 4 exceptions (2 MISSING_IN_ERP on 11-15 + 2 EXTRA_IN_ERP on 11-18)!
        assertEquals(4, diffCase.diffExceptionCount, "Date mismatch must NOT collapse to MATCHED")
        assertTrue(diffCase.incumbentDiffRows.any { it.postingDate == "2026-11-15" && it.voucherNo == "P2P-MD-1" && it.status == "MISSING_IN_ERP" })
        assertTrue(diffCase.incumbentDiffRows.any { it.postingDate == "2026-11-18" && it.voucherNo == "P2P-MD-1" && it.status == "EXTRA_IN_ERP" })
        assertTrue(diffCase.incumbentDiffRows.any { it.postingDate == "2026-11-20" && it.voucherNo == "P2P-MD-2" && it.status == "MATCHED" })

        // Stage 4 ACCEPT_OS_DRAFT preserves BOTH distinct postingDates on public.event and public.ledger_leg!
        val diffSha = assertNotNull(diffCase.diffSha256)
        val signed = service.stage4SubmitReviewerDecision(
            caseId = c1.caseId,
            reviewerActor = reviewerActor,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            rationaleNote = "Multi-date P2P vouchers verified",
            expectedDiffSha256 = diffSha,
            expectedDiffRevision = diffCase.diffRevision,
            stepUpProof = consumeStepUp(reviewerSession, diffCase),
        )
        assertEquals(2, signed.signedCommitRefs.size)
        assertEquals(listOf("2026-11-15", "2026-11-20"), signed.signedCommitRefs.map { it.occurredOn })

        writerPool.connection.use { conn ->
            conn.prepareStatement(
                "SELECT l.occurred_on::text, COUNT(*) FROM public.ledger_leg l JOIN public.event e ON e.entity_id = l.entity_id AND e.attributed_period = l.attributed_period AND e.event_id = l.event_id WHERE e.entity_id = ? AND e.payload_json->>'case_id' = ? GROUP BY l.occurred_on ORDER BY l.occurred_on ASC",
            ).use { ps ->
                ps.setString(1, entityA.value)
                ps.setString(2, c1.caseId.toString())
                ps.executeQuery().use { rs ->
                    val byDate = linkedMapOf<String, Int>()
                    while (rs.next()) byDate[rs.getString(1)] = rs.getInt(2)
                    assertEquals(mapOf("2026-11-15" to 2, "2026-11-20" to 2), byDate, "Per-voucher postingDate must be preserved on statutory legs")
                }
            }
        }

        // Stage 5 SW01 verification passes 9/9 AND attests BOTH multi-date events & acts!
        val (verified, report) = service.stage5VerifySw01Receipt(c1.caseId, auditorActor = auditorActor)
        assertEquals("PASS", verified.sw01Verdict)
        assertEquals(report.checksTotal, report.checksPassed)
    }

    @Test
    fun testCg4WbMajor2Sw01StagingCleanupZeroOrphanFilesOnSqlRollback() {
        val isolatedSw01Root = Files.createTempDirectory("os-wb-cg4-rollback-clean-")
        try {
            val rollbackService = WebWorkbenchService(
                writerPool = writerPool,
                writeGate = writeGate,
                cpaCfg = cpaCfg,
                scopeConfig = Firm1ShadowScopeConfig(allowedEntityId = entityA, allowedFormat = Sw00InputFormat.CSV),
                localScrubberSalt = localSalt,
                sw01ArtifactRoot = isolatedSw01Root,
            )
            val csv = sampleCsv(voucherNo = "MJ2-RB-1")
            val c1 = rollbackService.stage1UploadSourceDoc(entityA, "mj2_rb.csv", csv, makerActor = makerActor)
            rollbackService.stage2GenerateDraft(c1.caseId)
            val diffCase = rollbackService.stage3ComputeIncumbentDiff(c1.caseId, csv)
            val diffSha = assertNotNull(diffCase.diffSha256)
            rollbackService.stage4SubmitReviewerDecision(
                caseId = c1.caseId,
                reviewerActor = reviewerActor,
                decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                rationaleNote = "Rollback cleanup test",
                expectedDiffSha256 = diffSha,
                expectedDiffRevision = diffCase.diffRevision,
                stepUpProof = consumeStepUp(reviewerSession, diffCase),
            )

            // Simulate SQL rollback right before receipt commit -> MUST propagate error, leave case REVIEWER_SIGNED, and leave 0 files on disk!
            assertFailsWith<SQLException> {
                rollbackService.stage5VerifySw01ReceiptInternal(
                    caseId = c1.caseId,
                    auditorActor = auditorActor,
                    preCommitTestHook = { throw SQLException("Simulated receipt DB commit failure", "40001") },
                )
            }
            val afterRollback = rollbackService.loadCaseOrThrow(c1.caseId)
            assertEquals(WorkbenchStage.REVIEWER_SIGNED, afterRollback.stage)
            assertNull(afterRollback.sw01Verdict)
            assertNull(afterRollback.sw01ManifestSha256)
            assertNull(afterRollback.sw01BundleDir)

            val remainingEntries = Files.list(isolatedSw01Root).use { it.toList() }
            assertEquals(emptyList<Path>(), remainingEntries, "Major 2: SQL rollback must leave 0 orphan SW01 staging/final files on disk")
        } finally {
            isolatedSw01Root.toFile().deleteRecursively()
        }
    }

    @Test
    fun testCg4WbMajor3BoundedBodyReadTimeoutMinor1ReferrerPolicyAndMinor2DrillForceRls() {
        // 1. Major 3: Bounded socket/body read timeout prevents 10 stalled uploads from exhausting all 8 worker threads!
        WebWorkbenchServer(
            service = service,
            sessionRegistry = sessionRegistry,
            port = 0,
            stepUpRegistry = stepUpRegistry,
            bodyReadTimeoutMs = 250L,
        ).use { timedServer ->
            val tPort = timedServer.start()
            val tBase = "http://127.0.0.1:$tPort"
            val stalledSockets = (1..10).map {
                Socket("127.0.0.1", tPort).also { sock ->
                    val rawHeaders = buildString {
                        append("POST /cases/upload HTTP/1.1\r\n")
                        append("Host: 127.0.0.1:$tPort\r\n")
                        append("Content-Type: text/csv; charset=utf-8\r\n")
                        append("Content-Length: 50000\r\n")
                        append("Authorization: Bearer ${makerSession.sessionId}\r\n")
                        append("Origin: $tBase\r\n")
                        append("Sec-Fetch-Site: same-origin\r\n")
                        append("${WebWorkbenchServer.CSRF_HEADER_NAME}: ${makerSession.csrfToken}\r\n")
                        append("\r\n")
                        append("partial123")
                    }
                    sock.getOutputStream().write(rawHeaders.toByteArray(StandardCharsets.UTF_8))
                    sock.getOutputStream().flush()
                }
            }
            try {
                // Wait for the 250ms read-timeout watchdog to reap stalled workers, then verify legitimate GET / succeeds cleanly!
                Thread.sleep(600L)
                val healthy = getPage("/", session = reviewerSession, targetBaseUrl = tBase)
                assertEquals(200, healthy.statusCode(), "Major 3: Server must remain responsive after 10 stalled uploads exceed 8 workers")
                assertTrue(timedServer.observedTimeoutCloses() >= 8L, "Major 3: Expected >= 8 stalled upload timeouts, got ${timedServer.observedTimeoutCloses()}")

                // 2. Minor 1: Referrer-Policy: no-referrer present on 200 HTML, 401 JSON, and 403 JSON responses!
                assertEquals("no-referrer", healthy.headers().firstValue("Referrer-Policy").orElse(""))
                val unauthResp = getPage("/", session = null, targetBaseUrl = tBase)
                assertEquals(401, unauthResp.statusCode())
                assertEquals("no-referrer", unauthResp.headers().firstValue("Referrer-Policy").orElse(""))
                val disabledResp = postForm("/api/disabled/ocr-intake", emptyMap(), session = reviewerSession, targetBaseUrl = tBase)
                assertEquals(403, disabledResp.statusCode())
                assertEquals("no-referrer", disabledResp.headers().firstValue("Referrer-Policy").orElse(""))
            } finally {
                stalledSockets.forEach { s -> runCatching { s.close() } }
            }
        }

        // 3. Minor 2: Projection-rebuild drill table enables + FORCES RLS with tenant isolation!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)
            conn.prepareStatement(
                """
                INSERT INTO web_workbench.g53_workbench_monthly_summary (
                    summary_id, entity_id, period_ym, cases_reviewed, diff_exceptions_resolved,
                    verified_krw_total, summary_sha256
                ) VALUES (?, ?, '2026-11', 5, 1, 5000000, ?)
                ON CONFLICT (entity_id, period_ym) DO NOTHING
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityA.value)
                ps.setString(3, CanonicalJson.sha256Tagged("cg4-minor2-summary"))
                ps.executeUpdate()
            }
            conn.commit()
        }

        val drillSchema = "web_workbench_cg4_proj_drill"
        val receipt = WebWorkbenchDatabaseBootstrap.executeTestEphemeralProjectionRebuildDrill(cfg, entityA, projectionSchema = drillSchema)
        assertEquals(1, receipt.monthsRebuilt)

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.prepareStatement(
                """
                SELECT c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = ? AND c.relname = 'workbench_monthly_rollup'
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, drillSchema)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next(), "Projection drill table missing")
                    assertTrue(rs.getBoolean("relrowsecurity"), "Minor 2: drill table must have ENABLE RLS")
                    assertTrue(rs.getBoolean("relforcerowsecurity"), "Minor 2: drill table must have FORCE RLS")
                }
            }
        }

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            // Unset tenant GUC -> 0 rows
            conn.createStatement().use { st ->
                st.executeQuery("SELECT COUNT(*) FROM $drillSchema.workbench_monthly_rollup").use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "Minor 2: Unset entity GUC must see 0 rows on drill table")
                }
            }
            // Wrong tenant GUC -> 0 rows
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityB.value)
            conn.createStatement().use { st ->
                st.executeQuery("SELECT COUNT(*) FROM $drillSchema.workbench_monthly_rollup").use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "Minor 2: Other tenant must see 0 rows on drill table")
                }
            }
            // Matching tenant GUC -> 1 row
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)
            conn.createStatement().use { st ->
                st.executeQuery("SELECT COUNT(*) FROM $drillSchema.workbench_monthly_rollup").use { rs ->
                    rs.next()
                    assertEquals(1, rs.getInt(1), "Minor 2: Matching tenant must see its row on drill table")
                }
            }
            conn.rollback()
        }
    }
}
