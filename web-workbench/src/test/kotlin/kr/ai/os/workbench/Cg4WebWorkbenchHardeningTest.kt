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
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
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
    private lateinit var principalKeyPairs: Map<String, KeyPair>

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
        val ecKpg = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        principalKeyPairs = listOf(
            makerActor.principalKeyId!!,
            reviewerActor.principalKeyId!!,
            auditorActor.principalKeyId!!,
            samePersonOtherSeatActor.principalKeyId!!,
            sameSeatDeputyActor.principalKeyId!!,
        ).distinct().associateWith { ecKpg.generateKeyPair() }
        principalKeyPairs.forEach { (keyId, kp) ->
            stepUpRegistry.registerPrincipalPublicKey(keyId, kp.public)
        }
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
        service.stage2GenerateDraft(c1.caseId, actor = makerActor)
        return service.stage3ComputeIncumbentDiff(c1.caseId, csv, actor = makerActor)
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

    private fun signStepUpAssertion(
        registry: WorkbenchStepUpRegistry,
        session: WorkbenchSession,
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind,
        challengeNonce: String,
        challengeExpiresAtUtc: Instant,
        privateKey: PrivateKey = principalKeyPairs.getValue(session.actor.principalKeyId!!).private,
    ): String {
        val msg = registry.canonicalAssertionMessage(
            session = session,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            challengeNonce = challengeNonce,
            challengeExpiresAtUtc = challengeExpiresAtUtc,
        )
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(msg)
        return Base64.getEncoder().encodeToString(sig.sign())
    }

    private fun issueHttpStepUpToken(
        session: WorkbenchSession,
        caseId: UUID,
        diffSha256: String,
        diffRevision: Int,
        decision: ReviewerDecisionKind = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
        registry: WorkbenchStepUpRegistry = stepUpRegistry,
        targetBaseUrl: String = baseUrl,
        acceptJson: Boolean = true,
    ): HttpResponse<String> {
        val chResp = postForm(
            "/cases/$caseId/step-up/challenge",
            mapOf(
                "decision" to decision.name,
                "diff_sha256" to diffSha256,
                "diff_revision" to diffRevision.toString(),
            ),
            session = session,
            acceptJson = true,
            targetBaseUrl = targetBaseUrl,
        )
        assertEquals(200, chResp.statusCode(), "Step-up challenge failed: ${chResp.body()}")
        val chJson = CanonicalJson.mapper.readTree(chResp.body())
        val nonce = chJson.path("challenge_nonce").asText()
        val expiresAt = Instant.parse(chJson.path("challenge_expires_at_utc").asText())
        val assertion = signStepUpAssertion(
            registry = registry,
            session = session,
            caseId = caseId,
            diffSha256 = diffSha256,
            diffRevision = diffRevision,
            decision = decision,
            challengeNonce = nonce,
            challengeExpiresAtUtc = expiresAt,
        )
        return postForm(
            "/cases/$caseId/step-up",
            mapOf(
                "decision" to decision.name,
                "diff_sha256" to diffSha256,
                "diff_revision" to diffRevision.toString(),
                "challenge_nonce" to nonce,
                "step_up_assertion" to assertion,
            ),
            session = session,
            acceptJson = acceptJson,
            targetBaseUrl = targetBaseUrl,
        )
    }

    private fun consumeStepUp(
        session: WorkbenchSession,
        caseView: ShadowWorkflowCaseView,
        decision: ReviewerDecisionKind = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
    ): WorkbenchStepUpProof {
        val diffSha = assertNotNull(caseView.diffSha256)
        val challenge = stepUpRegistry.issueChallenge(session, caseView.caseId, diffSha, caseView.diffRevision, decision)
        val assertion = signStepUpAssertion(
            registry = stepUpRegistry,
            session = session,
            caseId = caseView.caseId,
            diffSha256 = diffSha,
            diffRevision = caseView.diffRevision,
            decision = decision,
            challengeNonce = challenge.challengeNonce,
            challengeExpiresAtUtc = challenge.expiresAtUtc,
        )
        val tok = stepUpRegistry.issueStepUp(
            session = session,
            caseId = caseView.caseId,
            diffSha256 = diffSha,
            diffRevision = caseView.diffRevision,
            decision = decision,
            challengeNonce = challenge.challengeNonce,
            assertionSignatureBase64 = assertion,
        )
        return stepUpRegistry.verifyAndConsume(tok.token, session, caseView.caseId, diffSha, caseView.diffRevision, decision)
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

        // 2. Pure-HTML (0 JS) step-up endpoint verifies fresh challenge + hardware signature and renders hidden step_up_token without any <script> tags.
        val htmlStepUp = issueHttpStepUpToken(
            session = reviewerSession,
            caseId = c1.caseId,
            diffSha256 = diffSha1,
            diffRevision = 1,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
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
        val expiringStepUp = issueHttpStepUpToken(
            session = reviewerSession,
            caseId = c2.caseId,
            diffSha256 = diffSha2,
            diffRevision = 1,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            acceptJson = true,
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

        // 6. Registered ECDSA P-256 hardware key requires fresh single-use server challenge + cryptographic signature on /step-up!
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val kp = kpg.generateKeyPair()
        val hwStepUpRegistry = WorkbenchStepUpRegistry(clock = { testClock.get() }, defaultTtlSeconds = 120L)
        hwStepUpRegistry.registerPrincipalPublicKey(reviewerActor.principalKeyId!!, kp.public)
        WebWorkbenchServer(service, sessionRegistry, port = 0, stepUpRegistry = hwStepUpRegistry).use { hwServer ->
            val hwBase = "http://127.0.0.1:${hwServer.start()}"
            val chResp = postForm(
                "/cases/${c2.caseId}/step-up/challenge",
                mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha2, "diff_revision" to "1"),
                session = reviewerSession,
                targetBaseUrl = hwBase,
            )
            assertEquals(200, chResp.statusCode())
            val chJson = CanonicalJson.mapper.readTree(chResp.body())
            val nonce1 = chJson.path("challenge_nonce").asText()
            val exp1 = Instant.parse(chJson.path("challenge_expires_at_utc").asText())

            val missingSig = postForm(
                "/cases/${c2.caseId}/step-up",
                mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha2, "diff_revision" to "1", "challenge_nonce" to nonce1),
                session = reviewerSession,
                targetBaseUrl = hwBase,
            )
            assertEquals(403, missingSig.statusCode())
            assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(missingSig.body()).path("error_code").asText())

            // Obtain a fresh challenge (failed signature burns nonce1), sign over (nonce2, exp2), and verify!
            val chResp2 = postForm(
                "/cases/${c2.caseId}/step-up/challenge",
                mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha2, "diff_revision" to "1"),
                session = reviewerSession,
                targetBaseUrl = hwBase,
            )
            assertEquals(200, chResp2.statusCode())
            val chJson2 = CanonicalJson.mapper.readTree(chResp2.body())
            val nonce2 = chJson2.path("challenge_nonce").asText()
            val exp2 = Instant.parse(chJson2.path("challenge_expires_at_utc").asText())
            val sigB64 = signStepUpAssertion(
                registry = hwStepUpRegistry,
                session = reviewerSession,
                caseId = c2.caseId,
                diffSha256 = diffSha2,
                diffRevision = 1,
                decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                challengeNonce = nonce2,
                challengeExpiresAtUtc = exp2,
                privateKey = kp.private,
            )
            val validSig = postForm(
                "/cases/${c2.caseId}/step-up",
                mapOf(
                    "decision" to "ACCEPT_OS_DRAFT",
                    "diff_sha256" to diffSha2,
                    "diff_revision" to "1",
                    "challenge_nonce" to nonce2,
                    "step_up_assertion" to sigB64,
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
        val c2 = service.stage2GenerateDraft(c1.caseId, actor = makerActor)
        assertNull(c2.diffSha256)
        assertEquals(0, c2.diffRevision)

        // First /diff -> rev 1
        val d1 = service.stage3ComputeIncumbentDiff(c1.caseId, osCsv, actor = makerActor)
        assertEquals(1, d1.diffRevision)
        val sha1 = assertNotNull(d1.diffSha256)
        assertTrue(sha1.startsWith("sha256:"))

        // HTML page emits hidden diff_sha256 & diff_revision inputs.
        val html = getPage("/cases/${c1.caseId}", session = reviewerSession).body()
        assertTrue(html.contains("""name="diff_sha256" value="$sha1""""))
        assertTrue(html.contains("""name="diff_revision" value="1""""))

        // Reviewer gets step-up token bound to rev=1, sha1
        val stepUpRev1 = issueHttpStepUpToken(
            session = reviewerSession,
            caseId = c1.caseId,
            diffSha256 = sha1,
            diffRevision = 1,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
        )
        assertEquals(200, stepUpRev1.statusCode())
        val tokRev1 = CanonicalJson.mapper.readTree(stepUpRev1.body()).path("step_up_token").asText()

        // Concurrent /diff runs with a ₩200,000 drift -> rev increments 1 -> 2, diff_sha256 changes!
        val driftedCsv = sampleCsv(voucherNo = "B03-CAS-1", amount = 800_000L)
        val d2 = service.stage3ComputeIncumbentDiff(c1.caseId, driftedCsv, actor = makerActor)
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
        val stepUpRev2 = issueHttpStepUpToken(
            session = reviewerSession,
            caseId = c1.caseId,
            diffSha256 = sha2,
            diffRevision = 2,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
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
        service.stage2GenerateDraft(uploaded.caseId, actor = makerActor)
        val diffReady = service.stage3ComputeIncumbentDiff(uploaded.caseId, csv, actor = makerActor)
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
        service.stage2GenerateDraft(c1.caseId, actor = makerActor)
        val diffCase = service.stage3ComputeIncumbentDiff(c1.caseId, shiftedIncumbentCsv, actor = makerActor)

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
            rollbackService.stage2GenerateDraft(c1.caseId, actor = makerActor)
            val diffCase = rollbackService.stage3ComputeIncumbentDiff(c1.caseId, csv, actor = makerActor)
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

                // 2. Minor 1 / PR28-B01: Referrer-Policy: same-origin present on 200 HTML, 401 JSON, and 403 JSON responses!
                assertEquals("same-origin", healthy.headers().firstValue("Referrer-Policy").orElse(""))
                val unauthResp = getPage("/", session = null, targetBaseUrl = tBase)
                assertEquals(401, unauthResp.statusCode())
                assertEquals("same-origin", unauthResp.headers().firstValue("Referrer-Policy").orElse(""))
                val disabledResp = postForm("/api/disabled/ocr-intake", emptyMap(), session = reviewerSession, targetBaseUrl = tBase)
                assertEquals(403, disabledResp.statusCode())
                assertEquals("same-origin", disabledResp.headers().firstValue("Referrer-Policy").orElse(""))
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

    @Test
    fun testPr28B01AndM02SameOriginReferrerPolicyOriginNullAndStrictHostAuthority() {
        val port = server.boundPort()
        val csvPayload = String(sampleCsv("PR28-B01-1"), StandardCharsets.UTF_8)
        val formBody = listOf(
            "_csrf=${URLEncoder.encode(makerSession.csrfToken, StandardCharsets.UTF_8)}",
            "entity_id=${URLEncoder.encode(entityA.value, StandardCharsets.UTF_8)}",
            "file_name=browser_same_origin.csv",
            "csv_payload=${URLEncoder.encode(csvPayload, StandardCharsets.UTF_8)}",
        ).joinToString("&").toByteArray(StandardCharsets.UTF_8)

        fun sendRawUpload(hostHeader: String, extraHeaders: List<String>): Triple<Int, String, String> {
            Socket("127.0.0.1", port).use { sock ->
                sock.soTimeout = 5_000
                val rawReq = buildString {
                    append("POST /cases/upload HTTP/1.1\r\n")
                    append("Host: $hostHeader\r\n")
                    append("Accept: application/json\r\n")
                    append("Content-Type: application/x-www-form-urlencoded; charset=utf-8\r\n")
                    append("Content-Length: ${formBody.size}\r\n")
                    append("Cookie: ${WebWorkbenchServer.SESSION_COOKIE_NAME}=${makerSession.sessionId}\r\n")
                    append("Connection: close\r\n")
                    for (h in extraHeaders) append("$h\r\n")
                    append("\r\n")
                }
                val headBytes = rawReq.toByteArray(StandardCharsets.UTF_8)
                val fullPacket = ByteArray(headBytes.size + formBody.size)
                System.arraycopy(headBytes, 0, fullPacket, 0, headBytes.size)
                System.arraycopy(formBody, 0, fullPacket, headBytes.size, formBody.size)
                val out = sock.getOutputStream()
                out.write(fullPacket)
                out.flush()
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
                val headers = headerBuf.toString(StandardCharsets.UTF_8).removeSuffix("\r\n\r\n")
                val status = headers.lineSequence().first().split(" ")[1].toInt()
                val contentLen = assertNotNull(
                    headers.lineSequence()
                        .drop(1)
                        .firstOrNull { it.lowercase().startsWith("content-length:") }
                        ?.substringAfter(':')
                        ?.trim()
                        ?.toIntOrNull(),
                    "Expected Content-Length header on HTTP response: $headers",
                )
                val buf = ByteArray(contentLen)
                var off = 0
                while (off < contentLen) {
                    val n = input.read(buf, off, contentLen - off)
                    assertTrue(n >= 0, "Premature EOF before Content-Length ($off/$contentLen)")
                    off += n
                }
                assertEquals(-1, input.read(), "Expected clean TCP FIN EOF after Content-Length body (no RST or extra bytes)")
                return Triple(status, headers, buf.toString(StandardCharsets.UTF_8))
            }
        }

        // 1. PR28-B01: GET / emits Referrer-Policy: same-origin (so real browsers send real Origin on POST forms, not Origin: null!)
        val home = getPage("/", session = makerSession)
        assertEquals(200, home.statusCode())
        assertEquals("same-origin", home.headers().firstValue("Referrer-Policy").orElse(""))

        // 2. Real browser same-origin <form method="POST"> with matching Host, Origin, Referer, Sec-Fetch-Site -> 201 PASS!
        val (okStatus, _, _) = sendRawUpload(
            hostHeader = "127.0.0.1:$port",
            extraHeaders = listOf(
                "Origin: http://127.0.0.1:$port",
                "Referer: http://127.0.0.1:$port/",
                "Sec-Fetch-Site: same-origin",
            ),
        )
        assertEquals(201, okStatus, "PR28-B01: Real browser same-origin form POST must succeed")

        // 3. Origin: null + Sec-Fetch-Site: cross-site -> 403 ERR_WORKBENCH_CSRF_CROSS_SITE!
        val (nullCrossStatus, _, nullCrossBody) = sendRawUpload(
            hostHeader = "127.0.0.1:$port",
            extraHeaders = listOf("Origin: null", "Sec-Fetch-Site: cross-site"),
        )
        assertEquals(403, nullCrossStatus)
        assertEquals("ERR_WORKBENCH_CSRF_CROSS_SITE", CanonicalJson.mapper.readTree(nullCrossBody).path("error_code").asText())

        // 4. Origin: null with missing Sec-Fetch-Site -> 403 ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH!
        val (nullMissingStatus, _, nullMissingBody) = sendRawUpload(
            hostHeader = "127.0.0.1:$port",
            extraHeaders = listOf("Origin: null"),
        )
        assertEquals(403, nullMissingStatus)
        assertEquals("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", CanonicalJson.mapper.readTree(nullMissingBody).path("error_code").asText())

        // 5. PR28-m02: Host=127.0.0.1 with Origin=http://localhost -> 403 (NO interchangeable localhost/127.0.0.1 acceptance!)
        val (mismatchHostStatus, _, mismatchHostBody) = sendRawUpload(
            hostHeader = "127.0.0.1:$port",
            extraHeaders = listOf("Origin: http://localhost:$port", "Sec-Fetch-Site: same-origin"),
        )
        assertEquals(403, mismatchHostStatus, "PR28-m02: Host=127.0.0.1 must reject Origin=http://localhost")
        assertEquals("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", CanonicalJson.mapper.readTree(mismatchHostBody).path("error_code").asText())

        // 6. PR28-m02: Matching Host=localhost + Origin=http://localhost -> 201 PASS!
        val (localhostOkStatus, _, _) = sendRawUpload(
            hostHeader = "localhost:$port",
            extraHeaders = listOf("Origin: http://localhost:$port", "Sec-Fetch-Site: same-origin"),
        )
        assertEquals(201, localhostOkStatus, "PR28-m02: Exact Host=localhost + Origin=http://localhost must succeed")

        // 7. Spoofed non-loopback Host header -> 403 rejected!
        val (evilHostStatus, _, _) = sendRawUpload(
            hostHeader = "evil.attacker.example:$port",
            extraHeaders = listOf("Origin: http://evil.attacker.example:$port", "Sec-Fetch-Site: same-origin"),
        )
        assertEquals(403, evilHostStatus)
    }

    @Test
    fun testPr28B02LivePg18V004ToV005UpgradeAcrossAllFiveStagesAndContinuation() {
        val upgradeDb = "os_wb_pr28_v004_upgrade_test"
        val upgradeCfg = baseCfg.copy(database = upgradeDb)
        val upgradeCpaCfg = CpaAuditorPgConfig(base = upgradeCfg)
        val upgradeSw01Dir = Files.createTempDirectory("os-wb-pr28-upgrade-sw01-")
        var upgradePool: HikariDataSource? = null
        try {
            DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                conn.autoCommit = true
                conn.createStatement().use { st ->
                    st.execute("DROP DATABASE IF EXISTS $upgradeDb WITH (FORCE)")
                    st.execute("CREATE DATABASE $upgradeDb")
                }
            }

            // 1. Bootstrap Layer 0 + CPA + Onboarding + apply ONLY V001..V004 on live PG 18.7!
            DatabasePool.bootstrapSchemaAndRoles(upgradeCfg, resetSchemas = false)
            DatabasePool.preProvisionPeriods(upgradeCfg, listOf(PeriodId("2026-01"), PeriodId("2026-11")))
            CpaAuditSchemaBootstrap.applyMigration(upgradeCpaCfg)
            OnboardingDatabaseBootstrap.applyForwardMigrations(upgradeCfg)
            val v4Rep = WebWorkbenchDatabaseBootstrap.applyForwardMigrations(upgradeCfg, targetMaxVersion = 4)
            assertEquals(4, v4Rep.newlyApplied.size)

            val upPool = DatabasePool.createPool(upgradeCfg, upgradeCfg.writerRole, upgradeCfg.writerPassword, "wb-upg-writer", maxPoolSize = 4)
            upgradePool = upPool
            val upWriteGate = WriteGate(upPool)

            // Seed tenant entityA in upgrade DB with maker, reviewer, auditor seats + opening balance + sealed PII bucket.
            val eid = entityA.value
            val holdIso = "2026-01-01T00:00:00Z"
            val leRowId = UUID.randomUUID()
            val cpRowId = UUID.randomUUID()
            val itemRowId = UUID.randomUUID()
            val pJanRowId = UUID.randomUUID()
            val pNovRowId = UUID.randomUUID()
            val seatCompartments = listOf("FINANCE", "GOV")
            val leExt = mapOf("biz_reg_no" to "110-81-77001")
            val leAttr = mapOf("company_name_ko" to "(주)업그레이드테스트")
            val cpExt = mapOf("biz_reg_no" to "220-81-77002")
            val cpAttr = mapOf("is_related_party" to false, "relationship_kind" to "UNRELATED")
            val itemAttr = mapOf("inventory_account" to "14600", "cogs_account" to "50100", "valuation_method" to "MOVING_AVG")
            val reqPacks = listOf("vendor.onboarding.v1")
            val upSeats = listOf(
                SeatSeed("SEAT_MAKER_CG4", "MAKER_CG4", emptyList(), "hold_upg_maker", "pers_maker_cg4", "pkey_maker_cg4", "hw_maker_cg4"),
                SeatSeed("SEAT_REVIEWER_CG4", "REVIEWER_CG4", emptyList(), "hold_upg_reviewer", "pers_reviewer_cg4", "pkey_reviewer_cg4", "hw_reviewer_cg4"),
                SeatSeed("SEAT_SW01_AUDITOR_CG4", "SW01_AUDITOR_CG4", listOf("SW01_AUDITOR"), "hold_upg_auditor", "pers_auditor_cg4", "pkey_auditor_cg4", "hw_auditor_cg4"),
            )
            val sRowIds = upSeats.associate { it.holdingId to UUID.randomUUID() }
            val hRowIds = upSeats.associate { it.holdingId to UUID.randomUUID() }

            upPool.connection.use { conn ->
                conn.autoCommit = false
                conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING").use { ps ->
                    ps.setString(1, eid); ps.executeUpdate()
                }
                conn.prepareStatement("INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, functional_minor_unit_scale, external_reg_ids_json, iana_timezone, fiscal_year_end_mmdd, required_packs, attributes_json, valid_from_seq) VALUES (?, ?, 'KR', 'KRW', 0, ?::jsonb, 'Asia/Seoul', '12-31', ?, ?::jsonb, 0)").use { ps ->
                    ps.setObject(1, leRowId); ps.setString(2, eid); ps.setString(3, CanonicalJson.serialize(leExt))
                    ps.setArray(4, conn.createArrayOf("text", reqPacks.toTypedArray())); ps.setString(5, CanonicalJson.serialize(leAttr)); ps.executeUpdate()
                }
                conn.prepareStatement("INSERT INTO t1_book (row_id, entity_id, book_id, book_kind, currency_code, valid_from_seq) VALUES (?, ?, 'STATUTORY', 'STATUTORY', 'KRW', 0)").use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.executeUpdate()
                }
                for ((pRid, pid, sOn, eOn) in listOf(listOf(pJanRowId, "2026-01", "2026-01-01", "2026-01-31"), listOf(pNovRowId, "2026-11", "2026-11-01", "2026-11-30"))) {
                    conn.prepareStatement("INSERT INTO period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?, ?, 'STATUTORY', ?, ?::date, ?::date, 'OPEN', 0)").use { ps ->
                        ps.setObject(1, pRid as UUID); ps.setString(2, eid); ps.setString(3, pid as String); ps.setString(4, sOn as String); ps.setString(5, eOn as String); ps.executeUpdate()
                    }
                }
                for (s in upSeats) {
                    conn.prepareStatement("INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, ?, ?, ?, 'INDIVIDUAL_SEAT', ?, ?, 'ACTIVE', 0)").use { ps ->
                        ps.setObject(1, sRowIds.getValue(s.holdingId)); ps.setString(2, s.seatId); ps.setString(3, eid); ps.setString(4, s.seatCode)
                        ps.setArray(5, conn.createArrayOf("text", seatCompartments.toTypedArray())); ps.setArray(6, conn.createArrayOf("text", s.roleTags.toTypedArray())); ps.executeUpdate()
                    }
                    conn.prepareStatement("INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, ?, 'ACTIVE', 0)").use { ps ->
                        ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.setString(3, s.personTokenId); ps.setString(4, s.principalKeyId); ps.setString(5, s.hwKeyId); ps.executeUpdate()
                    }
                    conn.prepareStatement("INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, ?, ?, ?, ?, ?, 'PRIMARY', ?, 0)").use { ps ->
                        ps.setObject(1, hRowIds.getValue(s.holdingId)); ps.setString(2, s.holdingId); ps.setString(3, eid); ps.setString(4, s.seatId)
                        ps.setString(5, s.personTokenId); ps.setString(6, s.principalKeyId); ps.setTimestamp(7, Timestamp.from(Instant.parse(holdIso))); ps.executeUpdate()
                    }
                }
                conn.prepareStatement("INSERT INTO t1_counterparty (row_id, entity_id, party_id, canonical_name, external_reg_ids_json, alias_names, party_roles, attributes_json, valid_from_seq) VALUES (?, ?, 'V-HANBIT-01', '(주)한빛부품', ?::jsonb, ARRAY[]::TEXT[], ARRAY['VENDOR'], ?::jsonb, 0)").use { ps ->
                    ps.setObject(1, cpRowId); ps.setString(2, eid); ps.setString(3, CanonicalJson.serialize(cpExt)); ps.setString(4, CanonicalJson.serialize(cpAttr)); ps.executeUpdate()
                }
                conn.prepareStatement("INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (?, 'SKU_UPG_01', ?, 'SKU-UPG-01', 'EA', 0, ?::jsonb, 0)").use { ps ->
                    ps.setObject(1, itemRowId); ps.setString(2, eid); ps.setString(3, CanonicalJson.serialize(itemAttr)); ps.executeUpdate()
                }
                PiiVault.upsertPersonPii(conn, entityA, "CONTACT", "합성업그레이드", "SYNTH-RRN-UPG-01", "pii_upg_contact")
                conn.prepareStatement(
                    """
                    INSERT INTO entitlement_module (
                        row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                        activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq
                    ) VALUES (?, ?, 'P2P_AP_VOUCHER_SHADOW', 'vendor.onboarding.v1', 'SBS_ERP_GL', 'SEAT_REVIEWER_CG4',
                              'LIVE', 'INTERNAL_STATE', 'RUNG_2_DRAFT', 'ORACLE_ELIGIBLE', TRUE, 0)
                    """.trimIndent(),
                ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.executeUpdate() }
                conn.commit()
            }

            val t0 = Instant.parse("2026-01-01T00:00:00Z")
            var sec = 10L
            fun commitUpGov(rt: String, payload: Map<String, Any?>) {
                sec += 10L
                upWriteGate.submit(
                    SubmitBundle(
                        entityId = entityA, actor = reviewerActor, packId = "sys.core", moduleId = "CORE",
                        recordType = rt, occurredOn = LocalDate.of(2026, 1, 1), attributedPeriod = PeriodId("2026-01"),
                        compartmentId = "GOV", payload = payload, nowUtc = t0.plusSeconds(sec),
                    ),
                )
            }
            commitUpGov("sys.legal_entity", mapOf("row_id" to leRowId.toString(), "entity_id" to eid, "jurisdiction_code" to "KR", "functional_currency" to "KRW", "functional_minor_unit_scale" to 0L, "external_reg_ids_json" to leExt, "iana_timezone" to "Asia/Seoul", "fiscal_year_end_mmdd" to "12-31", "required_packs" to reqPacks, "attributes_json" to leAttr, "valid_from_seq" to 0L, "valid_to_seq" to null))
            for (s in upSeats) {
                commitUpGov("sys.org_seat", mapOf("row_id" to sRowIds.getValue(s.holdingId).toString(), "seat_id" to s.seatId, "seat_code" to s.seatCode, "seat_kind" to "INDIVIDUAL_SEAT", "compartment_ids" to seatCompartments, "role_tags" to s.roleTags, "status" to "ACTIVE", "valid_from_seq" to 0L, "valid_to_seq" to null))
                commitUpGov("sys.org_seat_holding", mapOf("row_id" to hRowIds.getValue(s.holdingId).toString(), "holding_id" to s.holdingId, "seat_id" to s.seatId, "person_token_id" to s.personTokenId, "principal_key_id" to s.principalKeyId, "holding_type" to "PRIMARY", "effective_from_utc" to holdIso, "valid_to_utc" to null, "valid_from_seq" to 0L, "valid_to_seq" to null))
            }
            commitUpGov("sys.counterparty", mapOf("row_id" to cpRowId.toString(), "party_id" to "V-HANBIT-01", "external_reg_ids_json" to cpExt, "canonical_name" to "(주)한빛부품", "alias_names" to emptyList<String>(), "party_roles" to listOf("VENDOR"), "bank_master_ref" to null, "attributes_json" to cpAttr, "valid_from_seq" to 0L, "valid_to_seq" to null))
            commitUpGov("sys.item", mapOf("row_id" to itemRowId.toString(), "item_id" to "SKU_UPG_01", "sku_code" to "SKU-UPG-01", "unit_of_measure" to "EA", "unit_scale" to 0L, "attributes_json" to itemAttr, "valid_from_seq" to 0L, "valid_to_seq" to null))
            for ((pRid, pid, sOn, eOn) in listOf(listOf(pJanRowId, "2026-01", "2026-01-01", "2026-01-31"), listOf(pNovRowId, "2026-11", "2026-11-01", "2026-11-30"))) {
                commitUpGov("sys.period_transition", mapOf("row_id" to (pRid as UUID).toString(), "book_id" to "STATUTORY", "period_id" to (pid as String), "start_on" to (sOn as String), "end_on" to (eOn as String), "state" to "OPEN", "closed_at_seq" to null, "valid_from_seq" to 0L, "valid_to_seq" to null))
            }
            sec += 10L
            upWriteGate.submit(
                SubmitBundle(
                    entityId = entityA, actor = reviewerActor, packId = "vendor.onboarding.v1", moduleId = "P2P_AP_VOUCHER_SHADOW",
                    recordType = "gl.opening_balance_rp06a", occurredOn = LocalDate.of(2026, 1, 1), attributedPeriod = PeriodId("2026-01"),
                    compartmentId = "FINANCE", uiLaneLabel = "DIRECT", payload = mapOf("opening" to "RP06A_UPG_2026"),
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "10300", amount = MinorAmount(20_000_000L, "KRW", 0), isCashLeg = true),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "31100", amount = MinorAmount(-20_000_000L, "KRW", 0)),
                    ),
                    nowUtc = t0.plusSeconds(sec),
                ),
            )
            upPool.connection.use { conn ->
                conn.autoCommit = false
                PiiVault.recordReadAccess(
                    conn = conn,
                    entityId = entityA,
                    actor = reviewerActor,
                    targetKind = "PERSON_PII",
                    targetIds = listOf("pii_upg_contact"),
                    piiVaultRefs = listOf("pii_upg_contact"),
                    accessAction = "VIEW",
                    reasonCode = "UPG_AUDIT",
                    nowUtc = Instant.parse("2026-11-02T08:05:00Z"),
                )
                conn.commit()
            }
            upPool.connection.use { conn ->
                conn.autoCommit = true
                conn.prepareStatement("SELECT DISTINCT sealed_hour_bucket FROM pii_vault.read_access_log WHERE entity_id = ?").use { ps ->
                    ps.setString(1, eid)
                    ps.executeQuery().use { rs -> while (rs.next()) upWriteGate.sealReadAccessHour(entityA, rs.getString(1)) }
                }
            }

            // 2. Insert real V004-era rows in ALL 5 stages BEFORE V005 is applied!
            val legJson = """[{"voucher_no":"V004-LEG-1","posting_date":"2026-11-15","account_code":"50100","account_name":"상품매입","counterparty_code":"V-HANBIT-01","signed_amount_krw":500000,"debit_krw":500000,"credit_krw":0,"memo":"v004"},{"voucher_no":"V004-LEG-1","posting_date":"2026-11-15","account_code":"25100","account_name":"외상매입금","counterparty_code":"V-HANBIT-01","signed_amount_krw":-500000,"debit_krw":0,"credit_krw":500000,"memo":"v004"}]"""
            val diffJson = """[{"voucher_no":"V004-LEG-1","posting_date":"2026-11-15","account_code":"50100","counterparty_code":"V-HANBIT-01","os_net_krw":500000,"incumbent_net_krw":500000,"delta_krw":0,"status":"MATCHED"},{"voucher_no":"V004-LEG-1","posting_date":"2026-11-15","account_code":"25100","counterparty_code":"V-HANBIT-01","os_net_krw":-500000,"incumbent_net_krw":-500000,"delta_krw":0,"status":"MATCHED"}]"""
            val legacySourceDocId = UUID.randomUUID()
            val legacyDraftReadyId = UUID.randomUUID()
            val legacyDiffReadyId = UUID.randomUUID()
            val legacySignedId = UUID.randomUUID()
            val legacySw01Id = UUID.randomUUID()

            upPool.connection.use { conn ->
                conn.autoCommit = false
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, eid)
                fun insertV004Row(
                    id: UUID,
                    stage: String,
                    draft: String?,
                    diff: String?,
                    reviewerSeat: String? = null,
                    reviewerDec: String? = null,
                    b1Ref: UUID? = null,
                    t3Ref: UUID? = null,
                    sw01Verdict: String? = null,
                    sw01Manifest: String? = null,
                    sw01Passed: Int? = null,
                    sw01Total: Int? = null,
                    sw01Receipt: String? = null,
                ) {
                    conn.prepareStatement(
                        """
                        INSERT INTO web_workbench.shadow_workflow_case (
                            case_id, entity_id, workflow_code, source_format, source_file_name, source_sha256,
                            stage, total_debit_krw, total_credit_krw, voucher_count, normalized_lines_json,
                            draft_json, diff_json, diff_exception_count,
                            reviewer_seat_id, reviewer_decision, signed_b1_ref, signed_t3_ref,
                            sw01_verdict, sw01_manifest_sha256, sw01_checks_passed, sw01_checks_total, sw01_receipt_json
                        ) VALUES (?, ?, 'P2P_AP_VOUCHER_SHADOW', 'CSV', ?, ?, ?, 500000, 500000, 1, ?::jsonb,
                                  ?::jsonb, ?::jsonb, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb)
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, id)
                        ps.setString(2, eid)
                        ps.setString(3, "legacy_${stage.lowercase()}.csv")
                        ps.setString(4, CanonicalJson.sha256Tagged("v004-$stage-$id"))
                        ps.setString(5, stage)
                        ps.setString(6, legJson)
                        ps.setString(7, draft)
                        ps.setString(8, diff)
                        ps.setString(9, reviewerSeat)
                        ps.setString(10, reviewerDec)
                        ps.setObject(11, b1Ref)
                        ps.setObject(12, t3Ref)
                        ps.setString(13, sw01Verdict)
                        ps.setString(14, sw01Manifest)
                        if (sw01Passed != null) ps.setInt(15, sw01Passed) else ps.setNull(15, java.sql.Types.INTEGER)
                        if (sw01Total != null) ps.setInt(16, sw01Total) else ps.setNull(16, java.sql.Types.INTEGER)
                        ps.setString(17, sw01Receipt)
                        ps.executeUpdate()
                    }
                }
                insertV004Row(legacySourceDocId, "SOURCE_DOC", null, null)
                insertV004Row(legacyDraftReadyId, "DRAFT_READY", legJson, null)
                insertV004Row(legacyDiffReadyId, "DIFF_READY", legJson, diffJson)
                insertV004Row(legacySignedId, "REVIEWER_SIGNED", legJson, diffJson, "SEAT_REVIEWER_CG4", "ACCEPT_OS_DRAFT", UUID.randomUUID(), UUID.randomUUID())
                insertV004Row(legacySw01Id, "SW01_VERIFIED", legJson, diffJson, "SEAT_REVIEWER_CG4", "ACCEPT_OS_DRAFT", UUID.randomUUID(), UUID.randomUUID(), "PASS", "sha256:" + "d".repeat(64), 9, 9, """{"verdict":"PASS"}""")
                conn.commit()
            }

            // 3. Apply V005 over populated V004 DB -> MUST succeed with zero SQLSTATE 23514 & zero errors!
            val v5Rep = WebWorkbenchDatabaseBootstrap.applyForwardMigrations(upgradeCfg)
            assertEquals(1, v5Rep.newlyApplied.size)
            assertEquals("V005__web_workbench_cg4_hardening", v5Rep.newlyApplied.single().migrationId)

            val upService = WebWorkbenchService(
                writerPool = upPool,
                writeGate = upWriteGate,
                cpaCfg = upgradeCpaCfg,
                scopeConfig = Firm1ShadowScopeConfig(allowedEntityId = entityA, allowedFormat = Sw00InputFormat.CSV),
                localScrubberSalt = localSalt,
                sw01ArtifactRoot = upgradeSw01Dir,
            )

            // 4. Verify pre-V005 SOURCE_DOC row advances cleanly through Stages 2 -> 3 -> 4 -> 5 (SW01 PASS)!
            val srcLoaded = upService.loadCaseOrThrow(legacySourceDocId)
            assertTrue(srcLoaded.makerSeatId.orEmpty().startsWith("LEGACY_V004_MAKER_SEAT:"))
            val srcDraft = upService.stage2GenerateDraft(legacySourceDocId, actor = makerActor)
            assertEquals(WorkbenchStage.DRAFT_READY, srcDraft.stage)
            val srcDiff = upService.stage3ComputeIncumbentDiff(legacySourceDocId, sampleCsv("V004-LEG-1", amount = 500_000L), actor = makerActor)
            assertEquals(1, srcDiff.diffRevision)
            val srcSigned = upService.stage4SubmitReviewerDecision(
                caseId = legacySourceDocId,
                reviewerActor = reviewerActor,
                decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                rationaleNote = "Pre-V005 SOURCE_DOC completed after V005 upgrade",
                expectedDiffSha256 = assertNotNull(srcDiff.diffSha256),
                expectedDiffRevision = srcDiff.diffRevision,
                stepUpProof = consumeStepUp(reviewerSession, srcDiff),
            )
            assertEquals(WorkbenchStage.REVIEWER_SIGNED, srcSigned.stage)
            val (srcVerified, srcReport) = upService.stage5VerifySw01Receipt(legacySourceDocId, auditorActor = auditorActor)
            assertEquals("PASS", srcVerified.sw01Verdict)
            assertEquals(srcReport.checksTotal, srcReport.checksPassed)

            // 5. Verify pre-V005 DIFF_READY row (with backfilled diff_sha256 & legacy maker) completes Stages 4 -> 5 cleanly!
            val diffLoaded = upService.loadCaseOrThrow(legacyDiffReadyId)
            assertEquals(1, diffLoaded.diffRevision)
            assertTrue(assertNotNull(diffLoaded.diffSha256).startsWith("sha256:"))
            val diffSigned = upService.stage4SubmitReviewerDecision(
                caseId = legacyDiffReadyId,
                reviewerActor = reviewerActor,
                decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                rationaleNote = "Pre-V005 DIFF_READY signed after V005 upgrade",
                expectedDiffSha256 = diffLoaded.diffSha256!!,
                expectedDiffRevision = diffLoaded.diffRevision,
                stepUpProof = consumeStepUp(reviewerSession, diffLoaded),
            )
            assertEquals(WorkbenchStage.REVIEWER_SIGNED, diffSigned.stage)
            val (diffVerified, diffReport) = upService.stage5VerifySw01Receipt(legacyDiffReadyId, auditorActor = auditorActor)
            assertEquals("PASS", diffVerified.sw01Verdict)
            assertEquals(diffReport.checksTotal, diffReport.checksPassed)

            // 6. Verify pre-V005 SW01_VERIFIED row has non-null backfilled sw01_bundle_dir & sw01_verified_at_utc.
            val legacySw01Loaded = upService.loadCaseOrThrow(legacySw01Id)
            assertNotNull(legacySw01Loaded.sw01BundleDir)
            assertNotNull(legacySw01Loaded.sw01VerifiedAtUtc)
        } finally {
            upgradePool?.close()
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st -> st.execute("DROP DATABASE IF EXISTS $upgradeDb WITH (FORCE)") }
                }
            }
            upgradeSw01Dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun testPr28B03M06AndM01ChallengeNonceReplayExpiryUnregisteredKeyPureHtmlAndConcurrentCas() {
        val c1 = prepareDiffReadyCase("PR28-B03-1")
        val diffSha1 = assertNotNull(c1.diffSha256)

        // 1. PR28-B03: Default WorkbenchStepUpRegistry() with NO registered key MUST reject /step-up/challenge & /step-up (zero static-flag self-minting!)
        val emptyRegistry = WorkbenchStepUpRegistry(clock = { testClock.get() })
        WebWorkbenchServer(service, sessionRegistry, port = 0, stepUpRegistry = emptyRegistry).use { emptySrv ->
            val eBase = "http://127.0.0.1:${emptySrv.start()}"
            val chNoKey = postForm(
                "/cases/${c1.caseId}/step-up/challenge",
                mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha1, "diff_revision" to "1"),
                session = reviewerSession,
                targetBaseUrl = eBase,
            )
            assertEquals(403, chNoKey.statusCode())
            assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(chNoKey.body()).path("error_code").asText())

            val suNoKey = postForm(
                "/cases/${c1.caseId}/step-up",
                mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha1, "diff_revision" to "1", "challenge_nonce" to "any", "step_up_assertion" to "AAAA"),
                session = reviewerSession,
                targetBaseUrl = eBase,
            )
            assertEquals(403, suNoKey.statusCode())
            assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(suNoKey.body()).path("error_code").asText())
        }

        // 2. PR28-M06: Pure-HTML GET /cases/{id} renders single-use challenge nonce, payload, and step_up_assertion input with 0 <script>!
        val pageHtml = getPage("/cases/${c1.caseId}", session = reviewerSession).body()
        assertFalse(pageHtml.contains("<script", ignoreCase = true))
        assertTrue(pageHtml.contains("""data-testid="step-up-challenge-nonce""""))
        assertTrue(pageHtml.contains("""data-testid="step-up-challenge-payload""""))
        assertTrue(pageHtml.contains("""name="step_up_assertion" data-testid="input-step-up-assertion" required"""))
        val nonceRx = Regex("""<input\s+type="hidden"\s+name="challenge_nonce"\s+value="([0-9a-f]{64})"\s*/>""")
        val expRx = Regex("""<input\s+type="hidden"\s+name="challenge_expires_at_utc"\s+value="([^"]+)"\s*/>""")
        val pageNonce = assertNotNull(nonceRx.find(pageHtml)?.groupValues?.get(1), "GET /cases/{id} must embed 64-hex challenge_nonce")
        val pageExpires = Instant.parse(assertNotNull(expRx.find(pageHtml)?.groupValues?.get(1)))

        // 3. PR28-B03: Sign page challenge once -> succeeds (200); replaying captured assertion with SAME nonce -> 403; replaying with FRESH nonce -> 403!
        val capturedAssertion = signStepUpAssertion(
            registry = stepUpRegistry,
            session = reviewerSession,
            caseId = c1.caseId,
            diffSha256 = diffSha1,
            diffRevision = 1,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            challengeNonce = pageNonce,
            challengeExpiresAtUtc = pageExpires,
        )
        val firstMint = postForm(
            "/cases/${c1.caseId}/step-up",
            mapOf(
                "decision" to "ACCEPT_OS_DRAFT",
                "diff_sha256" to diffSha1,
                "diff_revision" to "1",
                "challenge_nonce" to pageNonce,
                "step_up_assertion" to capturedAssertion,
            ),
            session = reviewerSession,
        )
        assertEquals(200, firstMint.statusCode(), "First step-up mint failed: ${firstMint.body()}")

        val replaySameNonce = postForm(
            "/cases/${c1.caseId}/step-up",
            mapOf(
                "decision" to "ACCEPT_OS_DRAFT",
                "diff_sha256" to diffSha1,
                "diff_revision" to "1",
                "challenge_nonce" to pageNonce,
                "step_up_assertion" to capturedAssertion,
            ),
            session = reviewerSession,
        )
        assertEquals(403, replaySameNonce.statusCode(), "PR28-B03: Replaying captured assertion with same nonce must fail 403")
        assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(replaySameNonce.body()).path("error_code").asText())

        val freshCh = postForm(
            "/cases/${c1.caseId}/step-up/challenge",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha1, "diff_revision" to "1"),
            session = reviewerSession,
        )
        val freshNonce = CanonicalJson.mapper.readTree(freshCh.body()).path("challenge_nonce").asText()
        val replayFreshNonce = postForm(
            "/cases/${c1.caseId}/step-up",
            mapOf(
                "decision" to "ACCEPT_OS_DRAFT",
                "diff_sha256" to diffSha1,
                "diff_revision" to "1",
                "challenge_nonce" to freshNonce,
                "step_up_assertion" to capturedAssertion,
            ),
            session = reviewerSession,
        )
        assertEquals(403, replayFreshNonce.statusCode(), "PR28-B03: Replaying captured assertion against new nonce must fail 403")

        // 4. Expired challenge nonce (+121s) -> 403!
        val expCh = stepUpRegistry.issueChallenge(reviewerSession, c1.caseId, diffSha1, 1, ReviewerDecisionKind.ACCEPT_OS_DRAFT)
        val expAssertion = signStepUpAssertion(stepUpRegistry, reviewerSession, c1.caseId, diffSha1, 1, ReviewerDecisionKind.ACCEPT_OS_DRAFT, expCh.challengeNonce, expCh.expiresAtUtc)
        testClock.set(testClock.get().plusSeconds(121L))
        val expResp = postForm(
            "/cases/${c1.caseId}/step-up",
            mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha1, "diff_revision" to "1", "challenge_nonce" to expCh.challengeNonce, "step_up_assertion" to expAssertion),
            session = reviewerSession,
        )
        assertEquals(403, expResp.statusCode(), "PR28-B03: Expired challenge must fail 403")

        // 5. Concurrent 2-thread submit of SAME valid (challenge_nonce, assertion) -> strictly [200, 403]!
        val concCh = stepUpRegistry.issueChallenge(reviewerSession, c1.caseId, diffSha1, 1, ReviewerDecisionKind.ACCEPT_OS_DRAFT)
        val concAssertion = signStepUpAssertion(stepUpRegistry, reviewerSession, c1.caseId, diffSha1, 1, ReviewerDecisionKind.ACCEPT_OS_DRAFT, concCh.challengeNonce, concCh.expiresAtUtc)
        val exec = Executors.newFixedThreadPool(2)
        try {
            val ready1 = CountDownLatch(2)
            val go1 = CountDownLatch(1)
            val chFutures = (1..2).map {
                exec.submit<Pair<Int, String>> {
                    ready1.countDown()
                    go1.await()
                    val r = postForm(
                        "/cases/${c1.caseId}/step-up",
                        mapOf("decision" to "ACCEPT_OS_DRAFT", "diff_sha256" to diffSha1, "diff_revision" to "1", "challenge_nonce" to concCh.challengeNonce, "step_up_assertion" to concAssertion),
                        session = reviewerSession,
                    )
                    r.statusCode() to r.body()
                }
            }
            ready1.await()
            go1.countDown()
            val chResults = chFutures.map { it.get() }
            assertEquals(listOf(200, 403), chResults.map { it.first }.sorted(), "PR28-B03: Concurrent challenge replay must yield [200, 403]")
            val winningToken = CanonicalJson.mapper.readTree(chResults.single { it.first == 200 }.second).path("step_up_token").asText()

            // 6. PR28-m01: Concurrent 2-thread submit of SAME valid step_up_token on /review -> strictly [200, 403]!
            val ready2 = CountDownLatch(2)
            val go2 = CountDownLatch(1)
            val tokFutures = (1..2).map { idx ->
                exec.submit<Int> {
                    ready2.countDown()
                    go2.await()
                    postForm(
                        "/cases/${c1.caseId}/review",
                        mapOf("decision" to "ACCEPT_OS_DRAFT", "rationale" to "Concurrent token #$idx", "diff_sha256" to diffSha1, "diff_revision" to "1", "step_up_token" to winningToken),
                        session = reviewerSession,
                    ).statusCode()
                }
            }
            ready2.await()
            go2.countDown()
            assertEquals(listOf(200, 403), tokFutures.map { it.get() }.sorted(), "PR28-m01: Concurrent same step_up_token must yield strictly [200, 403]")
        } finally {
            exec.shutdownNow()
        }
    }

    @Test
    fun testPr28M01UnauthenticatedContentLengthFloodAndIncompleteHeaderSlowlorisDoNotHang() {
        WebWorkbenchServer(
            service = service,
            sessionRegistry = sessionRegistry,
            port = 0,
            stepUpRegistry = stepUpRegistry,
            bodyReadTimeoutMs = 300L,
        ).use { dosServer ->
            val dPort = dosServer.start()
            val dBase = "http://127.0.0.1:$dPort"

            // Part A: 10 unauthenticated POST /cases/upload with Content-Length: 50000 and 0 body bytes (> 8 workers!).
            // Early 401 sets Connection: close + drainAmount=0 so workers return immediately without blocking in drain()!
            val unauthFloodSockets = (1..10).map {
                Socket("127.0.0.1", dPort).also { sock ->
                    sock.soTimeout = 3_000
                    val raw = buildString {
                        append("POST /cases/upload HTTP/1.1\r\n")
                        append("Host: 127.0.0.1:$dPort\r\n")
                        append("Accept: application/json\r\n")
                        append("Content-Type: text/csv; charset=utf-8\r\n")
                        append("Content-Length: 50000\r\n")
                        append("\r\n")
                    }
                    sock.getOutputStream().write(raw.toByteArray(StandardCharsets.UTF_8))
                    sock.getOutputStream().flush()
                }
            }
            try {
                // Verify each unauthenticated flood socket receives HTTP 401 with Connection: close quickly, and GET / responds < 1s!
                for (sock in unauthFloodSockets) {
                    val buf = ByteArray(2048)
                    val n = sock.getInputStream().read(buf)
                    assertTrue(n > 0, "PR28-M01: Expected immediate 401 response")
                    val text = String(buf, 0, n, StandardCharsets.UTF_8)
                    assertTrue(text.startsWith("HTTP/1.1 401"), "Expected 401, got: ${text.lineSequence().firstOrNull()}")
                    assertTrue(text.lowercase().contains("connection: close"), "PR28-M01: Early 401 must emit Connection: close, got: $text")
                }
                val startNs = System.nanoTime()
                val okAfterUnauth = getPage("/", session = reviewerSession, targetBaseUrl = dBase)
                val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                assertEquals(200, okAfterUnauth.statusCode())
                assertTrue(elapsedMs < 2_000L, "PR28-M01: GET / must stay fast after 10 unauth Content-Length floods (took ${elapsedMs}ms)")
            } finally {
                unauthFloodSockets.forEach { s -> runCatching { s.close() } }
            }

            // Part B: 10 incomplete-header slowloris sockets (> 8 workers!) held open without trailing CRLF!
            // JDK transport maxReqTime=2s + timerMillis=250ms reaps stalled header readers so GET / succeeds cleanly!
            val slowlorisSockets = (1..10).map {
                Socket("127.0.0.1", dPort).also { sock ->
                    val partial = "POST /cases/upload HTTP/1.1\r\nHost: 127.0.0.1:$dPort\r\nX-Slowloris: 1\r\n"
                    sock.getOutputStream().write(partial.toByteArray(StandardCharsets.UTF_8))
                    sock.getOutputStream().flush()
                }
            }
            try {
                val okAfterSlowloris = getPage("/", session = reviewerSession, targetBaseUrl = dBase)
                assertEquals(200, okAfterSlowloris.statusCode(), "PR28-M01: GET / must recover and return 200 after 10 incomplete-header sockets")
            } finally {
                slowlorisSockets.forEach { s -> runCatching { s.close() } }
            }
        }
    }

    @Test
    fun testPr28M02M03M04M05AndM03MinorHardeningRegressions() {
        // =========================================================================
        // PR28-M02: Post-commit failure MUST NOT delete the committed SW01 bundle directory on disk!
        // =========================================================================
        val m02Root = Files.createTempDirectory("os-wb-pr28-m02-")
        try {
            val m02Service = WebWorkbenchService(
                writerPool = writerPool, writeGate = writeGate, cpaCfg = cpaCfg,
                scopeConfig = Firm1ShadowScopeConfig(allowedEntityId = entityA, allowedFormat = Sw00InputFormat.CSV),
                localScrubberSalt = localSalt, sw01ArtifactRoot = m02Root,
            )
            val m02Csv = sampleCsv("PR28-M02-1")
            val m02Case = m02Service.stage1UploadSourceDoc(entityA, "m02.csv", m02Csv, makerActor = makerActor)
            m02Service.stage2GenerateDraft(m02Case.caseId, actor = makerActor)
            val m02Diff = m02Service.stage3ComputeIncumbentDiff(m02Case.caseId, m02Csv, actor = makerActor)
            m02Service.stage4SubmitReviewerDecision(
                caseId = m02Case.caseId,
                reviewerActor = reviewerActor,
                decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                rationaleNote = "PR28-M02 post-commit safety test",
                expectedDiffSha256 = assertNotNull(m02Diff.diffSha256),
                expectedDiffRevision = m02Diff.diffRevision,
                stepUpProof = consumeStepUp(reviewerSession, m02Diff),
            )
            assertFailsWith<IllegalStateException> {
                m02Service.stage5VerifySw01ReceiptInternal(
                    caseId = m02Case.caseId,
                    auditorActor = auditorActor,
                    postCommitTestHook = { throw IllegalStateException("Simulated post-commit hiccup") },
                )
            }
            val committedCase = m02Service.loadCaseOrThrow(m02Case.caseId)
            assertEquals(WorkbenchStage.SW01_VERIFIED, committedCase.stage)
            val committedDir = Path.of(assertNotNull(committedCase.sw01BundleDir))
            assertTrue(Files.exists(committedDir.resolve("exit_manifest_v1.json")), "PR28-M02: Post-commit error must NEVER delete committed SW01 bundle")
        } finally {
            m02Root.toFile().deleteRecursively()
        }

        // =========================================================================
        // PR28-M03: Immutable draft_json, frozen diff_json/diff_exception_count during signing, draft_json bound in diff_sha256,
        // and tightened SW01 CHECK constraint (verdict='PASS', checks_total > 0, checks_passed = checks_total)!
        // =========================================================================
        assertNotEquals(
            service.computeBoundDiffSha256("""[{"a":1}]""", """[]""", 0),
            service.computeBoundDiffSha256("""[{"a":2}]""", """[]""", 0),
            "PR28-M03: diff_sha256 must cryptographically bind draft_json",
        )
        val m03Case = prepareDiffReadyCase("PR28-M03-1")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)

            val spDraft = conn.setSavepoint()
            val draftMutErr = assertFailsWith<SQLException> {
                conn.prepareStatement("UPDATE web_workbench.shadow_workflow_case SET draft_json = '[]'::jsonb, diff_revision = diff_revision + 1 WHERE case_id = ? AND entity_id = ?").use { ps ->
                    ps.setObject(1, m03Case.caseId); ps.setString(2, entityA.value); ps.executeUpdate()
                }
            }
            assertTrue(draftMutErr.message.orEmpty().contains("ERR_WORKBENCH_DRAFT_IMMUTABLE"), "Unexpected: ${draftMutErr.message}")
            conn.rollback(spDraft)

            val spDiffMut = conn.setSavepoint()
            val diffMutErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    UPDATE web_workbench.shadow_workflow_case
                    SET stage = 'REVIEWER_SIGNED', diff_json = '[]'::jsonb, diff_exception_count = 99,
                        reviewer_seat_id = 'SEAT_REVIEWER_CG4', reviewer_person_token_id = 'pers_reviewer_cg4',
                        reviewer_principal_key_id = 'pkey_reviewer_cg4', reviewer_decision = 'ACCEPT_OS_DRAFT',
                        signed_b1_ref = ?, signed_t3_ref = ?
                    WHERE case_id = ? AND entity_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setObject(2, UUID.randomUUID())
                    ps.setObject(3, m03Case.caseId); ps.setString(4, entityA.value); ps.executeUpdate()
                }
            }
            assertTrue(diffMutErr.message.orEmpty().contains("ERR_WORKBENCH_DIFF_STALE"), "Unexpected: ${diffMutErr.message}")
            conn.rollback(spDiffMut)
            conn.rollback()
        }

        // Advance m03Case to REVIEWER_SIGNED and prove SW01_VERIFIED rejects verdict='FAIL' or checks_passed < checks_total (SQLSTATE 23514)!
        val m03Signed = service.stage4SubmitReviewerDecision(
            caseId = m03Case.caseId,
            reviewerActor = reviewerActor,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            rationaleNote = "PR28-M03 sw01 check constraint test",
            expectedDiffSha256 = assertNotNull(m03Case.diffSha256),
            expectedDiffRevision = m03Case.diffRevision,
            stepUpProof = consumeStepUp(reviewerSession, m03Case),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)
            for ((verdict, passed, total) in listOf(Triple("FAIL", 9, 9), Triple("PASS", 8, 9), Triple("PASS", 0, 0))) {
                val sp = conn.setSavepoint()
                val ex = assertFailsWith<SQLException>("PR28-M03 CHECK must reject ($verdict, $passed/$total)") {
                    conn.prepareStatement(
                        """
                        UPDATE web_workbench.shadow_workflow_case
                        SET stage = 'SW01_VERIFIED', sw01_verdict = ?, sw01_manifest_sha256 = ?,
                            sw01_bundle_dir = '/tmp/bad', sw01_verified_at_utc = now(),
                            sw01_checks_passed = ?, sw01_checks_total = ?, sw01_receipt_json = '{}'::jsonb
                        WHERE case_id = ? AND entity_id = ?
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, verdict); ps.setString(2, "sha256:" + "e".repeat(64))
                        ps.setInt(3, passed); ps.setInt(4, total)
                        ps.setObject(5, m03Signed.caseId); ps.setString(6, entityA.value); ps.executeUpdate()
                    }
                }
                assertEquals("23514", ex.sqlState, "Expected 23514 for ($verdict, $passed/$total), got: ${ex.message}")
                conn.rollback(sp)
            }
            conn.rollback()
        }

        // =========================================================================
        // PR28-M04: SW01 bundle attestation checks primary ref membership, event metadata, exact leg multiset, and 0 legs on FLAG_EXCEPTION!
        // =========================================================================
        val (m03Verified, _) = service.stage5VerifySw01Receipt(m03Signed.caseId, auditorActor = auditorActor)
        val origBundlePath = Path.of(assertNotNull(m03Verified.sw01BundleDir))

        // 1. Primary (signedB1Ref, signedT3Ref) omitted from signedCommitRefs -> rejected!
        val missingPrimaryView = m03Verified.copy(signedCommitRefs = listOf(SignedCommitRefDto(UUID.randomUUID(), UUID.randomUUID(), "2026-11-15")))
        assertEquals(
            "ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING",
            assertFailsWith<WebWorkbenchError> { service.verifySw01BundleAttestsCaseRefs(origBundlePath, missingPrimaryView, 2026) }.code,
        )

        // 2. Tamper ledger leg functional_amount on m03Verified's exact event_id -> exact leg multiset check fails 422!
        val tamperedDir = Files.createTempDirectory("os-wb-pr28-m04-tamper-")
        try {
            Files.list(origBundlePath).use { stream ->
                stream.forEach { src -> Files.copy(src, tamperedDir.resolve(src.fileName)) }
            }
            val legsFile = tamperedDir.resolve("b1_ledger_legs.jsonl")
            val targetEvStr = m03Verified.signedB1Ref.toString()
            val origLines = Files.readAllLines(legsFile, StandardCharsets.UTF_8)
            var mutated = false
            val tamperedLines = origLines.map { line ->
                if (!mutated && line.contains(targetEvStr) && line.contains("1000000")) {
                    mutated = true
                    line.replaceFirst("1000000", "999999")
                } else {
                    line
                }
            }
            assertTrue(mutated, "Expected to find m03Verified ledger leg line for $targetEvStr")
            Files.write(legsFile, tamperedLines, StandardCharsets.UTF_8)
            val legTamperErr = assertFailsWith<WebWorkbenchError> {
                service.verifySw01BundleAttestsCaseRefs(tamperedDir, m03Verified, 2026)
            }
            assertEquals("ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING", legTamperErr.code)
            assertTrue(legTamperErr.message.contains("multiset"), "Expected exact leg multiset mismatch, got: ${legTamperErr.message}")

            // Restore legs & tamper reviewer_decision in b1_events.jsonl -> event metadata attestation fails 422!
            Files.write(legsFile, origLines, StandardCharsets.UTF_8)
            val eventsFile = tamperedDir.resolve("b1_events.jsonl")
            val origEventLines = Files.readAllLines(eventsFile, StandardCharsets.UTF_8)
            var evMutated = false
            val tamperedEventLines = origEventLines.map { line ->
                if (!evMutated && line.contains(targetEvStr) && line.contains("ACCEPT_OS_DRAFT")) {
                    evMutated = true
                    line.replaceFirst("ACCEPT_OS_DRAFT", "FLAG_EXCEPTION")
                } else {
                    line
                }
            }
            assertTrue(evMutated, "Expected to find m03Verified event line for $targetEvStr")
            Files.write(eventsFile, tamperedEventLines, StandardCharsets.UTF_8)
            val evTamperErr = assertFailsWith<WebWorkbenchError> {
                service.verifySw01BundleAttestsCaseRefs(tamperedDir, m03Verified, 2026)
            }
            assertEquals("ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING", evTamperErr.code)
            assertTrue(evTamperErr.message.contains("reviewer_decision"), "Expected reviewer_decision mismatch, got: ${evTamperErr.message}")
        } finally {
            tamperedDir.toFile().deleteRecursively()
        }

        // 3. FLAG_EXCEPTION case + injected spurious ledger leg (with matching authority_act_id) -> rejected (must have 0 legs)!
        val flagCase = prepareDiffReadyCase("PR28-M04-FLAG")
        val flagSigned = service.stage4SubmitReviewerDecision(
            caseId = flagCase.caseId,
            reviewerActor = reviewerActor,
            decision = ReviewerDecisionKind.FLAG_EXCEPTION,
            rationaleNote = "PR28-M04 flag zero legs check",
            expectedDiffSha256 = assertNotNull(flagCase.diffSha256),
            expectedDiffRevision = flagCase.diffRevision,
            stepUpProof = consumeStepUp(reviewerSession, flagCase, ReviewerDecisionKind.FLAG_EXCEPTION),
        )
        val (flagVerified, _) = service.stage5VerifySw01Receipt(flagSigned.caseId, auditorActor = auditorActor)
        val flagTamperDir = Files.createTempDirectory("os-wb-pr28-m04-flag-")
        try {
            val flagOrig = Path.of(assertNotNull(flagVerified.sw01BundleDir))
            Files.list(flagOrig).use { stream ->
                stream.forEach { src -> Files.copy(src, flagTamperDir.resolve(src.fileName)) }
            }
            val fakeLeg = CanonicalJson.serialize(
                mapOf(
                    "entity_id" to entityA.value,
                    "event_id" to flagVerified.signedB1Ref.toString(),
                    "authority_act_id" to flagVerified.signedT3Ref.toString(),
                    "account_or_bin_id" to "50100",
                    "party_id" to "V-HANBIT-01",
                    "functional_amount" to 1000L,
                    "occurred_on" to "2026-11-15",
                ),
            ) + "\n"
            Files.writeString(flagTamperDir.resolve("b1_ledger_legs.jsonl"), fakeLeg, StandardCharsets.UTF_8, java.nio.file.StandardOpenOption.APPEND)
            val flagErr = assertFailsWith<WebWorkbenchError> {
                service.verifySw01BundleAttestsCaseRefs(flagTamperDir, flagVerified, 2026)
            }
            assertEquals("ERR_WORKBENCH_SW01_CASE_ATTESTATION_MISSING", flagErr.code)
            assertTrue(flagErr.message.contains("unexpected statutory legs for non-posting decision"), "Expected 0-leg refusal, got: ${flagErr.message}")
        } finally {
            flagTamperDir.toFile().deleteRecursively()
        }

        // =========================================================================
        // PR28-M05: Concurrent stage3ComputeIncumbentDiff returns each call's own UPDATE ... RETURNING (diff_sha256, diff_revision)!
        // =========================================================================
        val m05BaseCsv = sampleCsv("PR28-M05-1", amount = 1_000_000L)
        val m05Case = service.stage1UploadSourceDoc(entityA, "m05.csv", m05BaseCsv, makerActor = makerActor)
        service.stage2GenerateDraft(m05Case.caseId, actor = makerActor)
        val csvA = sampleCsv("PR28-M05-1", amount = 900_000L)
        val csvB = sampleCsv("PR28-M05-1", amount = 800_000L)
        val exec = Executors.newFixedThreadPool(2)
        try {
            val ready = CountDownLatch(2)
            val go = CountDownLatch(1)
            val fA = exec.submit<ShadowWorkflowCaseView> {
                ready.countDown(); go.await()
                service.stage3ComputeIncumbentDiff(m05Case.caseId, csvA, actor = makerActor)
            }
            val fB = exec.submit<ShadowWorkflowCaseView> {
                ready.countDown(); go.await()
                service.stage3ComputeIncumbentDiff(m05Case.caseId, csvB, actor = makerActor)
            }
            ready.await()
            go.countDown()
            val viewA = fA.get()
            val viewB = fB.get()
            assertEquals(setOf(1, 2), setOf(viewA.diffRevision, viewB.diffRevision), "PR28-M05: Concurrent diffs must return distinct revisions 1 and 2")
            assertNotEquals(viewA.diffSha256, viewB.diffSha256, "PR28-M05: Each call must return its own committed diff_sha256 without cross-contamination")
            assertTrue(viewA.incumbentDiffRows.any { it.incumbentNetKrw == 900_000L }, "PR28-M05: View A must reflect CSV A")
            assertTrue(viewB.incumbentDiffRows.any { it.incumbentNetKrw == 800_000L }, "PR28-M05: View B must reflect CSV B")
        } finally {
            exec.shutdownNow()
        }

        // =========================================================================
        // PR28-m03: Static validation errors (no raw untrusted echo) & Stage 2/3 reject AI/unseated actors!
        // =========================================================================
        val xssProbe = "<script>alert_probe_991</script>"
        val badDecResp = postForm(
            "/cases/${m05Case.caseId}/review",
            mapOf("decision" to xssProbe, "rationale" to "bad decision"),
            session = reviewerSession,
        )
        assertEquals(400, badDecResp.statusCode())
        assertEquals("ERR_WORKBENCH_INVALID_DECISION", CanonicalJson.mapper.readTree(badDecResp.body()).path("error_code").asText())
        assertFalse(badDecResp.body().contains("alert_probe_991"), "PR28-m03: Error message must never echo untrusted decision string")

        val aiActor = ActorRef(ActorKind.AGENT, "agent:shadow_bot", seatId = "AI_BOT_1")
        val s2Case = service.stage1UploadSourceDoc(entityA, "m03_actor.csv", m05BaseCsv, makerActor = makerActor)
        val s2AiErr = assertFailsWith<WebWorkbenchError> { service.stage2GenerateDraft(s2Case.caseId, actor = aiActor) }
        assertEquals("ERR_WORKBENCH_OPERATOR_IDENTITY_REQUIRED", s2AiErr.code)
        assertEquals(403, s2AiErr.httpStatus)
        service.stage2GenerateDraft(s2Case.caseId, actor = makerActor)
        val s3AiErr = assertFailsWith<WebWorkbenchError> { service.stage3ComputeIncumbentDiff(s2Case.caseId, m05BaseCsv, actor = aiActor) }
        assertEquals("ERR_WORKBENCH_OPERATOR_IDENTITY_REQUIRED", s3AiErr.code)
        assertEquals(403, s3AiErr.httpStatus)
    }

    @Test
    fun testPr28R2M01M02M03NullVerdictCheckNonSecretSessionBindingAndAllThreePureHtmlDecisions() {
        fun unescapeHtmlEntities(raw: String): String =
            raw.replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&")

        fun extractHiddenInput(html: String, name: String): String {
            val rx = Regex("""<input\s+type="hidden"\s+name="${Regex.escape(name)}"\s+value="([^"]*)"\s*/>""")
            return assertNotNull(rx.find(html)?.groupValues?.get(1), "Missing hidden input '$name' in HTML")
        }

        fun extractPrePayload(html: String): String {
            val rx = Regex("""<pre\s+data-testid="step-up-challenge-payload">([^<]+)</pre>""")
            val escaped = assertNotNull(rx.find(html)?.groupValues?.get(1), "Missing step-up-challenge-payload <pre> in HTML")
            return unescapeHtmlEntities(escaped)
        }

        fun signRawBytes(rawPayload: String, privateKey: PrivateKey): String {
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initSign(privateKey)
            sig.update(rawPayload.toByteArray(StandardCharsets.UTF_8))
            return Base64.getEncoder().encodeToString(sig.sign())
        }

        // =========================================================================
        // PR28-R2-M01: PostgreSQL 3-valued logic MUST NOT allow stage='SW01_VERIFIED' with sw01_verdict=NULL!
        // =========================================================================
        val m01Case = prepareDiffReadyCase("PR28-R2-M01")
        val m01Signed = service.stage4SubmitReviewerDecision(
            caseId = m01Case.caseId,
            reviewerActor = reviewerActor,
            decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
            rationaleNote = "PR28-R2-M01 null verdict check",
            expectedDiffSha256 = assertNotNull(m01Case.diffSha256),
            expectedDiffRevision = m01Case.diffRevision,
            stepUpProof = consumeStepUp(reviewerSession, m01Case),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)
            val nullVerdictEx = assertFailsWith<SQLException>("PR28-R2-M01: sw01_verdict=NULL on SW01_VERIFIED must fail 23514") {
                conn.prepareStatement(
                    """
                    UPDATE web_workbench.shadow_workflow_case
                    SET stage = 'SW01_VERIFIED',
                        sw01_verdict = NULL,
                        sw01_manifest_sha256 = ?,
                        sw01_bundle_dir = '/tmp/null-verdict-probe',
                        sw01_verified_at_utc = now(),
                        sw01_checks_passed = 9,
                        sw01_checks_total = 9,
                        sw01_receipt_json = '{}'::jsonb
                    WHERE case_id = ? AND entity_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, "sha256:" + "f".repeat(64))
                    ps.setObject(2, m01Signed.caseId)
                    ps.setString(3, entityA.value)
                    ps.executeUpdate()
                }
            }
            assertEquals("23514", nullVerdictEx.sqlState, "Expected CHECK constraint SQLSTATE 23514, got: ${nullVerdictEx.message}")
            conn.rollback()
        }

        // =========================================================================
        // PR28-R2-M02: Non-secret sessionBindingId — raw sessionId NEVER appears in HTML DOM,
        // challenge JSON responses, or canonical signing payloads!
        // =========================================================================
        assertTrue(reviewerSession.sessionBindingId.startsWith("sbid:"))
        assertNotEquals(reviewerSession.sessionId, reviewerSession.sessionBindingId)
        assertFalse(reviewerSession.sessionBindingId.contains(reviewerSession.sessionId))

        val m02Case = prepareDiffReadyCase("PR28-R2-M02")
        val m02DiffSha = assertNotNull(m02Case.diffSha256)

        val detailHtmlResp = getPage("/cases/${m02Case.caseId}", session = reviewerSession)
        assertEquals(200, detailHtmlResp.statusCode())
        val detailHtml = detailHtmlResp.body()
        assertFalse(detailHtml.contains("<script", ignoreCase = true))
        assertFalse(detailHtml.contains(reviewerSession.sessionId), "PR28-R2-M02: GET /cases/{id} HTML must NEVER expose raw sessionId")
        assertTrue(detailHtml.contains(reviewerSession.sessionBindingId), "PR28-R2-M02: Challenge payload must bind non-secret sessionBindingId")
        val detailPayload = extractPrePayload(detailHtml)
        assertFalse(detailPayload.contains(reviewerSession.sessionId))
        val detailPayloadJson = CanonicalJson.mapper.readTree(detailPayload)
        assertEquals(reviewerSession.sessionBindingId, detailPayloadJson.path("session_binding_id").asText())
        assertTrue(detailPayloadJson.path("session_id").isMissingNode, "PR28-R2-M02: Signing payload must not include raw session_id field")

        val chJsonResp = postForm(
            "/cases/${m02Case.caseId}/step-up/challenge",
            mapOf("decision" to "FLAG_EXCEPTION", "diff_sha256" to m02DiffSha, "diff_revision" to "1"),
            session = reviewerSession,
            acceptJson = true,
        )
        assertEquals(200, chJsonResp.statusCode())
        val chJsonRaw = chJsonResp.body()
        assertFalse(chJsonRaw.contains(reviewerSession.sessionId), "PR28-R2-M02: POST /step-up/challenge JSON must NEVER expose raw sessionId")
        val chJsonNode = CanonicalJson.mapper.readTree(chJsonRaw)
        assertEquals(reviewerSession.sessionBindingId, chJsonNode.path("session_binding_id").asText())
        assertEquals("FLAG_EXCEPTION", chJsonNode.path("decision").asText())
        assertTrue(chJsonNode.path("canonical_message").asText().contains(reviewerSession.sessionBindingId))

        // Session revocation still invalidates challenges bound to sessionBindingId!
        val revokableSession = sessionRegistry.issueSession(reviewerActor, entityA)
        val revokableCh = stepUpRegistry.issueChallenge(revokableSession, m02Case.caseId, m02DiffSha, 1, ReviewerDecisionKind.ACCEPT_OS_DRAFT)
        val revokableSig = signRawBytes(revokableCh.canonicalMessagePreview, principalKeyPairs.getValue(reviewerActor.principalKeyId!!).private)
        stepUpRegistry.revokeForSession(revokableSession.sessionId)
        assertEquals(
            "ERR_WORKBENCH_STEPUP_2FA_REQUIRED",
            assertFailsWith<WebWorkbenchError> {
                stepUpRegistry.issueStepUp(
                    session = revokableSession,
                    caseId = m02Case.caseId,
                    diffSha256 = m02DiffSha,
                    diffRevision = 1,
                    decision = ReviewerDecisionKind.ACCEPT_OS_DRAFT,
                    challengeNonce = revokableCh.challengeNonce,
                    assertionSignatureBase64 = revokableSig,
                )
            }.code,
        )

        // =========================================================================
        // PR28-R2-M03: Pure-HTML (0 JS) Step 4a-1 -> Step 4a-2 -> Step 4b works end-to-end
        // for BOTH ACCEPT_INCUMBENT_OVERRIDE and FLAG_EXCEPTION by signing exact <pre> payload!
        // =========================================================================
        val reviewerPrivateKey = principalKeyPairs.getValue(reviewerActor.principalKeyId!!).private

        for (targetDecision in listOf(ReviewerDecisionKind.ACCEPT_INCUMBENT_OVERRIDE, ReviewerDecisionKind.FLAG_EXCEPTION)) {
            val c = prepareDiffReadyCase("PR28-R2-${targetDecision.name.take(8)}")
            val diffSha = assertNotNull(c.diffSha256)

            // Initial GET /cases/{id} renders Step 4a-1 decision selector form with 0 <script>.
            val initialHtml = getPage("/cases/${c.caseId}", session = reviewerSession).body()
            assertFalse(initialHtml.contains("<script", ignoreCase = true))
            assertTrue(initialHtml.contains("""data-testid="form-stage4-challenge""""))
            assertTrue(initialHtml.contains("""data-testid="select-challenge-decision""""))
            assertFalse(initialHtml.contains(reviewerSession.sessionId))

            // Step 4a-1 pure-HTML POST /cases/{id}/step-up/challenge -> locks chosen decision & renders exact canonical payload!
            val chHtmlResp = postForm(
                "/cases/${c.caseId}/step-up/challenge",
                mapOf(
                    "decision" to targetDecision.name,
                    "diff_sha256" to diffSha,
                    "diff_revision" to c.diffRevision.toString(),
                ),
                session = reviewerSession,
                acceptJson = false,
            )
            assertEquals(200, chHtmlResp.statusCode(), "Step 4a-1 HTML challenge failed for $targetDecision: ${chHtmlResp.body()}")
            val chHtml = chHtmlResp.body()
            assertFalse(chHtml.contains("<script", ignoreCase = true))
            assertFalse(chHtml.contains(reviewerSession.sessionId), "PR28-R2-M02: Step 4a-1 HTML must never expose raw sessionId")
            assertTrue(chHtml.contains("""data-testid="step-up-challenge-decision">${targetDecision.name}</strong>"""))
            assertEquals(targetDecision.name, extractHiddenInput(chHtml, "decision"))

            // Sign the EXACT text rendered inside <pre data-testid="step-up-challenge-payload">!
            val renderedPayload = extractPrePayload(chHtml)
            val renderedPayloadJson = CanonicalJson.mapper.readTree(renderedPayload)
            assertEquals(targetDecision.name, renderedPayloadJson.path("decision").asText())
            assertEquals(reviewerSession.sessionBindingId, renderedPayloadJson.path("session_binding_id").asText())
            val renderedNonce = extractHiddenInput(chHtml, "challenge_nonce")
            val signedAssertion = signRawBytes(renderedPayload, reviewerPrivateKey)

            // Negative check: submitting this locked challenge with a DIFFERENT decision MUST fail 403!
            val wrongDecisionStepUp = postForm(
                "/cases/${c.caseId}/step-up",
                mapOf(
                    "decision" to ReviewerDecisionKind.ACCEPT_OS_DRAFT.name,
                    "diff_sha256" to diffSha,
                    "diff_revision" to c.diffRevision.toString(),
                    "challenge_nonce" to renderedNonce,
                    "step_up_assertion" to signedAssertion,
                ),
                session = reviewerSession,
                acceptJson = true,
            )
            assertEquals(403, wrongDecisionStepUp.statusCode(), "Decision mismatch against locked challenge must fail 403")
            assertEquals("ERR_WORKBENCH_STEPUP_2FA_REQUIRED", CanonicalJson.mapper.readTree(wrongDecisionStepUp.body()).path("error_code").asText())

            // Step 4a-2 pure-HTML POST /cases/{id}/step-up with exact locked decision -> renders Step 4b form!
            val stepUpHtmlResp = postForm(
                "/cases/${c.caseId}/step-up",
                mapOf(
                    "decision" to targetDecision.name,
                    "diff_sha256" to diffSha,
                    "diff_revision" to c.diffRevision.toString(),
                    "challenge_nonce" to renderedNonce,
                    "step_up_assertion" to signedAssertion,
                ),
                session = reviewerSession,
                acceptJson = false,
            )
            assertEquals(200, stepUpHtmlResp.statusCode(), "Step 4a-2 pure-HTML step-up failed for $targetDecision: ${stepUpHtmlResp.body()}")
            val stepUpHtml = stepUpHtmlResp.body()
            assertFalse(stepUpHtml.contains("<script", ignoreCase = true))
            assertFalse(stepUpHtml.contains(reviewerSession.sessionId))
            val stepUpToken = extractHiddenInput(stepUpHtml, "step_up_token")
            assertEquals(targetDecision.name, extractHiddenInput(stepUpHtml, "decision"))

            // Step 4b pure-HTML POST /cases/{id}/review -> 303 redirect, committed with exact decision & 0 statutory legs!
            val reviewHtmlResp = postForm(
                "/cases/${c.caseId}/review",
                mapOf(
                    "decision" to targetDecision.name,
                    "rationale" to "Pure-HTML 0-JS Step 4a-1->4a-2->4b verified for ${targetDecision.name}",
                    "diff_sha256" to diffSha,
                    "diff_revision" to c.diffRevision.toString(),
                    "step_up_token" to stepUpToken,
                ),
                session = reviewerSession,
                acceptJson = false,
            )
            assertEquals(303, reviewHtmlResp.statusCode(), "Step 4b pure-HTML review failed for $targetDecision: ${reviewHtmlResp.body()}")
            val finalCase = service.loadCaseOrThrow(c.caseId)
            assertEquals(WorkbenchStage.REVIEWER_SIGNED, finalCase.stage)
            assertEquals(targetDecision, finalCase.reviewerDecision)
            assertNotNull(finalCase.signedB1Ref)
            assertNotNull(finalCase.signedT3Ref)
            val (_, legCount, _) = countCoreRowsForCase(c.caseId)
            assertEquals(0, legCount, "PR28-R2-M03: $targetDecision must commit 0 statutory ledger legs")
        }
    }

    @Test
    fun testRejectedLargeUploadsAbove8KiBCloseWithCleanTcpFinNotRst() {
        val port = server.boundPort()

        fun sendRejectedUploadAndVerifyCleanFin(bodyBytes: ByteArray): Triple<Int, String, String> {
            Socket("127.0.0.1", port).use { sock ->
                sock.soTimeout = 5_000
                val rawHead = buildString {
                    append("POST /cases/upload HTTP/1.1\r\n")
                    append("Host: 127.0.0.1:$port\r\n")
                    append("Accept: application/json\r\n")
                    append("Content-Type: application/x-www-form-urlencoded; charset=utf-8\r\n")
                    append("Content-Length: ${bodyBytes.size}\r\n")
                    append("Cookie: ${WebWorkbenchServer.SESSION_COOKIE_NAME}=${makerSession.sessionId}\r\n")
                    append("Origin: http://localhost:$port\r\n")
                    append("Sec-Fetch-Site: same-origin\r\n")
                    append("Connection: close\r\n")
                    append("\r\n")
                }.toByteArray(StandardCharsets.UTF_8)
                val fullPacket = ByteArray(rawHead.size + bodyBytes.size)
                System.arraycopy(rawHead, 0, fullPacket, 0, rawHead.size)
                System.arraycopy(bodyBytes, 0, fullPacket, rawHead.size, bodyBytes.size)
                val out = sock.getOutputStream()
                out.write(fullPacket)
                out.flush()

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
                assertTrue(matchState == 4, "Expected complete HTTP header terminator CRLFCRLF for ${bodyBytes.size}B rejected upload")
                val headers = headerBuf.toString(StandardCharsets.UTF_8).removeSuffix("\r\n\r\n")
                val status = headers.lineSequence().first().split(" ")[1].toInt()
                val contentLen = assertNotNull(
                    headers.lineSequence()
                        .drop(1)
                        .firstOrNull { it.lowercase().startsWith("content-length:") }
                        ?.substringAfter(':')
                        ?.trim()
                        ?.toIntOrNull(),
                    "Expected Content-Length header on HTTP response: $headers",
                )
                val buf = ByteArray(contentLen)
                var off = 0
                while (off < contentLen) {
                    val n = input.read(buf, off, contentLen - off)
                    assertTrue(n >= 0, "Premature EOF before Content-Length ($off/$contentLen) for ${bodyBytes.size}B upload")
                    off += n
                }
                assertEquals(
                    -1,
                    input.read(),
                    "Expected clean TCP FIN EOF (not TCP RST) after Content-Length body on ${bodyBytes.size}B rejected upload",
                )
                return Triple(status, headers, buf.toString(StandardCharsets.UTF_8))
            }
        }

        val abortsBefore = server.observedEarlyErrorDrainAborts()
        val payloadSizes = listOf(512, 24 * 1024, 48 * 1024, 64 * 1024)
        for (iteration in 1..10) {
            for (size in payloadSizes) {
                val payload = ByteArray(size) { ('a'.code + ((it + iteration) % 26)).toByte() }
                val (status, headers, body) = sendRejectedUploadAndVerifyCleanFin(payload)
                assertEquals(403, status, "iter=$iteration size=$size expected 403")
                assertTrue(headers.lowercase().contains("connection: close"), "iter=$iteration size=$size expected Connection: close")
                assertEquals(
                    "ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH",
                    CanonicalJson.mapper.readTree(body).path("error_code").asText(),
                    "iter=$iteration size=$size expected ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH",
                )
            }
        }
        assertEquals(
            abortsBefore,
            server.observedEarlyErrorDrainAborts(),
            "All <=64 KiB rejected uploads must confirm EOF without triggering bounded drain aborts",
        )
    }

    @Test
    fun testRejectedPartialUploadAbove64KiBAbortsDrainAndClosesBounded() {
        val port = server.boundPort()

        fun readHttpResponseAndAwaitServerClose(sock: Socket): Triple<Int, String, String> {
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
            assertTrue(matchState == 4, "Expected complete HTTP header terminator CRLFCRLF on >64 KiB rejected partial upload")
            val headers = headerBuf.toString(StandardCharsets.UTF_8).removeSuffix("\r\n\r\n")
            val status = headers.lineSequence().first().split(" ")[1].toInt()
            val contentLen = assertNotNull(
                headers.lineSequence()
                    .drop(1)
                    .firstOrNull { it.lowercase().startsWith("content-length:") }
                    ?.substringAfter(':')
                    ?.trim()
                    ?.toIntOrNull(),
                "Expected Content-Length header on HTTP response: $headers",
            )
            val buf = ByteArray(contentLen)
            var off = 0
            while (off < contentLen) {
                val n = input.read(buf, off, contentLen - off)
                assertTrue(n >= 0, "Premature EOF before Content-Length ($off/$contentLen)")
                off += n
            }
            // Server must close the connection via bounded teardown while client holds the remaining bytes back.
            try {
                val trailing = input.read()
                assertEquals(-1, trailing, "Expected server close (EOF or reset), not extra payload bytes")
            } catch (ioe: java.io.IOException) {
                assertTrue(
                    ioe is java.net.SocketException || ioe.message != null,
                    "Expected socket teardown IOException on >64 KiB rejected upload, got: $ioe",
                )
            }
            return Triple(status, headers, buf.toString(StandardCharsets.UTF_8))
        }

        // Case 1: Declared Content-Length > 64 KiB (96 KiB) with 70 KiB partial body sent and held open.
        val abortsBeforeFixed = server.observedEarlyErrorDrainAborts()
        val fixedStartNs = System.nanoTime()
        Socket("127.0.0.1", port).use { sock ->
            sock.soTimeout = 3_000
            val declaredBytes = 96 * 1024
            val partialBytes = ByteArray(70 * 1024) { 'x'.code.toByte() }
            val head = buildString {
                append("POST /cases/upload HTTP/1.1\r\n")
                append("Host: 127.0.0.1:$port\r\n")
                append("Accept: application/json\r\n")
                append("Content-Type: application/x-www-form-urlencoded; charset=utf-8\r\n")
                append("Content-Length: $declaredBytes\r\n")
                append("Cookie: ${WebWorkbenchServer.SESSION_COOKIE_NAME}=${makerSession.sessionId}\r\n")
                append("Origin: http://localhost:$port\r\n")
                append("Sec-Fetch-Site: same-origin\r\n")
                append("Connection: close\r\n")
                append("\r\n")
            }.toByteArray(StandardCharsets.UTF_8)
            val out = sock.getOutputStream()
            out.write(head)
            out.write(partialBytes)
            out.flush()

            val (status, headers, body) = readHttpResponseAndAwaitServerClose(sock)
            val elapsedMs = (System.nanoTime() - fixedStartNs) / 1_000_000L
            assertEquals(403, status)
            assertTrue(headers.lowercase().contains("connection: close"))
            assertEquals("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", CanonicalJson.mapper.readTree(body).path("error_code").asText())
            assertTrue(elapsedMs < 1_500L, "Expected bounded teardown <1500ms on >64 KiB Content-Length partial upload (took ${elapsedMs}ms)")
        }
        assertEquals(
            abortsBeforeFixed + 1L,
            server.observedEarlyErrorDrainAborts(),
            "Rejected >64 KiB Content-Length upload must return drainClean=false and increment earlyErrorDrainAbortCount",
        )
        assertEquals(200, getPage("/", session = reviewerSession).statusCode())

        // Case 2: Chunked > 64 KiB (70 KiB sent without terminating 0-chunk) held open.
        val abortsBeforeChunked = server.observedEarlyErrorDrainAborts()
        val chunkedStartNs = System.nanoTime()
        Socket("127.0.0.1", port).use { sock ->
            sock.soTimeout = 3_000
            val chunkPayload = ByteArray(70 * 1024) { 'y'.code.toByte() }
            val chunkHeader = "${chunkPayload.size.toString(16)}\r\n".toByteArray(StandardCharsets.US_ASCII)
            val head = buildString {
                append("POST /cases/upload HTTP/1.1\r\n")
                append("Host: 127.0.0.1:$port\r\n")
                append("Accept: application/json\r\n")
                append("Content-Type: application/x-www-form-urlencoded; charset=utf-8\r\n")
                append("Transfer-Encoding: chunked\r\n")
                append("Cookie: ${WebWorkbenchServer.SESSION_COOKIE_NAME}=${makerSession.sessionId}\r\n")
                append("Origin: http://localhost:$port\r\n")
                append("Sec-Fetch-Site: same-origin\r\n")
                append("Connection: close\r\n")
                append("\r\n")
            }.toByteArray(StandardCharsets.UTF_8)
            val out = sock.getOutputStream()
            out.write(head)
            out.write(chunkHeader)
            out.write(chunkPayload)
            out.write("\r\n".toByteArray(StandardCharsets.US_ASCII))
            out.flush()

            val (status, headers, body) = readHttpResponseAndAwaitServerClose(sock)
            val elapsedMs = (System.nanoTime() - chunkedStartNs) / 1_000_000L
            assertEquals(403, status)
            assertTrue(headers.lowercase().contains("connection: close"))
            assertEquals("ERR_WORKBENCH_CSRF_ORIGIN_MISMATCH", CanonicalJson.mapper.readTree(body).path("error_code").asText())
            assertTrue(elapsedMs < 1_500L, "Expected bounded teardown <1500ms on >64 KiB chunked partial upload (took ${elapsedMs}ms)")
        }
        assertEquals(
            abortsBeforeChunked + 1L,
            server.observedEarlyErrorDrainAborts(),
            "Rejected >64 KiB chunked upload without EOF must return drainClean=false and increment earlyErrorDrainAbortCount",
        )
        assertEquals(200, getPage("/", session = reviewerSession).statusCode())
    }
}
