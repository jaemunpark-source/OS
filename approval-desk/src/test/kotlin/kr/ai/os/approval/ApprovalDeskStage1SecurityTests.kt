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
import kr.ai.os.core.MemoryDeskPortLoader
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.BeforeMethod
import org.testng.annotations.Test
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.Base64
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Comprehensive live PG18 Stage-1 security & correctness proof covering Serial #2 deliverables
 * (alongside B-02 SPI consolidation in `ApprovalDeskIntegrationTest` and M-01 in `Bt02Bt05RefusalOffTests`):
 * B-01 (`WriteGateTx.conn` private + `SafeModuleTxExecutor` + `nonDestructiveSchemaMode`),
 * B-03 (`FORCE ROW LEVEL SECURITY`, M4 CFO caller authz, authenticated Passkey registration),
 * B-04 (closed `UntaintedPayload<T>` allow-list, shadow-year 5A simulation-only, BT-03 diff reviews),
 * B-05 (single-TX atomic `signBatchCard` + mandatory DB splitting-cap enforcement),
 * B-06 (concrete in-TX `CREDENTIAL_RESET`, `EMERGENCY_SEAT_HANDOVER`, `APPLICATION_FREEZE_LIFT`),
 * M-02 (`LANE_5B_VELOCITY` runtime quota consumption & downgrade),
 * M-03 (Tier-B `b3a_authority_matrix` single+24h enforcement + real business commit in `executePlanChildStep`),
 * M-04 (multi-hop recursive `record_link`, `lot_genealogy`, `is_cash_leg`, multi-group `(book, period)` unwind),
 * M-07 (parameterized COA classification excluding 6xx/7xx/9xx non-operating from COGS + entity overrides).
 */
class ApprovalDeskStage1SecurityTests {
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var readerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var authService: T1AuthAndRecoveryService
    private lateinit var deskEngine: ApprovalDeskEngine
    private lateinit var m4Scoreboard: M4CfoScoreboardService

    private val entityA = EntityId("ENT_S1_ALPHA")
    private val entityB = EntityId("ENT_S1_BETA")
    private val entityNoPolicy = EntityId("ENT_S1_NOCAP")
    private val periodOct = PeriodId("2026-10")
    private val periodNov = PeriodId("2026-11")
    private val periodDec = PeriodId("2026-12")

    private val staffA = ActorRef(ActorKind.HUMAN, "human:staff_a", "SEAT_STAFF", "pers_staff_a", "pkey_staff_a")
    private val opsLeadA = ActorRef(ActorKind.HUMAN, "human:ops_a", "SEAT_OPS_LEAD", "pers_ops_a", "pkey_ops_a")
    private val finMgrA = ActorRef(ActorKind.HUMAN, "human:fin_a", "SEAT_FIN_MGR", "pers_fin_a", "pkey_fin_a")
    private val cfoA = ActorRef(ActorKind.HUMAN, "human:cfo_a", "SEAT_CFO", "pers_cfo_a", "pkey_cfo_a", hw2faVerified = true)
    private val ceoA = ActorRef(ActorKind.HUMAN, "human:ceo_a", "SEAT_CEO", "pers_ceo_a", "pkey_ceo_a", hw2faVerified = true)
    private val dirA = ActorRef(ActorKind.HUMAN, "human:dir_a", "SEAT_DIR_IND", "pers_dir_a", "pkey_dir_a", hw2faVerified = true)
    private val agentA = ActorRef(ActorKind.AGENT, "agent:ops_a", agentId = "AGENT_OPS_A", sponsorSeatId = "SEAT_OPS_LEAD")

    private val cfoB = ActorRef(ActorKind.HUMAN, "human:cfo_b", "SEAT_CFO", "pers_cfo_b", "pkey_cfo_b", hw2faVerified = true)
    private val staffNoCap = ActorRef(ActorKind.HUMAN, "human:staff_nc", "SEAT_STAFF", "pers_staff_nc", "pkey_staff_nc")

    private lateinit var cfoKeyPair: KeyPair
    private lateinit var ceoKeyPair: KeyPair
    private lateinit var dirKeyPair: KeyPair
    private lateinit var finMgrKeyPair: KeyPair
    private var cfoSignCount = 0L
    private var ceoSignCount = 0L
    private var dirSignCount = 0L

    private val rpId = "approval.os.kr"
    private val originUrl = "https://approval.os.kr"

    @BeforeClass
    fun setUp() {
        cfg = PgConfig()
        cfoKeyPair = genP256()
        ceoKeyPair = genP256()
        dirKeyPair = genP256()
        finMgrKeyPair = genP256()
        ensureBootstrappedAndSeeded()
    }

    @BeforeMethod
    fun ensureBootstrappedAndSeeded() {
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(periodOct, periodNov, periodDec))
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)
        MemoryDeskPortLoader.load().bootstrapMemorySchemaForTest(cfg, resetSchemas = false)

        if (!::writerPool.isInitialized) {
            writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "ad-s1-writer", maxPoolSize = 12)
            readerPool = DatabasePool.createPool(cfg, cfg.readerRole, cfg.readerPassword, "ad-s1-reader", maxPoolSize = 4, autoCommit = true)
            writeGate = WriteGate(writerPool)
            authService = T1AuthAndRecoveryService(writerPool)
            deskEngine = ApprovalDeskEngine(writerPool, writeGate, authService)
            m4Scoreboard = M4CfoScoreboardService(readerPool, writerPool)
        }
        val alreadySeeded = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT 1 FROM public.t1_legal_entity WHERE entity_id = ? LIMIT 1").use { ps ->
                ps.setString(1, entityA.value)
                ps.executeQuery().use { it.next() }
            }
        }
        if (!alreadySeeded) {
            cfoSignCount = 0L
            ceoSignCount = 0L
            dirSignCount = 0L
            seedTenant(entityA, suffix = "a", withMatrixAndMandates = true)
            seedTenant(entityB, suffix = "b", withMatrixAndMandates = true)
            seedTenant(entityNoPolicy, suffix = "nc", withMatrixAndMandates = false)

            val bootTs = Instant.parse("2026-10-01T00:00:00Z")
            authService.registerWebAuthnPasskey(entityA, "cred_s1_cfo", cfoA.personTokenId!!, cfoA.principalKeyId!!, rpId, b64(cfoKeyPair), caller = cfoA, nowUtc = bootTs)
            authService.registerWebAuthnPasskey(entityA, "cred_s1_ceo", ceoA.personTokenId!!, ceoA.principalKeyId!!, rpId, b64(ceoKeyPair), caller = cfoA, nowUtc = bootTs.plusSeconds(1))
            authService.registerWebAuthnPasskey(entityA, "cred_s1_dir", dirA.personTokenId!!, dirA.principalKeyId!!, rpId, b64(dirKeyPair), caller = cfoA, nowUtc = bootTs.plusSeconds(2))
            authService.registerWebAuthnPasskey(entityA, "cred_s1_fin", finMgrA.personTokenId!!, finMgrA.principalKeyId!!, rpId, b64(finMgrKeyPair), caller = cfoA, nowUtc = bootTs.plusSeconds(3))
        }
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::readerPool.isInitialized) readerPool.close()
        if (::writerPool.isInitialized) writerPool.close()
    }

    private fun genP256(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    private fun b64(kp: KeyPair): String = Base64.getEncoder().encodeToString(kp.public.encoded)

    private fun buildAssertion(credId: String, kp: KeyPair, wysiwysSha: String, nextSignCount: Long): WebAuthnAssertion {
        val challenge = T1AuthAndRecoveryService.buildWebAuthnChallengeB64Url(wysiwysSha)
        val clientData = CanonicalJson.serialize(mapOf("type" to "webauthn.get", "challenge" to challenge, "origin" to originUrl))
        val authData = T1AuthAndRecoveryService.buildAuthenticatorData(rpId, 0x05, nextSignCount)
        val cdHash = CanonicalJson.sha256Bytes(clientData.toByteArray(StandardCharsets.UTF_8))
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(kp.private)
            update(authData + cdHash)
        }.sign()
        return WebAuthnAssertion(credId, clientData, authData, sig, 6144)
    }

    private fun seedTenant(entityId: EntityId, suffix: String, withMatrixAndMandates: Boolean) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING")
                .use { ps -> ps.setString(1, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['kr_statutory.v1','vendor.finance.v1'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }

            val seats = listOf(
                Triple("SEAT_STAFF", "STAFF", emptyArray<String>()),
                Triple("SEAT_OPS_LEAD", "OPS_LEAD", emptyArray()),
                Triple("SEAT_FIN_MGR", "FIN_MGR", emptyArray()),
                Triple("SEAT_CFO", "CFO", arrayOf("CFO")),
                Triple("SEAT_CEO", "CEO", arrayOf("CEO")),
                Triple("SEAT_DIR_IND", "DIR_IND", arrayOf("BOARD_DIRECTOR")),
            )
            for ((sid, code, roles) in seats) {
                conn.prepareStatement(
                    """
                    INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, parent_edges_json, compartment_ids, role_tags, status, valid_from_seq)
                    VALUES (?,?,?,?,'INDIVIDUAL_SEAT','[]'::jsonb,ARRAY['FINANCE','OPS','GOV'],?,'ACTIVE',0)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, sid)
                    ps.setString(3, entityId.value)
                    ps.setString(4, code)
                    ps.setArray(5, conn.createArrayOf("text", roles))
                    ps.executeUpdate()
                }
            }
            val people = listOf(
                Triple("SEAT_STAFF", "pers_staff_$suffix", "pkey_staff_$suffix"),
                Triple("SEAT_OPS_LEAD", "pers_ops_$suffix", "pkey_ops_$suffix"),
                Triple("SEAT_FIN_MGR", "pers_fin_$suffix", "pkey_fin_$suffix"),
                Triple("SEAT_CFO", "pers_cfo_$suffix", "pkey_cfo_$suffix"),
                Triple("SEAT_CEO", "pers_ceo_$suffix", "pkey_ceo_$suffix"),
                Triple("SEAT_DIR_IND", "pers_dir_$suffix", "pkey_dir_$suffix"),
            )
            for ((sid, tok, pk) in people) {
                conn.prepareStatement(
                    "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,?,?,?,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, "hold_${entityId.value}_$sid")
                    ps.setString(3, entityId.value)
                    ps.setString(4, sid)
                    ps.setString(5, tok)
                    ps.setString(6, pk)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, tok)
                    ps.setString(4, pk)
                    ps.setString(5, "hw_$tok")
                    ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_agent_identity (row_id, agent_id, entity_id, module_id, sponsor_seat_id, max_auto_commit, status, valid_from_seq) VALUES (?,?,'${entityId.value}','FN-01','SEAT_OPS_LEAD',FALSE,'ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, "AGENT_OPS_${suffix.uppercase()}"); ps.executeUpdate() }

            conn.prepareStatement(
                "INSERT INTO public.t1_recovery_quorum (row_id, entity_id, quorum_id, recovery_seat_ids, min_approvals, timelock_hours, status, valid_from_seq) VALUES (?,?,'REC_S1_2OF3',ARRAY['SEAT_CFO','SEAT_CEO','SEAT_DIR_IND'],2,24,'ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }

            val mods = listOf(
                listOf("FN-01", "vendor.finance.v1", "SEAT_FIN_MGR", "EXTERNAL_ORACLE", "RUNG_3_AUTO_STATUTORY", "ORACLE_ELIGIBLE"),
                listOf("OPS-01", "commercial.v1", "SEAT_OPS_LEAD", "INTERNAL_STATE", "RUNG_3_AUTO_STATUTORY", "ORACLE_ELIGIBLE"),
            )
            for (m in mods) {
                conn.prepareStatement(
                    "INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,?,?,?,'LIVE',?,?,?,TRUE,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, m[0])
                    ps.setString(4, m[1])
                    ps.setString(5, m[2])
                    ps.setString(6, m[3])
                    ps.setString(7, m[4])
                    ps.setString(8, m[5])
                    ps.executeUpdate()
                }
            }

            if (withMatrixAndMandates) {
                val matrix = listOf(
                    listOf("SEAT_FIN_MGR", "vendor.finance.v1", "fin.ap_voucher", 50_000_000L, 100_000_000L),
                    listOf("SEAT_CFO", "vendor.finance.v1", "fin.ap_voucher", 500_000_000L, 1_000_000_000L),
                    listOf("SEAT_OPS_LEAD", "commercial.v1", "ops.budget_po", 5_000_000L, 8_000_000L),
                )
                for (row in matrix) {
                    conn.prepareStatement(
                        "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,?,?,?,?,?,'KRW',0,0)",
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, entityId.value)
                        ps.setString(3, row[0] as String)
                        ps.setString(4, row[1] as String)
                        ps.setString(5, row[2] as String)
                        ps.setLong(6, row[3] as Long)
                        ps.setLong(7, row[4] as Long)
                        ps.executeUpdate()
                    }
                }
                conn.prepareStatement(
                    """
                    INSERT INTO public.b3a_blanket_mandate
                        (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                         approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                         currency_code, minor_unit_scale, valid_from_seq)
                    VALUES (?,'MND_S1_AP',?,'vendor.finance.v1','FN-01','fin.ap_voucher','OUTFLOW',ARRAY['CP_SHADOW_1'],ARRAY['SKU-S1'],3000000,20000000,'KRW',0,0)
                    """.trimIndent(),
                ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
                conn.prepareStatement(
                    """
                    INSERT INTO public.b3a_blanket_mandate
                        (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                         approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                         currency_code, minor_unit_scale, valid_from_seq)
                    VALUES (?,'MND_S1_MRO',?,'commercial.v1','OPS-01','mro_contract_calloff','OUTFLOW',ARRAY['CP_MRO_S1'],NULL,5000000,30000000,'KRW',0,0)
                    """.trimIndent(),
                ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            }
            conn.commit()
        }
    }

    @Test
    fun test01_b01WriteGateTxConnPrivate_moduleTxExecutorBoundary_andNonDestructiveMode() {
        // 1. WriteGateTx MUST NOT expose any public `conn` getter/field!
        val publicMethods = WriteGate.WriteGateTx::class.java.methods.map { it.name }.toSet()
        assertFalse("getConn" in publicMethods, "WriteGateTx.conn MUST be private (no public getConn())")
        val publicFields = WriteGate.WriteGateTx::class.java.fields.map { it.name }.toSet()
        assertFalse("conn" in publicFields, "WriteGateTx.conn MUST NOT be a public field")

        // 2. ModuleTxExecutor MUST reject writes targeting public/t3/pii_vault or non-SELECT in queryReadOnly!
        writeGate.withEntityChainTx(entityA, requestedNowUtc = Instant.parse("2026-11-01T01:00:00Z")) { tx ->
            val exec = tx.moduleExecutor()
            assertEquals(
                "ERR_MODULE_SCHEMA_BOUNDARY_VIOLATION",
                assertFailsWith<Layer0Error> {
                    exec.executeModuleOwnedWrite("approval_desk", "UPDATE public.staged_proposal SET status = 'HACKED'")
                }.code,
            )
            assertEquals(
                "ERR_CORE_SCHEMA_WRITE_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    exec.executeModuleOwnedWrite("public", "UPDATE public.event SET status = 'HACKED'")
                }.code,
            )
            assertEquals(
                "ERR_READ_ONLY_QUERY_VIOLATION",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly("DELETE FROM approval_desk.entity_shadow_policy") { 0 }
                }.code,
            )
            assertEquals(
                "ERR_READ_ONLY_QUERY_VIOLATION",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly("SELECT set_config('app.current_entity_id', 'OTHER', true)") { 0 }
                }.code,
            )
            assertEquals(
                "ERR_DOLLAR_QUOTED_SQL_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly("SELECT \$\$tamper\$\$") { 0 }
                }.code,
            )
        }

        // 3. DatabasePool.nonDestructiveSchemaMode MUST fail closed on resetSchemas=true!
        val nonDestructiveCfg = cfg.copy(nonDestructiveSchemaMode = true)
        assertEquals(
            "ERR_DESTRUCTIVE_SCHEMA_RESET_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                DatabasePool.assertSchemaResetAllowed(nonDestructiveCfg, resetRequested = true)
            }.code,
        )
        assertEquals(
            "ERR_DESTRUCTIVE_SCHEMA_RESET_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                ApprovalDeskSchemaBootstrap.bootstrap(nonDestructiveCfg, resetApprovalSchema = true)
            }.code,
        )
    }

    @Test
    fun test02_b03ForceRlsCrossTenantIsolation_m4CfoAuthz_andAuthenticatedPasskeyRegistration() {
        val now = Instant.parse("2026-11-02T01:00:00Z")
        // Seed entityA shadow policy via CFO API (sets GUC automatically).
        deskEngine.configureEntityShadowPolicy(entityA, shadowYear5aSimulate = true, bt03DiffReviewEnabled = true, caller = cfoA, nowUtc = now)

        // 1. FORCE RLS: even l0_core_writer (table owner!) sees ZERO rows with unset GUC or wrong tenant GUC!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                // Unset GUC -> 0 rows visible on approval_desk.entity_shadow_policy & M4 views!
                val unsetCount = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.entity_shadow_policy").use { ps ->
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(0, unsetCount, "FORCE RLS must hide all tenant rows when app.current_entity_id is unset")

                // Wrong tenant GUC (entityB) -> cannot see entityA's rows or insert entityA row!
                ApprovalDeskRls.setEntityContextInTx(conn, entityB)
                val crossTenantCount = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.entity_shadow_policy WHERE entity_id = ?").use { ps ->
                    ps.setString(1, entityA.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(0, crossTenantCount, "FORCE RLS must isolate entityA from entityB GUC")

                assertFailsWith<SQLException>("FORCE RLS WITH CHECK must block cross-tenant INSERT") {
                    conn.prepareStatement(
                        "INSERT INTO approval_desk.entity_shadow_policy (entity_id, shadow_year_5a_simulate) VALUES (?, FALSE)",
                    ).use { ps -> ps.setString(1, entityA.value); ps.executeUpdate() }
                }
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }

        // 2. M4 CFO Scoreboard: non-CFO callers MUST be rejected on ALL 5 methods!
        assertEquals("ERR_M4_CFO_AUTHORITY_REQUIRED", assertFailsWith<Layer0Error> { m4Scoreboard.queryRealizedMarginCashTimeline(entityA, caller = staffA) }.code)
        assertEquals("ERR_M4_CFO_AUTHORITY_REQUIRED", assertFailsWith<Layer0Error> { m4Scoreboard.queryPendingPumeuiAndIgnoredQueue(entityA, caller = staffA) }.code)
        assertEquals("ERR_M4_CFO_AUTHORITY_REQUIRED", assertFailsWith<Layer0Error> { m4Scoreboard.queryObjectReversalEditRates(entityA, caller = opsLeadA) }.code)
        assertEquals("ERR_M4_CFO_AUTHORITY_REQUIRED", assertFailsWith<Layer0Error> { m4Scoreboard.queryComm398PendingQueue(entityA, caller = finMgrA) }.code)
        assertEquals("ERR_M4_CFO_AUTHORITY_REQUIRED", assertFailsWith<Layer0Error> { m4Scoreboard.queryA04ModuleRungStatus(entityA, caller = cfoB) }.code)

        // Active CFO of entityA succeeds on all 5 M4 methods!
        assertNotNull(m4Scoreboard.queryRealizedMarginCashTimeline(entityA, caller = cfoA))
        assertNotNull(m4Scoreboard.queryPendingPumeuiAndIgnoredQueue(entityA, caller = cfoA))
        assertNotNull(m4Scoreboard.queryObjectReversalEditRates(entityA, caller = cfoA))
        assertNotNull(m4Scoreboard.queryComm398PendingQueue(entityA, caller = cfoA))
        assertNotNull(m4Scoreboard.queryA04ModuleRungStatus(entityA, caller = cfoA))

        // 3. Passkey registration: unauthorized non-admin registering for another person, unseated target, and post-genesis unauthenticated overload MUST fail!
        val extraKp = genP256()
        assertEquals(
            "ERR_WEBAUTHN_REGISTER_UNAUTHORIZED",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(entityA, "cred_hijack", cfoA.personTokenId!!, cfoA.principalKeyId!!, rpId, b64(extraKp), caller = staffA)
            }.code,
        )
        assertEquals(
            "ERR_WEBAUTHN_TARGET_NOT_SEATED",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(entityA, "cred_ghost", "pers_ghost", "pkey_ghost", rpId, b64(extraKp), caller = cfoA)
            }.code,
        )
        @Suppress("DEPRECATION")
        assertEquals(
            "ERR_WEBAUTHN_CALLER_REQUIRED",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(entityA, "cred_unauth", staffA.personTokenId!!, staffA.principalKeyId!!, rpId, b64(extraKp))
            }.code,
        )
    }

    @Test
    fun test03_b04UntaintedAllowList_shadowYear5aSimulationOnly_andBt03DiffReview() {
        val now = Instant.parse("2026-11-03T01:00:00Z")
        // 1. UntaintedPayload closed allow-list rejects EXTERNAL_ORACLE_VERIFIED, EXTERNAL_UNTRUSTED, and non-empty fenceTags/overlayIds!
        assertEquals(
            "ERR_UNTAINTED_PAYLOAD_REQUIRED",
            assertFailsWith<Layer0Error> {
                UntaintedPayload.wrapOrThrow("payload", TaintEnvelope(origin = OriginTaint.EXTERNAL_ORACLE_VERIFIED))
            }.code,
        )
        assertEquals(
            "ERR_UNTAINTED_PAYLOAD_REQUIRED",
            assertFailsWith<Layer0Error> {
                UntaintedPayload.wrapOrThrow("payload", TaintEnvelope(origin = OriginTaint.EXTERNAL_UNTRUSTED))
            }.code,
        )
        assertEquals(
            "ERR_UNTAINTED_PAYLOAD_REQUIRED",
            assertFailsWith<Layer0Error> {
                UntaintedPayload.wrapOrThrow("payload", TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED, fenceTags = listOf("OCR_UNVERIFIED")))
            }.code,
        )
        assertEquals(
            "ERR_UNTAINTED_PAYLOAD_REQUIRED",
            assertFailsWith<Layer0Error> {
                UntaintedPayload.wrapOrThrow("payload", TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED, overlayIds = listOf("ovl_1")))
            }.code,
        )
        val wrappedClean = UntaintedPayload.wrapOrThrow("clean", TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED))
        assertEquals("clean", wrappedClean.value)

        // 2. Shadow year (entityB has NO row yet -> defaults fail-closed to shadow_year_5a_simulate=TRUE!):
        // Matching 5D mandate simulates ONLY (0 live ledger_leg/COMMIT_5A, logs to lane_5a_simulation_log)!
        val apSpec = ActionSpecMeta(
            packId = "vendor.finance.v1", moduleId = "FN-01", actionSpec = "ap.voucher.post",
            recordType = "fin.ap_voucher", workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
            isReversibleInternal = false, isBinding = true, allowsAutoMandate = true,
        )
        val agentB = ActorRef(ActorKind.AGENT, "agent:ops_b", agentId = "AGENT_OPS_B", sponsorSeatId = "SEAT_OPS_LEAD")
        deskEngine.configureEntitySplittingCapPolicy(entityB, 50_000_000L, 150_000_000L, caller = cfoB, nowUtc = now)

        val simDecision = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = entityB, actor = agentB, actionSpec = apSpec, attributedPeriod = periodNov,
                amount = MinorAmount(2_000_000L), counterpartyId = "CP_SHADOW_1", itemId = "SKU-S1",
                taint = TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED), nowUtc = now.plusSeconds(5),
            ),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, simDecision.lane, "Shadow year MUST NOT live-commit COMMIT_5A")
        assertTrue(simDecision.simulatedOnly)
        assertNotNull(simDecision.simulationLogId)
        assertEquals("SHADOW_YEAR_5A_SIMULATION_ONLY", simDecision.reasonCode)

        // Verify 0 live ledger_leg rows & 1 lane_5a_simulation_log row for entityB!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, entityB)
            try {
                val liveLegs = conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?").use { ps ->
                    ps.setString(1, entityB.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(0, liveLegs, "Shadow-year Lane 5A simulation MUST write 0 live ledger_leg rows")
                val simRows = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.lane_5a_simulation_log WHERE entity_id = ? AND sim_id = ?").use { ps ->
                    ps.setString(1, entityB.value)
                    ps.setObject(2, simDecision.simulationLogId)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(1, simRows)
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }

        // 3. BT-03 Shadow Diff Review: allows ERP_DIFF_REVIEW / SYNTHETIC_SAMPLE_REVIEW / CLOSE_DIFF_REVIEW, rejects DAILY_DOUBLE_APPROVAL!
        assertEquals(
            "ERR_BT03_INVALID_REVIEW_KIND",
            assertFailsWith<Layer0Error> {
                deskEngine.recordBt03DiffReview(
                    Bt03DiffReviewRequest(
                        entityId = entityB, attributedPeriod = periodNov, reviewKind = "DAILY_DOUBLE_APPROVAL",
                        erpReferenceId = "ERP-2026-11-001", diffWonMinor = 0L, reviewer = cfoB, nowUtc = now.plusSeconds(10),
                    ),
                )
            }.code,
        )
        val bt03Receipt = deskEngine.recordBt03DiffReview(
            Bt03DiffReviewRequest(
                entityId = entityB, attributedPeriod = periodNov, reviewKind = "ERP_DIFF_REVIEW",
                erpReferenceId = "ERP-2026-11-002", diffWonMinor = 150_000L, exceptionCode = "VAT_ROUNDING_150K",
                reviewer = cfoB, nowUtc = now.plusSeconds(12),
            ),
        )
        assertEquals("ERP_DIFF_REVIEW", bt03Receipt.reviewKind)
        assertNotNull(bt03Receipt.authorityActId)
    }

    @Test
    fun test04_b05AtomicSignBatchSplittingGuard_andMandatoryDbSplittingCaps() {
        val now = Instant.parse("2026-11-04T01:00:00Z")
        // Configure tight 24h cap = ₩5M for (CP_SPLIT_BATCH, CTR_SPLIT_1) on entityA.
        deskEngine.configureEntityShadowPolicy(entityA, shadowYear5aSimulate = false, bt03DiffReviewEnabled = true, caller = cfoA, nowUtc = now)
        deskEngine.configureEntitySplittingCapPolicy(
            entityId = entityA, rolling24hCapMinor = 5_000_000L, rolling30dCapMinor = 15_000_000L,
            caller = cfoA, counterpartyId = "CP_SPLIT_BATCH", contractId = "CTR_SPLIT_1", nowUtc = now.plusSeconds(1),
        )

        // Stage two ₩3M proposals for the SAME (CP_SPLIT_BATCH, CTR_SPLIT_1): each individually <= ₩5M, cumulative ₩6M > ₩5M!
        val p1 = writeGate.submit(
            SubmitBundle(
                entityId = entityA, actor = staffA, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 4), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", batchGroupKey = "B05_SPLIT",
                exposureMinor = 3_000_000L, payload = mapOf("counterparty_id" to "CP_SPLIT_BATCH", "contract_id" to "CTR_SPLIT_1", "seq" to 1),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "EXP_B05", amount = MinorAmount(3_000_000L), functionalAmount = 3_000_000L),
                    LedgerLegInput(accountOrBinId = "AP_B05", amount = MinorAmount(-3_000_000L), functionalAmount = -3_000_000L),
                ),
                nowUtc = now.plusSeconds(2),
            ),
        )
        val p2 = writeGate.submit(
            SubmitBundle(
                entityId = entityA, actor = staffA, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 4), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5C", batchGroupKey = "B05_SPLIT",
                exposureMinor = 3_000_000L, payload = mapOf("counterparty_id" to "CP_SPLIT_BATCH", "contract_id" to "CTR_SPLIT_1", "seq" to 2),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "EXP_B05", amount = MinorAmount(3_000_000L), functionalAmount = 3_000_000L),
                    LedgerLegInput(accountOrBinId = "AP_B05", amount = MinorAmount(-3_000_000L), functionalAmount = -3_000_000L),
                ),
                nowUtc = now.plusSeconds(3),
            ),
        )

        val eventsBefore = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT COUNT(*) FROM public.event WHERE entity_id = ?").use { ps ->
                ps.setString(1, entityA.value); ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
        }
        // Single-TX atomic signBatchCard MUST reject BEFORE committing EITHER item when cumulative ₩6M > DB cap ₩5M (EVEN with null request caps!)!
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signBatchCard(
                    entityId = entityA,
                    itemDecisions = listOf(
                        BatchItemDecision(p1.stagedProposalId!!, "APPROVE", p1.contentSha256!!),
                        BatchItemDecision(p2.stagedProposalId!!, "APPROVE", p2.contentSha256!!),
                    ),
                    actor = finMgrA,
                    nowUtc = now.plusSeconds(5),
                )
            }.code,
        )
        val eventsAfter = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT COUNT(*) FROM public.event WHERE entity_id = ?").use { ps ->
                ps.setString(1, entityA.value); ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
        }
        assertEquals(eventsBefore, eventsAfter, "Atomic signBatchCard splitting block MUST commit 0 events")

        // Entity with ZERO splitting cap policy AND ZERO authority matrix MUST fail closed ERR_SPLITTING_CAP_POLICY_MISSING!
        val apSpec = ActionSpecMeta("vendor.finance.v1", "FN-01", "ap.post", "fin.ap_voucher", WorkflowCategory.ACCOUNTING_WORKFLOW)
        val noCapRoute = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = entityNoPolicy, actor = staffNoCap, actionSpec = apSpec, attributedPeriod = periodNov,
                amount = MinorAmount(100_000L), counterpartyId = "CP_UNCONFIG", contractId = "CTR_UNCONFIG",
                rolling24hCapKrwMinor = null, rolling30dCapKrwMinor = null, nowUtc = now.plusSeconds(10),
            ),
        )
        assertEquals(ApprovalLane.BLOCK, noCapRoute.lane)
        assertEquals("ERR_SPLITTING_CAP_POLICY_MISSING", noCapRoute.blockErrorCode)
    }

    @Test
    fun test05_m02Lane5bVelocityQuotaConsumption_andAutomaticDowngradeTo5c() {
        val now = Instant.parse("2026-11-05T01:00:00Z")
        // Unlock C4 Lane 5B for FN-01 on entityA via genuine staged + CFO 5D signed sys.c4_lane5b_unlock act + seed ₩3M SLIDING_24H LANE_5B_VELOCITY quota policy.
        val unlockStaged = writeGate.submit(
            SubmitBundle(
                entityId = entityA, actor = staffA, packId = "sys.core", moduleId = "FN-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 5), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D",
                payload = mapOf("module_id" to "FN-01", "unlock" to true),
                nowUtc = now,
            ),
        )
        val cfoUnlockAct = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = entityA, proposalId = unlockStaged.stagedProposalId!!, actor = cfoA,
                expectedContentSha256 = unlockStaged.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS, nowUtc = now.plusSeconds(1),
            ),
        ).t3ActId
        deskEngine.configureLane5bRolloutGate(
            entityId = entityA, moduleId = "FN-01", rolloutWeek = 5, exactUndoReplayPassed = true,
            replayCertificateSha256 = "sha256:s1_replay_cert", cfoUnlockActId = cfoUnlockAct, enableLane5b = true,
            nowUtc = now.plusSeconds(2),
        )
        writeGate.withEntityChainTx(entityA, requestedNowUtc = now.plusSeconds(3)) { tx ->
            tx.registerLifetimeQuotaPolicy(
                counterNamespace = "LANE_5B_VELOCITY", scopeKey = "FN-01", limitMinor = 3_000_000L,
                unitCode = "KRW", unitScale = 0, breachAction = "STAGE", parentScopeKey = null,
                validToUtc = null, validFromSeq = 1L, windowKind = "SLIDING_24H",
            )
        }
        val revSpec = ActionSpecMeta(
            packId = "vendor.finance.v1", moduleId = "FN-01", actionSpec = "ap.internal_reclass",
            recordType = "fin.ap_voucher", workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
            isReversibleInternal = true, isBinding = false, allowsAutoMandate = false,
        )
        // Commit ₩2M reversible internal via Lane 5B -> succeeds AND writes LANE_5B_VELOCITY quota_ledger_entry + quota_counter!
        val first5b = deskEngine.commitLane5bReversibleAction(
            entityId = entityA, actor = agentA, actionSpec = revSpec, attributedPeriod = periodNov,
            amount = MinorAmount(2_000_000L, "KRW"), compartmentId = "FINANCE",
            payload = mapOf("memo" to "m02_first_tranche"), nowUtc = now.plusSeconds(5),
        )
        assertEquals(ApprovalLane.COMMIT_5B, first5b.lane)
        assertNotNull(first5b.committedEventId)
        assertNotNull(first5b.committedActId)

        // Next ₩1.5M (2M + 1.5M = 3.5M > 3M 24h velocity limit) automatically downgrades to STAGE_5C_DEPT!
        val second5b = deskEngine.commitLane5bReversibleAction(
            entityId = entityA, actor = agentA, actionSpec = revSpec, attributedPeriod = periodNov,
            amount = MinorAmount(1_500_000L, "KRW"), compartmentId = "FINANCE",
            payload = mapOf("memo" to "m02_exceeds_velocity"), nowUtc = now.plusSeconds(10),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, second5b.lane)
        assertEquals("LANE5B_VELOCITY_CAP_EXCEEDED_STAGE_5C", second5b.reasonCode)
        assertNull(second5b.committedEventId)
    }

    @Test
    fun test06_m03TierBNoBypassAuthorityCap_andRealBusinessCommitInPlanChildStep() {
        val now = Instant.parse("2026-11-06T01:00:00Z")
        deskEngine.configureEntityShadowPolicy(entityA, shadowYear5aSimulate = false, bt03DiffReviewEnabled = true, caller = cfoA, nowUtc = now)
        deskEngine.configureEntitySplittingCapPolicy(entityA, 200_000_000L, 600_000_000L, caller = cfoA, nowUtc = now.plusSeconds(1))

        // 1. M-03: Tier-B plan exceeding SEAT_OPS_LEAD max_amount_minor (₩5M) MUST fail EVEN for module owner AND EVEN for CFO lacking matrix row!
        val (overCapPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = entityA, proposer = staffA, moduleId = "OPS-01",
                planTier = PlanTier.TIER_B_DEPT_FRAMING, planTitleKo = "초과 한도 부서 플랜",
                aggregateCap = MinorAmount(6_000_000L), parentMandateId = null,
                validFromUtc = now, validToUtc = now.plusSeconds(10L * 86_400L),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "ops.budget_po", null, listOf("CP_B03"), 3_000_000L, 100)),
                interruptTriggers = listOf("UNLISTED_COUNTERPARTY"), attributedPeriod = periodNov, nowUtc = now.plusSeconds(2),
            ),
        )
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                deskEngine.approvePlanFirstCard(entityA, overCapPlanId, opsLeadA, periodNov, nowUtc = now.plusSeconds(3))
            }.code,
        )
        assertEquals(
            "ERR_EXCEEDS_AUTHORITY_CAP",
            assertFailsWith<Layer0Error> {
                deskEngine.approvePlanFirstCard(entityA, overCapPlanId, cfoA, periodNov, nowUtc = now.plusSeconds(4))
            }.code,
        )

        // 2. Tier-A mandate-child plan child step MUST commit a REAL business public.event + ledger_leg + splitting_spend_ledger + object_intervention_log!
        val (tierAPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = entityA, proposer = staffA, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "M-03 실거래 차일드 커밋 플랜",
                aggregateCap = MinorAmount(10_000_000L), parentMandateId = "MND_S1_MRO",
                validFromUtc = now, validToUtc = now.plusSeconds(10L * 86_400L),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", "MSA-MRO-S1", listOf("CP_MRO_S1"), 4_000_000L, 150)),
                interruptTriggers = listOf("UNLISTED_COUNTERPARTY"), attributedPeriod = periodNov, nowUtc = now.plusSeconds(5),
            ),
        )
        deskEngine.approvePlanFirstCard(entityA, tierAPlanId, cfoA, periodNov, nowUtc = now.plusSeconds(6))
        val childRes = deskEngine.executePlanChildStep(
            entityId = entityA, planId = tierAPlanId, actor = agentA, requestedLane = ApprovalLane.COMMIT_5A,
            partyId = "CP_MRO_S1", amountMinor = 2_500_000L, unitPriceDriftBps = 20,
            attributedPeriod = periodNov,
            legs = listOf(
                LedgerLegInput(accountOrBinId = "EXP_MRO_S1", amount = MinorAmount(2_500_000L), functionalAmount = 2_500_000L),
                LedgerLegInput(accountOrBinId = "AP_MRO_S1", amount = MinorAmount(-2_500_000L), functionalAmount = -2_500_000L),
            ),
            nowUtc = now.plusSeconds(8),
        )
        assertEquals(ApprovalLane.COMMIT_5A, childRes.lane)
        assertNotNull(childRes.committedEventId, "M-03 executePlanChildStep MUST commit a real public.event")
        assertNotNull(childRes.committedActId, "M-03 executePlanChildStep MUST seal a real t3.sealed_act")

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, entityA)
            try {
                val legSum = conn.prepareStatement("SELECT COALESCE(SUM(functional_amount), 0) FROM public.ledger_leg WHERE entity_id = ? AND account_or_bin_id = 'EXP_MRO_S1'").use { ps ->
                    ps.setString(1, entityA.value); ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                assertEquals(2_500_000L, legSum)
                val spendRows = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.splitting_spend_ledger WHERE entity_id = ? AND event_id = ?").use { ps ->
                    ps.setString(1, entityA.value); ps.setObject(2, childRes.committedEventId); ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(1, spendRows)
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }
    }

    @Test
    fun test07_m04RecursiveRecordLink_lotGenealogy_isCashLegBoundary_andMultiPeriodGrouping() {
        val now = Instant.parse("2026-11-07T01:00:00Z")
        // 1. Direct is_cash_leg=TRUE triggers ERR_UNWIND_CASH_ALREADY_DISPATCHED even without outbox or settlement alloc!
        val cashEv = writeGate.submit(
            SubmitBundle(
                entityId = entityA, actor = finMgrA, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.cash_disbursement", occurredOn = LocalDate.of(2026, 11, 7), attributedPeriod = periodNov,
                compartmentId = "FINANCE", payload = mapOf("cash_test" to true),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "EXP_CASH_DIRECT", amount = MinorAmount(400_000L), functionalAmount = 400_000L),
                    LedgerLegInput(accountOrBinId = "1030_BANK_ORD", amount = MinorAmount(-400_000L), functionalAmount = -400_000L, isCashLeg = true),
                ),
                nowUtc = now,
            ),
        )
        assertEquals(
            "ERR_UNWIND_CASH_ALREADY_DISPATCHED",
            assertFailsWith<Layer0Error> {
                deskEngine.executeR2dUnwind(
                    R2dUnwindRequest(
                        entityId = entityA, rootEventId = cashEv.eventId!!, actor = cfoA,
                        originalOccurredOn = LocalDate.of(2026, 11, 7), originalAttributedPeriod = periodNov,
                        reasonCode = "TEST_CASH_LEG_GUARD", nowUtc = now.plusSeconds(2),
                    ),
                )
            }.code,
        )

        // 2. Multi-hop record_link (ev1 -> ev2 -> ev3) + lot_genealogy (ev1 -> evLot) spanning 2026-11 AND 2026-12!
        val rec1 = UUID.randomUUID()
        val rec2 = UUID.randomUUID()
        val rec3 = UUID.randomUUID()
        val ev1 = writeGate.submit(
            SubmitBundle(
                entityId = entityA, actor = finMgrA, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", recordId = rec1, occurredOn = LocalDate.of(2026, 11, 7), attributedPeriod = periodNov,
                compartmentId = "FINANCE", payload = mapOf("hop" to 1),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "EXP_M04_HOP", amount = MinorAmount(1_000_000L), functionalAmount = 1_000_000L),
                    LedgerLegInput(accountOrBinId = "AP_M04_HOP", amount = MinorAmount(-1_000_000L), functionalAmount = -1_000_000L),
                ),
                nowUtc = now.plusSeconds(5),
            ),
        )
        val ev2 = writeGate.submit(
            SubmitBundle(
                entityId = entityA, actor = finMgrA, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", recordId = rec2, occurredOn = LocalDate.of(2026, 11, 8), attributedPeriod = periodNov,
                compartmentId = "FINANCE", payload = mapOf("hop" to 2),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "EXP_M04_HOP", amount = MinorAmount(200_000L), functionalAmount = 200_000L),
                    LedgerLegInput(accountOrBinId = "AP_M04_HOP", amount = MinorAmount(-200_000L), functionalAmount = -200_000L),
                ),
                nowUtc = now.plusSeconds(6),
            ),
        )
        val ev3 = writeGate.submit(
            SubmitBundle(
                entityId = entityA, actor = finMgrA, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", recordId = rec3, occurredOn = LocalDate.of(2026, 12, 2), attributedPeriod = periodDec,
                compartmentId = "FINANCE", payload = mapOf("hop" to 3),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "EXP_M04_HOP", amount = MinorAmount(300_000L), functionalAmount = 300_000L),
                    LedgerLegInput(accountOrBinId = "AP_M04_HOP", amount = MinorAmount(-300_000L), functionalAmount = -300_000L),
                ),
                nowUtc = now.plusSeconds(7),
            ),
        )
        val evLot = writeGate.submit(
            SubmitBundle(
                entityId = entityA, actor = finMgrA, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.lot_child", occurredOn = LocalDate.of(2026, 12, 3), attributedPeriod = periodDec,
                compartmentId = "FINANCE", payload = mapOf("hop" to "lot"),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "EXP_M04_HOP", amount = MinorAmount(50_000L), functionalAmount = 50_000L),
                    LedgerLegInput(accountOrBinId = "AP_M04_HOP", amount = MinorAmount(-50_000L), functionalAmount = -50_000L),
                ),
                nowUtc = now.plusSeconds(8),
            ),
        )
        writeGate.withEntityChainTx(entityA, requestedNowUtc = now.plusSeconds(9)) { tx ->
            tx.insertRecordLink(
                recordedSeq = ev2.recordedSeq!!,
                occurredOn = LocalDate.of(2026, 11, 8),
                attributedPeriod = periodNov,
                eventId = ev2.eventId!!,
                fromRecordType = "fin.ap_voucher",
                fromRecordId = rec1,
                toRecordType = "fin.ap_voucher",
                toRecordId = rec2,
                linkKind = "DERIVED_FROM",
                compartmentId = "FINANCE",
                authorityActId = ev2.t3ActId,
            )
            tx.insertRecordLink(
                recordedSeq = ev3.recordedSeq!!,
                occurredOn = LocalDate.of(2026, 12, 2),
                attributedPeriod = periodDec,
                eventId = ev3.eventId!!,
                fromRecordType = "fin.ap_voucher",
                fromRecordId = rec2,
                toRecordType = "fin.ap_voucher",
                toRecordId = rec3,
                linkKind = "DERIVED_FROM",
                compartmentId = "FINANCE",
                authorityActId = ev3.t3ActId,
            )
        }
        // Seed lot_genealogy edge ev1 -> evLot in test setup using exact schema_v52.sql columns
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.lot_genealogy (
                    edge_id, entity_id, recorded_seq, occurred_on, attributed_period,
                    event_id, source_entity_id, source_event_id,
                    consumed_item_id, consumed_lot_id, produced_item_id, produced_lot_id,
                    consumed_qty, produced_qty
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityA.value)
                ps.setLong(3, evLot.recordedSeq!!)
                ps.setObject(4, LocalDate.of(2026, 12, 3))
                ps.setString(5, periodDec.value)
                ps.setObject(6, evLot.eventId!!)
                ps.setString(7, entityA.value)
                ps.setObject(8, ev1.eventId!!)
                ps.setString(9, "SKU_RAW_1")
                ps.setString(10, "LOT_P1")
                ps.setString(11, "SKU_FG_1")
                ps.setString(12, "LOT_C1")
                ps.setLong(13, 10L)
                ps.setLong(14, 10L)
                ps.executeUpdate()
            }
            conn.commit()
        }

        val unwind = deskEngine.executeR2dUnwind(
            R2dUnwindRequest(
                entityId = entityA, rootEventId = ev1.eventId!!, actor = cfoA,
                originalOccurredOn = LocalDate.of(2026, 11, 7), originalAttributedPeriod = periodNov,
                reasonCode = "M04_MULTI_HOP_AND_GROUP", nowUtc = now.plusSeconds(12),
            ),
        )
        assertTrue(ev2.eventId!! in unwind.affectedEventIds, "Hop-2 record_link event MUST be unwound")
        assertTrue(ev3.eventId!! in unwind.affectedEventIds, "Hop-3 recursive record_link event MUST be unwound")
        assertTrue(evLot.eventId!! in unwind.affectedEventIds, "lot_genealogy descendant event MUST be unwound")
        assertTrue(unwind.reversalEventIds.size >= 2, "Events across 2026-11 and 2026-12 MUST produce per-(book,period) reversal events")

        val netBalance = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT COALESCE(SUM(functional_amount), 0) FROM public.ledger_leg WHERE entity_id = ? AND account_or_bin_id = 'EXP_M04_HOP'").use { ps ->
                ps.setString(1, entityA.value); ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
        }
        assertEquals(0L, netBalance, "Multi-hop + lot_genealogy unwind MUST bring net balance cleanly to ₩0")
    }

    @Test
    fun test08_m07ParameterizedCoaClassification_excludes6xx7xx9xxFromCogs_andRespectsEntityOverride() {
        val now = Instant.parse("2026-11-08T01:00:00Z")
        // Post on entityB in 2026-12: Revenue ₩100M, COGS 5010 ₩40M, Non-operating 9110 Interest Expense ₩25M, 7100 Non-operating ₩10M!
        writeGate.submit(
            SubmitBundle(
                entityId = entityB, actor = cfoB, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.m07_sale", occurredOn = LocalDate.of(2026, 12, 5), attributedPeriod = periodDec,
                compartmentId = "FINANCE", payload = mapOf("m07" to "rev"),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "1030_BANK", amount = MinorAmount(100_000_000L), functionalAmount = 100_000_000L, isCashLeg = true),
                    LedgerLegInput(accountOrBinId = "4010_SALES", amount = MinorAmount(-100_000_000L), functionalAmount = -100_000_000L),
                ),
                nowUtc = now,
            ),
        )
        writeGate.submit(
            SubmitBundle(
                entityId = entityB, actor = cfoB, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.m07_costs", occurredOn = LocalDate.of(2026, 12, 6), attributedPeriod = periodDec,
                compartmentId = "FINANCE", payload = mapOf("m07" to "costs"),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(40_000_000L), functionalAmount = 40_000_000L),
                    LedgerLegInput(accountOrBinId = "9110_INT_EXP", amount = MinorAmount(25_000_000L), functionalAmount = 25_000_000L),
                    LedgerLegInput(accountOrBinId = "7100_MISC_NONOP", amount = MinorAmount(10_000_000L), functionalAmount = 10_000_000L),
                    LedgerLegInput(accountOrBinId = "CUSTOM_6500_OPS", amount = MinorAmount(5_000_000L), functionalAmount = 5_000_000L),
                    LedgerLegInput(accountOrBinId = "1030_BANK", amount = MinorAmount(-80_000_000L), functionalAmount = -80_000_000L, isCashLeg = true),
                ),
                nowUtc = now.plusSeconds(5),
            ),
        )

        val beforeOverride = m4Scoreboard.queryRealizedMarginCashTimeline(entityB, caller = cfoB).first { it.attributedPeriod == "2026-12" }
        assertEquals(100_000_000L, beforeOverride.realizedRevenueMinor)
        assertEquals(40_000_000L, beforeOverride.realizedCostMinor, "9110/7100 non-operating accounts MUST NOT be miscategorized as COGS!")
        assertEquals(60_000_000L, beforeOverride.realizedMarginMinor)

        // Entity override: classify CUSTOM_6500_OPS explicitly as OPEX_SGA -> realizedCostMinor becomes ₩45M!
        deskEngine.configureEntityCoaClassification(entityB, "CUSTOM_6500_OPS", CoaAccountClass.OPEX_SGA, caller = cfoB, nowUtc = now.plusSeconds(10))
        val afterOverride = m4Scoreboard.queryRealizedMarginCashTimeline(entityB, caller = cfoB).first { it.attributedPeriod == "2026-12" }
        assertEquals(45_000_000L, afterOverride.realizedCostMinor, "Entity COA override MUST take precedence in v_m4_realized_margin_cash_timeline")
        assertEquals(55_000_000L, afterOverride.realizedMarginMinor)
    }

    @Test(
        dependsOnMethods = [
            "test04_b05AtomicSignBatchSplittingGuard_andMandatoryDbSplittingCaps",
            "test05_m02Lane5bVelocityQuotaConsumption_andAutomaticDowngradeTo5c",
            "test06_m03TierBNoBypassAuthorityCap_andRealBusinessCommitInPlanChildStep",
            "test07_m04RecursiveRecordLink_lotGenealogy_isCashLegBoundary_andMultiPeriodGrouping",
        ],
    )
    fun test09_b06ConcreteRecoveryMutations_credentialReset_seatHandover_andApplicationFreezeLift() {
        val baseNow = Instant.now().plusSeconds(10)

        // Helper to drive 2-of-3 quorum votes + timelock execution
        fun runRecovery(
            targetSeat: String,
            action: String,
            t0: Instant,
            newPersonTok: String? = null,
            newPrincipalKey: String? = null,
            handoverEff: Instant? = null,
        ): RecoveryQuorumRequestView {
            val req = authService.initiateRecoveryRequest(entityA, "REC_S1_2OF3", targetSeat, action, "S1_RECOVERY_TEST", cfoA, t0)
            val voteHash = CanonicalJson.sha256Tagged(
                CanonicalJson.serialize(
                    mapOf(
                        "schema" to "SignerSawCanonicalDoc_V1",
                        "kind" to "RECOVERY_QUORUM_VOTE",
                        "entity_id" to entityA.value,
                        "request_id" to req.requestId.toString(),
                        "quorum_id" to "REC_S1_2OF3",
                        "target_seat_id" to targetSeat,
                        "recovery_action" to action,
                    ),
                ),
            )
            authService.castRecoveryVote(entityA, req.requestId, cfoA, buildAssertion("cred_s1_cfo", cfoKeyPair, voteHash, ++cfoSignCount), rpId, originUrl, "TLSv1.3", t0.plusSeconds(2))
            authService.castRecoveryVote(entityA, req.requestId, ceoA, buildAssertion("cred_s1_ceo", ceoKeyPair, voteHash, ++ceoSignCount), rpId, originUrl, "TLSv1.3", t0.plusSeconds(4))
            val execHash = CanonicalJson.sha256Tagged(
                CanonicalJson.serialize(
                    mapOf(
                        "schema" to "SignerSawCanonicalDoc_V1",
                        "kind" to "RECOVERY_QUORUM_EXECUTE",
                        "entity_id" to entityA.value,
                        "request_id" to req.requestId.toString(),
                        "quorum_id" to "REC_S1_2OF3",
                        "target_seat_id" to targetSeat,
                        "recovery_action" to action,
                    ),
                ),
            )
            return authService.executeRecoveryAfterTimelock(
                entityId = entityA, requestId = req.requestId, executor = dirA, attributedPeriod = periodNov,
                passkeyAssertion = buildAssertion("cred_s1_dir", dirKeyPair, execHash, ++dirSignCount),
                nowUtc = t0.plusSeconds(25L * 3600L),
                newHolderPersonTokenId = newPersonTok,
                newHolderPrincipalKeyId = newPrincipalKey,
                handoverEffectiveFromUtc = handoverEff,
            )
        }

        // 1. CREDENTIAL_RESET revokes BOTH public.t1_person_credential AND approval_desk.t1_webauthn_passkey!
        val resCred = runRecovery("SEAT_FIN_MGR", "CREDENTIAL_RESET", baseNow)
        assertEquals(RecoveryQuorumState.EXECUTED, resCred.state)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, entityA)
            try {
                val coreStatus = conn.prepareStatement(
                    "SELECT status FROM public.t1_person_credential WHERE entity_id = ? AND person_token_id = ? AND valid_to_seq IS NULL ORDER BY valid_from_seq DESC LIMIT 1",
                ).use { ps -> ps.setString(1, entityA.value); ps.setString(2, finMgrA.personTokenId!!); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) } }
                assertEquals("REVOKED", coreStatus)
                val pkStatus = conn.prepareStatement(
                    "SELECT status FROM approval_desk.t1_webauthn_passkey WHERE entity_id = ? AND credential_id = 'cred_s1_fin'",
                ).use { ps -> ps.setString(1, entityA.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) } }
                assertEquals("REVOKED", pkStatus)
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }

        // 2. EMERGENCY_SEAT_HANDOVER transfers SEAT_OPS_LEAD atomically via tx.handoverSeatInTx!
        val tHandover = baseNow.plusSeconds(26L * 3600L)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,'pers_ops_new_a','pkey_ops_new_a','hw_ops_new_a','ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityA.value); ps.executeUpdate() }
            conn.commit()
        }
        val resHandover = runRecovery(
            "SEAT_OPS_LEAD", "EMERGENCY_SEAT_HANDOVER", tHandover,
            newPersonTok = "pers_ops_new_a", newPrincipalKey = "pkey_ops_new_a",
            handoverEff = tHandover.plusSeconds(25L * 3600L),
        )
        assertEquals(RecoveryQuorumState.EXECUTED, resHandover.state)
        writerPool.connection.use { conn ->
            val activeHolder = conn.prepareStatement(
                "SELECT person_token_id FROM public.t1_seat_holding WHERE entity_id = ? AND seat_id = 'SEAT_OPS_LEAD' AND valid_to_seq IS NULL ORDER BY valid_from_seq DESC LIMIT 1",
            ).use { ps -> ps.setString(1, entityA.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) } }
            assertEquals("pers_ops_new_a", activeHolder, "EMERGENCY_SEAT_HANDOVER MUST update public.t1_seat_holding atomically")
        }

        // 3. APPLICATION_FREEZE_LIFT: freeze blocks routeAction, then recovery lifts freeze cleanly!
        val tFreeze = baseNow.plusSeconds(52L * 3600L)
        authService.freezeEntityApplication(entityA, "INCIDENT_SUSPECTED_COMPROMISE", cfoA, nowUtc = tFreeze)
        assertTrue(authService.isEntityApplicationFrozen(entityA))
        val frozenRoute = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = entityA, actor = cfoA,
                actionSpec = ActionSpecMeta("vendor.finance.v1", "FN-01", "ap.post", "fin.ap_voucher", WorkflowCategory.ACCOUNTING_WORKFLOW),
                attributedPeriod = periodNov, amount = MinorAmount(100_000L), nowUtc = tFreeze.plusSeconds(1),
            ),
        )
        assertEquals(ApprovalLane.BLOCK, frozenRoute.lane)
        assertEquals("ERR_APPLICATION_FROZEN", frozenRoute.blockErrorCode)

        val resLift = runRecovery("SEAT_CFO", "APPLICATION_FREEZE_LIFT", tFreeze.plusSeconds(5))
        assertEquals(RecoveryQuorumState.EXECUTED, resLift.state)
        assertFalse(authService.isEntityApplicationFrozen(entityA), "APPLICATION_FREEZE_LIFT MUST clear entity_shadow_policy.application_frozen")
    }
}
