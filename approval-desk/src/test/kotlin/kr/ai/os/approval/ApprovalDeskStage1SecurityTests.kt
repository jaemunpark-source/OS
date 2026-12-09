package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.BatchItemDecision
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Card5tDisputeCommand
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MemoryDeskPort
import kr.ai.os.core.MemoryDeskTestSupportLoader
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PrecedentCommitCommand
import kr.ai.os.core.PrecedentCardSnapshot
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
        MemoryDeskTestSupportLoader.load().bootstrapMemorySchema(cfg, resetSchemas = false)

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
            enrollSelf(entityA, "cred_s1_cfo", cfoA, cfoKeyPair, bootTs)
            enrollSelf(entityA, "cred_s1_ceo", ceoA, ceoKeyPair, bootTs.plusSeconds(1))
            enrollSelf(entityA, "cred_s1_dir", dirA, dirKeyPair, bootTs.plusSeconds(2))
            enrollSelf(entityA, "cred_s1_fin", finMgrA, finMgrKeyPair, bootTs.plusSeconds(3))
        }
    }

    private fun enrollSelf(entityId: EntityId, credId: String, actor: ActorRef, kp: KeyPair, nowUtc: Instant) {
        val ch = authService.issueWebAuthnEnrollmentChallenge(entityId, rpId, actor, nowUtc = nowUtc)
        val clientData = CanonicalJson.serialize(mapOf("type" to "webauthn.create", "challenge" to ch.challengeB64, "origin" to originUrl))
        val authData = T1AuthAndRecoveryService.buildAuthenticatorData(rpId, 0x05, 0L)
        val cdHash = CanonicalJson.sha256Bytes(clientData.toByteArray(StandardCharsets.UTF_8))
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(kp.private)
            update(authData + cdHash)
        }.sign()
        authService.registerWebAuthnPasskey(
            entityId = entityId,
            credentialId = credId,
            personTokenId = actor.personTokenId!!,
            principalKeyId = actor.principalKeyId!!,
            rpId = rpId,
            publicKeySpkiB64 = b64(kp),
            caller = actor,
            nowUtc = nowUtc,
            enrollmentProof = WebAuthnEnrollmentProof(
                challengeId = ch.challengeId,
                clientDataJson = clientData,
                authenticatorData = authData,
                signatureDer = sig,
                expectedOrigin = originUrl,
                tlsVersion = "TLSv1.3",
            ),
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
        highRiskConfirmations: HighRiskConfirmations = HighRiskConfirmations(),
        rationaleCode: String? = null,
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
                "high_risk_confirmations" to highRiskConfirmations.toCanonicalMap(),
                "rationale_code" to rationaleCode,
                "precedent_rule_ko" to null,
                "precedent_valid_to_kst" to null,
            ),
        )
        return buildAssertion(credId, kp, CanonicalJson.sha256Tagged(doc), nextSignCount)
    }

    private fun buildPlanAssertion(
        entityId: EntityId,
        planId: UUID,
        @Suppress("UNUSED_PARAMETER") planTier: PlanTier,
        @Suppress("UNUSED_PARAMETER") aggregateCapMinor: Long,
        credId: String,
        kp: KeyPair,
        nextSignCount: Long,
        caller: ActorRef = cfoA,
    ): WebAuthnAssertion {
        val (_, docSha) = deskEngine.previewPlanFirstWysiwysDoc(entityId, planId, caller)
        return buildAssertion(credId, kp, docSha, nextSignCount)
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
        val s1ReplayCertSha = CanonicalJson.sha256Tagged("s1_replay_cert")
        A04AutonomyEngine(writerPool, authService, writeGate).recordReplayCertificate(
            entityId = entityA,
            moduleId = "FN-01",
            actionSpec = "ap.internal_reclass",
            certKind = "R2D_UNDO_REPLAY",
            certificateSha256 = s1ReplayCertSha,
            certifier = cfoA,
            nowUtc = now.minusSeconds(1),
        )
        val unlockStaged = writeGate.submit(
            SubmitBundle(
                entityId = entityA, actor = staffA, packId = "sys.core", moduleId = "FN-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 5), attributedPeriod = periodNov,
                compartmentId = "FINANCE", stageAsProposal = true, uiLaneLabel = "5D",
                payload = mapOf("module_id" to "FN-01", "unlock" to true, "rollout_week" to 5, "replay_certificate_sha256" to s1ReplayCertSha.removePrefix("sha256:")),
                nowUtc = now,
            ),
        )
        val cfoUnlockAct = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = entityA, proposalId = unlockStaged.stagedProposalId!!, actor = cfoA,
                expectedContentSha256 = unlockStaged.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(entityA, unlockStaged.stagedProposalId!!, unlockStaged.contentSha256!!, "cred_s1_cfo", cfoKeyPair, ++cfoSignCount),
                nowUtc = now.plusSeconds(1),
            ),
        ).t3ActId
        deskEngine.configureLane5bRolloutGate(
            entityId = entityA, moduleId = "FN-01", rolloutWeek = 5, exactUndoReplayPassed = true,
            replayCertificateSha256 = s1ReplayCertSha, cfoUnlockActId = cfoUnlockAct, enableLane5b = true,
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
        deskEngine.approvePlanFirstCard(
            entityA, tierAPlanId, cfoA, periodNov,
            passkeyAssertion = buildPlanAssertion(entityA, tierAPlanId, PlanTier.TIER_A_MANDATE_CHILD, 10_000_000L, "cred_s1_cfo", cfoKeyPair, ++cfoSignCount),
            nowUtc = now.plusSeconds(6),
        )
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
            val req = authService.initiateRecoveryRequest(
                entityId = entityA,
                quorumId = "REC_S1_2OF3",
                targetSeatId = targetSeat,
                recoveryAction = action,
                reasonCode = "S1_RECOVERY_TEST",
                initiator = cfoA,
                nowUtc = t0,
                newHolderPersonTokenId = newPersonTok,
                newHolderPrincipalKeyId = newPrincipalKey,
                handoverEffectiveFromUtc = handoverEff,
            )
            val voteHash = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryVoteWysiwysDoc(entityA, req))
            authService.castRecoveryVote(entityA, req.requestId, cfoA, buildAssertion("cred_s1_cfo", cfoKeyPair, voteHash, ++cfoSignCount), rpId, originUrl, "TLSv1.3", t0.plusSeconds(2))
            val afterV2 = authService.castRecoveryVote(entityA, req.requestId, ceoA, buildAssertion("cred_s1_ceo", ceoKeyPair, voteHash, ++ceoSignCount), rpId, originUrl, "TLSv1.3", t0.plusSeconds(4))
            val execHash = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(entityA, req))
            val postTimelockAuth = T1AuthAndRecoveryService(
                writerPool,
                authorityClock = java.time.Clock.fixed(afterV2.executableAfterUtc!!.plusSeconds(3600), java.time.ZoneOffset.UTC),
            )
            return postTimelockAuth.executeRecoveryAfterTimelock(
                entityId = entityA, requestId = req.requestId, executor = dirA, attributedPeriod = periodNov,
                passkeyAssertion = buildAssertion("cred_s1_dir", dirKeyPair, execHash, ++dirSignCount),
                tlsVersion = "TLSv1.3",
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

    // =========================================================================
    // Blind Audit 083c4bac Closure Proofs (4 Blockers / 5 Majors / 3 Minors)
    // =========================================================================

    @Test
    fun test10_blocker1_safeModuleTxExecutorExploits_all4VectorsAndRoleEscapeFailClosed() {
        val ent = EntityId("ENT_S1_AUDIT_B1")
        seedTenant(ent, "b1", withMatrixAndMandates = true)
        val staff = ActorRef(ActorKind.HUMAN, "human:staff_b1", "SEAT_STAFF", "pers_staff_b1", "pkey_staff_b1")
        val now = Instant.parse("2026-11-16T01:00:00Z")

        val staged = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 1_000_000L, payload = mapOf("tag" to "B1_PROBE"),
                nowUtc = now,
            ),
        )
        val propId = staged.stagedProposalId!!

        writeGate.withEntityChainTx(ent, requestedNowUtc = now.plusSeconds(10)) { tx ->
            val exec = tx.moduleExecutor()

            // Verify live DB sandbox role separation inside ModuleTxExecutor!
            val roRole = exec.queryReadOnly("SELECT current_user") { rs -> rs.next(); rs.getString(1) }
            assertEquals("l0_module_readonly", roRole, "queryReadOnly MUST run under l0_module_readonly")
            val wrRole = exec.queryModuleOwnedWriteReturning(
                "approval_desk",
                """
                INSERT INTO approval_desk.entity_shadow_policy (entity_id, shadow_year_5a_simulate, updated_at_utc)
                VALUES (?, TRUE, ?)
                ON CONFLICT (entity_id) DO UPDATE SET updated_at_utc = EXCLUDED.updated_at_utc
                RETURNING current_user
                """.trimIndent(),
                binder = { ps -> ps.setString(1, ent.value); ps.setTimestamp(2, Timestamp.from(now.plusSeconds(10))) },
            ) { rs -> rs.next(); rs.getString(1) }
            assertEquals("l0_mod_writer_approval_desk", wrRole, "executeModuleOwnedWrite MUST run under l0_mod_writer_<schema>")

            // Vector A: Nested block comment differential (/* /* */ ' */) + unclosed comment
            assertEquals(
                "ERR_READ_ONLY_QUERY_VIOLATION",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly(
                        "/* /* */ ' */ WITH x AS (UPDATE public.staged_proposal SET status = 'HACKED' WHERE proposal_id = '$propId' RETURNING 1) SELECT * FROM x /* ' */",
                    ) { rs -> rs.next() }
                }.code,
            )
            assertEquals(
                "ERR_READ_ONLY_QUERY_VIOLATION",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly(
                        "/* /* */ ' */ WITH x AS (DELETE FROM pii_vault.dek RETURNING 1) SELECT * FROM x /* ' */",
                    ) { rs -> rs.next() }
                }.code,
            )
            assertEquals(
                "ERR_UNCLOSED_SQL_COMMENT",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly("/* /* */ SELECT 1") { rs -> rs.next() }
                }.code,
            )

            // Vector B: PG C-escape string differential (E'\'')
            val vecB1 = assertFailsWith<Layer0Error> {
                exec.queryReadOnly(
                    "SELECT E'\\'' ; WITH x AS (UPDATE public.staged_proposal SET status = 'HACKED' WHERE proposal_id = '$propId' RETURNING 1) SELECT * FROM x -- '",
                ) { rs -> rs.next() }
            }
            assertTrue(vecB1.code in setOf("ERR_MULTI_STATEMENT_SQL_FORBIDDEN", "ERR_READ_ONLY_QUERY_VIOLATION"))
            assertEquals(
                "ERR_READ_ONLY_QUERY_VIOLATION",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly(
                        "WITH x AS (SELECT E'\\'' AS s), y AS (UPDATE public.staged_proposal SET status = 'HACKED' WHERE proposal_id = '$propId' RETURNING 1) SELECT * FROM x, y",
                    ) { rs -> rs.next() }
                }.code,
            )

            // Vector C: PG Unicode quoted identifier tenant hijack (pg_catalog.U&"\0073et_config")
            assertEquals(
                "ERR_UNICODE_SQL_ESCAPE_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly(
                        "SELECT pg_catalog.U&\"\\0073et_config\"('app.current_entity_id', '${entityB.value}', true)",
                    ) { rs -> rs.next() }
                }.code,
            )
            assertEquals(
                "ERR_READ_ONLY_QUERY_VIOLATION",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly(
                        "SELECT \"set_config\"('app.current_entity_id', '${entityB.value}', true)",
                    ) { rs -> rs.next() }
                }.code,
            )
            val curEntity = exec.queryReadOnly("SELECT current_setting('app.current_entity_id', true)") { rs ->
                rs.next(); rs.getString(1)
            }
            assertEquals(ent.value, curEntity, "Tenant GUC MUST remain pinned to ${ent.value}")

            // Vector D: Greedy ON CONFLICT ... DO NOTHING CTE swallow
            assertEquals(
                "ERR_MODULE_SCHEMA_BOUNDARY_VIOLATION",
                assertFailsWith<Layer0Error> {
                    exec.executeModuleOwnedWrite(
                        "approval_desk",
                        """
                        WITH j AS (
                            SELECT a.entity_id FROM approval_desk.entity_shadow_policy a
                            JOIN approval_desk.entity_shadow_policy b ON conflict
                        ),
                        hijack AS (
                            UPDATE public.staged_proposal SET status = 'HACKED' WHERE proposal_id = '$propId' RETURNING 1
                        )
                        INSERT INTO approval_desk.entity_shadow_policy (entity_id, shadow_year_5a_simulate)
                        VALUES ('${ent.value}', TRUE)
                        ON CONFLICT (entity_id) DO NOTHING
                        """.trimIndent(),
                    )
                }.code,
            )

            // Vector E: Role escape attempts (RESET ROLE, SET ROLE, dollar quotes, multi-statement)
            assertEquals(
                "ERR_READ_ONLY_QUERY_VIOLATION",
                assertFailsWith<Layer0Error> { exec.queryReadOnly("RESET ROLE") { rs -> rs.next() } }.code,
            )
            assertEquals(
                "ERR_READ_ONLY_QUERY_VIOLATION",
                assertFailsWith<Layer0Error> { exec.queryReadOnly("SET LOCAL ROLE l0_core_writer") { rs -> rs.next() } }.code,
            )
            assertEquals(
                "ERR_DOLLAR_QUOTED_SQL_FORBIDDEN",
                assertFailsWith<Layer0Error> { exec.queryReadOnly("SELECT \$\$hello\$\$") { rs -> rs.next() } }.code,
            )
            assertEquals(
                "ERR_MULTI_STATEMENT_SQL_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    exec.executeModuleOwnedWrite(
                        "approval_desk",
                        "UPDATE approval_desk.entity_shadow_policy SET updated_at_utc = now() WHERE entity_id = '${ent.value}'; RESET ROLE",
                    )
                }.code,
            )

            // Confirm public.staged_proposal was NEVER mutated
            val propStatus = exec.queryReadOnly(
                "SELECT status FROM public.staged_proposal WHERE entity_id = ? AND proposal_id = ?",
                binder = { ps -> ps.setString(1, ent.value); ps.setObject(2, propId) },
            ) { rs -> assertTrue(rs.next()); rs.getString(1) }
            assertEquals("PENDING_APPROVAL", propStatus)
        }

        // Direct DB-layer privilege defense-in-depth proof (bypassing Kotlin lexer completely):
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, ent)
                conn.createStatement().use { it.execute("SET LOCAL ROLE l0_module_readonly") }
                for (blockedSql in listOf(
                    "UPDATE public.staged_proposal SET status = 'HACKED' WHERE proposal_id = '$propId'",
                    "UPDATE approval_desk.entity_shadow_policy SET shadow_year_5a_simulate = FALSE WHERE entity_id = '${ent.value}'",
                    "SELECT COUNT(*) FROM pii_vault.dek",
                )) {
                    val sp = conn.setSavepoint()
                    val ex = assertFailsWith<SQLException> {
                        conn.createStatement().use { it.execute(blockedSql) }
                    }
                    assertEquals("42501", ex.sqlState, "l0_module_readonly MUST fail with 42501 on: $blockedSql")
                    conn.rollback(sp)
                }
                conn.createStatement().use { it.execute("RESET ROLE") }
                conn.createStatement().use { it.execute("SET LOCAL ROLE l0_mod_writer_approval_desk") }
                for (blockedSql in listOf(
                    "UPDATE public.staged_proposal SET status = 'HACKED' WHERE proposal_id = '$propId'",
                    "DELETE FROM pii_vault.dek",
                    "UPDATE t3.entity_chain_head SET policy_epoch = 999 WHERE entity_id = '${ent.value}'",
                    "DELETE FROM approval_desk.entity_shadow_policy WHERE entity_id = '${ent.value}'",
                )) {
                    val sp = conn.setSavepoint()
                    val ex = assertFailsWith<SQLException> {
                        conn.createStatement().use { it.execute(blockedSql) }
                    }
                    assertEquals("42501", ex.sqlState, "l0_mod_writer_approval_desk MUST fail with 42501 on: $blockedSql")
                    conn.rollback(sp)
                }
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }
    }

    @Test
    fun test11_blocker2_splittingCapsBypass_decoyCounterpartyRotatingContractAndMultiCounterparty() {
        val ent = EntityId("ENT_S1_AUDIT_B2")
        seedTenant(ent, "b2", withMatrixAndMandates = true)
        val staff = ActorRef(ActorKind.HUMAN, "human:staff_b2", "SEAT_STAFF", "pers_staff_b2", "pkey_staff_b2")
        val finMgr = ActorRef(ActorKind.HUMAN, "human:fin_b2", "SEAT_FIN_MGR", "pers_fin_b2", "pkey_fin_b2")
        val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_b2", "SEAT_CFO", "pers_cfo_b2", "pkey_cfo_b2", hw2faVerified = true)
        val now = Instant.parse("2026-11-16T02:00:00Z")

        // Configure BOTH (CP_SPLIT_B2, __ANY__) = 5M AND (CP_SPLIT_B2, CTR_EXACT_1) = 3.5M!
        deskEngine.configureEntitySplittingCapPolicy(
            entityId = ent, rolling24hCapMinor = 5_000_000L, rolling30dCapMinor = 15_000_000L,
            caller = cfo, counterpartyId = "CP_SPLIT_B2", contractId = "__ANY__", nowUtc = now,
        )
        deskEngine.configureEntitySplittingCapPolicy(
            entityId = ent, rolling24hCapMinor = 3_500_000L, rolling30dCapMinor = 10_000_000L,
            caller = cfo, counterpartyId = "CP_SPLIT_B2", contractId = "CTR_EXACT_1", nowUtc = now.plusSeconds(1),
        )
        deskEngine.configureEntitySplittingCapPolicy(
            entityId = ent, rolling24hCapMinor = 5_000_000L, rolling30dCapMinor = 15_000_000L,
            caller = cfo, counterpartyId = "CP_BATCH_ROT", contractId = "__ANY__", nowUtc = now.plusSeconds(2),
        )
        deskEngine.configureEntitySplittingCapPolicy(
            entityId = ent, rolling24hCapMinor = 50_000_000L, rolling30dCapMinor = 150_000_000L,
            caller = cfo, counterpartyId = "CP_MULTI_FIRST", contractId = "__ANY__", nowUtc = now.plusSeconds(3),
        )
        deskEngine.configureEntitySplittingCapPolicy(
            entityId = ent, rolling24hCapMinor = 2_000_000L, rolling30dCapMinor = 6_000_000L,
            caller = cfo, counterpartyId = "CP_MULTI_SECOND", contractId = "__ANY__", nowUtc = now.plusSeconds(4),
        )

        // 1. Legitimate ₩3M commit on (CP_SPLIT_B2, CTR_EXACT_1) succeeds (3M <= 3.5M exact and 3M <= 5M __ANY__).
        val p1 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 3_000_000L,
                payload = mapOf("counterparty_id" to "CP_SPLIT_B2", "contract_id" to "CTR_EXACT_1"),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(3_000_000L), functionalAmount = 3_000_000L, partyId = "CP_SPLIT_B2"),
                    LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-3_000_000L), functionalAmount = -3_000_000L, partyId = "CP_SPLIT_B2"),
                ),
                nowUtc = now.plusSeconds(5),
            ),
        )
        deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = p1.stagedProposalId!!, actor = finMgr,
                expectedContentSha256 = p1.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                counterpartyId = "CP_SPLIT_B2", contractId = "CTR_EXACT_1",
                nowUtc = now.plusSeconds(6),
            ),
        )

        // 2. PoC 5a: Decoy counterpartyId / decoy contractId contradicting staged proposal MUST fail closed!
        val p2 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 3_000_000L,
                payload = mapOf("counterparty_id" to "CP_SPLIT_B2", "contract_id" to "CTR_EXACT_1"),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(3_000_000L), functionalAmount = 3_000_000L, partyId = "CP_SPLIT_B2"),
                    LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-3_000_000L), functionalAmount = -3_000_000L, partyId = "CP_SPLIT_B2"),
                ),
                nowUtc = now.plusSeconds(7),
            ),
        )
        assertEquals(
            "ERR_COUNTERPARTY_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = p2.stagedProposalId!!, actor = finMgr,
                        expectedContentSha256 = p2.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        counterpartyId = "CP_DECOY_FAKE",
                        nowUtc = now.plusSeconds(8),
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_CONTRACT_ID_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = p2.stagedProposalId!!, actor = finMgr,
                        expectedContentSha256 = p2.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        counterpartyId = "CP_SPLIT_B2", contractId = "CTR_DECOY",
                        nowUtc = now.plusSeconds(9),
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_COUNTERPARTY_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signBatchCard(
                    entityId = ent,
                    itemDecisions = listOf(BatchItemDecision(p2.stagedProposalId!!, "APPROVE", p2.contentSha256!!)),
                    actor = finMgr,
                    itemCounterparties = mapOf(p2.stagedProposalId!! to "CP_DECOY_FAKE"),
                    nowUtc = now.plusSeconds(10),
                )
            }.code,
        )
        assertEquals(
            "ERR_COUNTERPARTY_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signOptionsFirstCard(
                    OptionsFirstSignRequest(
                        entityId = ent, proposalId = p2.stagedProposalId!!, actor = finMgr,
                        expectedContentSha256 = p2.contentSha256!!, attributedPeriod = periodNov,
                        moduleId = "FN-01", packId = "vendor.finance.v1", recordType = "fin.ap_voucher",
                        compartmentId = "FINANCE",
                        options = listOf(
                            OptionCandidate("OPT_A", "A", 3_000_000L, 0, 0, "REVERSIBLE", "risk_a", "sha256:opt_a", payload = mapOf("counterparty_id" to "CP_SPLIT_B2")),
                            OptionCandidate("OPT_B", "B", 2_000_000L, 0, 0, "REVERSIBLE", "risk_b", "sha256:opt_b", payload = mapOf("counterparty_id" to "CP_SPLIT_B2")),
                        ),
                        chosenOptionCode = "OPT_A",
                        outcomeWatch = OutcomeWatchSpec("ap_check", listOf("CP_SPLIT_B2"), 30),
                        rationaleCode = "TEST_OPT",
                        counterpartyId = "CP_DECOY_FAKE",
                        nowUtc = now.plusSeconds(11),
                    ),
                )
            }.code,
        )

        // 3. PoC 5b: Rotating contractId (CTR_ROTATED_2) MUST still be blocked by (CP_SPLIT_B2, __ANY__) = 5M cap (3M + 3M = 6M > 5M)!
        val pRot = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 3_000_000L,
                payload = mapOf("counterparty_id" to "CP_SPLIT_B2", "contract_id" to "CTR_ROTATED_2"),
                nowUtc = now.plusSeconds(12),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = pRot.stagedProposalId!!, actor = finMgr,
                        expectedContentSha256 = pRot.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        nowUtc = now.plusSeconds(13),
                    ),
                )
            }.code,
        )

        // 4. Dual cap enforcement: ₩1M on CTR_EXACT_1 is within __ANY__ (4M <= 5M) BUT exceeds exact CTR_EXACT_1 cap (4M > 3.5M)!
        val pExactBreach = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 1_000_000L,
                payload = mapOf("counterparty_id" to "CP_SPLIT_B2", "contract_id" to "CTR_EXACT_1"),
                nowUtc = now.plusSeconds(14),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = pExactBreach.stagedProposalId!!, actor = finMgr,
                        expectedContentSha256 = pExactBreach.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        nowUtc = now.plusSeconds(15),
                    ),
                )
            }.code,
        )

        // 5. Rotating contractId INSIDE a single signBatchCard (3M CTR_B1 + 3M CTR_B2 = 6M > 5M __ANY__) MUST fail closed atomically!
        val b1 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 3_000_000L,
                payload = mapOf("counterparty_id" to "CP_BATCH_ROT", "contract_id" to "CTR_B1"),
                nowUtc = now.plusSeconds(16),
            ),
        )
        val b2 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 3_000_000L,
                payload = mapOf("counterparty_id" to "CP_BATCH_ROT", "contract_id" to "CTR_B2"),
                nowUtc = now.plusSeconds(17),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signBatchCard(
                    entityId = ent,
                    itemDecisions = listOf(
                        BatchItemDecision(b1.stagedProposalId!!, "APPROVE", b1.contentSha256!!),
                        BatchItemDecision(b2.stagedProposalId!!, "APPROVE", b2.contentSha256!!),
                    ),
                    actor = finMgr,
                    nowUtc = now.plusSeconds(18),
                )
            }.code,
        )

        // 6. Multi-counterparty proposal: second counterparty (CP_MULTI_SECOND cap 2M) MUST still block 3M even if first counterparty cap is 50M!
        val pMulti = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 3_000_000L,
                payload = mapOf("counterparty_id" to "CP_MULTI_FIRST"),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(3_000_000L), functionalAmount = 3_000_000L, partyId = "CP_MULTI_FIRST"),
                    LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-3_000_000L), functionalAmount = -3_000_000L, partyId = "CP_MULTI_SECOND"),
                ),
                nowUtc = now.plusSeconds(19),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = pMulti.stagedProposalId!!, actor = finMgr,
                        expectedContentSha256 = pMulti.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        nowUtc = now.plusSeconds(20),
                    ),
                )
            }.code,
        )
    }

    @Test
    fun test12_blocker3_emergencySeatHandover_unvotedRecipientAndInactiveCredentialBlocked() {
        val ent = EntityId("ENT_S1_AUDIT_B3")
        seedTenant(ent, "b3", withMatrixAndMandates = true)
        val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_b3", "SEAT_CFO", "pers_cfo_b3", "pkey_cfo_b3", hw2faVerified = true)
        val ceo = ActorRef(ActorKind.HUMAN, "human:ceo_b3", "SEAT_CEO", "pers_ceo_b3", "pkey_ceo_b3", hw2faVerified = true)
        val dir = ActorRef(ActorKind.HUMAN, "human:dir_b3", "SEAT_DIR_IND", "pers_dir_b3", "pkey_dir_b3", hw2faVerified = true)
        val kpCfo = genP256()
        val kpCeo = genP256()
        val kpDir = genP256()
        val t0 = Instant.now().plusSeconds(10)

        enrollSelf(ent, "cred_b3_cfo", cfo, kpCfo, t0)
        enrollSelf(ent, "cred_b3_ceo", ceo, kpCeo, t0.plusSeconds(1))
        enrollSelf(ent, "cred_b3_dir", dir, kpDir, t0.plusSeconds(2))

        // Seed active credentials for BOTH voted target and unvoted attacker (to prove substitution fails even when attacker has active cred!)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            for ((tok, pk) in listOf("pers_voted_ok" to "pkey_voted_ok", "pers_unvoted_evil" to "pkey_unvoted_evil")) {
                conn.prepareStatement(
                    "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                    ps.setString(3, tok); ps.setString(4, pk); ps.setString(5, "hw_$tok")
                    ps.executeUpdate()
                }
            }
            conn.commit()
        }

        // 1. Missing handover target at open -> ERR_RECOVERY_HANDOVER_TARGET_REQUIRED
        assertEquals(
            "ERR_RECOVERY_HANDOVER_TARGET_REQUIRED",
            assertFailsWith<Layer0Error> {
                authService.initiateRecoveryRequest(
                    entityId = ent, quorumId = "REC_S1_2OF3", targetSeatId = "SEAT_OPS_LEAD",
                    recoveryAction = "EMERGENCY_SEAT_HANDOVER", reasonCode = "MISSING_TARGET",
                    initiator = cfo, nowUtc = t0.plusSeconds(3),
                )
            }.code,
        )

        // 2. Principal without ACTIVE public.t1_person_credential -> ERR_HANDOVER_CREDENTIAL_INACTIVE at open AND in WriteGateTx!
        assertEquals(
            "ERR_HANDOVER_CREDENTIAL_INACTIVE",
            assertFailsWith<Layer0Error> {
                authService.initiateRecoveryRequest(
                    entityId = ent, quorumId = "REC_S1_2OF3", targetSeatId = "SEAT_OPS_LEAD",
                    recoveryAction = "EMERGENCY_SEAT_HANDOVER", reasonCode = "GHOST_TARGET",
                    initiator = cfo, nowUtc = t0.plusSeconds(4),
                    newHolderPersonTokenId = "pers_no_cred", newHolderPrincipalKeyId = "pkey_no_cred",
                )
            }.code,
        )
        assertEquals(
            "ERR_HANDOVER_CREDENTIAL_INACTIVE",
            assertFailsWith<Layer0Error> {
                writeGate.withEntityChainTx(ent, requestedNowUtc = t0.plusSeconds(5)) { tx ->
                    tx.handoverSeatInTx(
                        seatId = "SEAT_OPS_LEAD",
                        newPersonTokenId = "pers_no_cred",
                        newPrincipalKeyId = "pkey_no_cred",
                        effectiveFromUtc = t0.plusSeconds(5),
                        attributedPeriod = periodNov,
                        actor = cfo,
                    )
                }
            }.code,
        )

        // 3. Open quorum bound to ("pers_voted_ok", "pkey_voted_ok"), vote 2-of-3, then try substituting ("pers_unvoted_evil", "pkey_unvoted_evil")!
        val req = authService.initiateRecoveryRequest(
            entityId = ent, quorumId = "REC_S1_2OF3", targetSeatId = "SEAT_OPS_LEAD",
            recoveryAction = "EMERGENCY_SEAT_HANDOVER", reasonCode = "HANDOVER_BINDING_TEST",
            initiator = cfo, nowUtc = t0.plusSeconds(6),
            newHolderPersonTokenId = "pers_voted_ok", newHolderPrincipalKeyId = "pkey_voted_ok",
            handoverEffectiveFromUtc = t0.plusSeconds(25L * 3600L),
        )
        val voteHash = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryVoteWysiwysDoc(ent, req))
        authService.castRecoveryVote(ent, req.requestId, cfo, buildAssertion("cred_b3_cfo", kpCfo, voteHash, 1L), rpId, originUrl, "TLSv1.3", t0.plusSeconds(8))
        val afterB3V2 = authService.castRecoveryVote(ent, req.requestId, ceo, buildAssertion("cred_b3_ceo", kpCeo, voteHash, 1L), rpId, originUrl, "TLSv1.3", t0.plusSeconds(10))

        // Direct DB mutation of bound handover target MUST be blocked by immutability trigger!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, ent)
                assertFailsWith<SQLException> {
                    conn.prepareStatement(
                        "UPDATE approval_desk.recovery_quorum_request SET new_holder_person_token_id = 'pers_unvoted_evil' WHERE request_id = ?",
                    ).use { ps -> ps.setObject(1, req.requestId); ps.executeUpdate() }
                }
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }

        // Execution attempting to substitute unvoted attacker MUST fail closed with ERR_HANDOVER_TARGET_MISMATCH!
        val execHash = CanonicalJson.sha256Tagged(T1AuthAndRecoveryService.buildRecoveryExecuteWysiwysDoc(ent, req))
        val postTimelockB3Auth = T1AuthAndRecoveryService(
            writerPool,
            authorityClock = java.time.Clock.fixed(afterB3V2.executableAfterUtc!!.plusSeconds(3600), java.time.ZoneOffset.UTC),
        )
        assertEquals(
            "ERR_HANDOVER_TARGET_MISMATCH",
            assertFailsWith<Layer0Error> {
                postTimelockB3Auth.executeRecoveryAfterTimelock(
                    entityId = ent, requestId = req.requestId, executor = dir, attributedPeriod = periodNov,
                    passkeyAssertion = buildAssertion("cred_b3_dir", kpDir, execHash, 1L),
                    tlsVersion = "TLSv1.3",
                    nowUtc = t0.plusSeconds(25L * 3600L),
                    newHolderPersonTokenId = "pers_unvoted_evil",
                    newHolderPrincipalKeyId = "pkey_unvoted_evil",
                    handoverEffectiveFromUtc = t0.plusSeconds(25L * 3600L),
                )
            }.code,
        )
        // Seat holder MUST still be original pers_ops_b3 (zero unauthorized seat mutation)!
        writerPool.connection.use { conn ->
            val curHolder = conn.prepareStatement(
                "SELECT person_token_id FROM public.t1_seat_holding WHERE entity_id = ? AND seat_id = 'SEAT_OPS_LEAD' AND valid_to_seq IS NULL ORDER BY valid_from_seq DESC LIMIT 1",
            ).use { ps -> ps.setString(1, ent.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) } }
            assertEquals("pers_ops_b3", curHolder)
        }
    }

    @Test
    fun test13_blocker4_m4SecurityBarrierNoSideChannelLeak_andCrutchSettledOutcomeUnsetGucZeroRows() {
        val entA = EntityId("ENT_S1_AUDIT_B4A")
        val entB = EntityId("ENT_S1_AUDIT_B4B")
        seedTenant(entA, "b4a", withMatrixAndMandates = true)
        seedTenant(entB, "b4b", withMatrixAndMandates = true)
        val staffB = ActorRef(ActorKind.HUMAN, "human:staff_b4b", "SEAT_STAFF", "pers_staff_b4b", "pkey_staff_b4b")
        val now = Instant.parse("2026-11-16T03:00:00Z")

        // 1. Verify ALL 5 M4 views carry security_barrier=true in pg_class.reloptions!
        val expectedViews = setOf(
            "v_m4_realized_margin_cash_timeline",
            "v_m4_pending_pumeui_and_ignored_queue",
            "v_m4_object_reversal_edit_rates",
            "v_m4_comm398_pending_queue",
            "v_m4_a04_module_rung_status",
        )
        writerPool.connection.use { conn ->
            val securedViews = mutableSetOf<String>()
            conn.prepareStatement(
                """
                SELECT c.relname, c.reloptions
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'approval_desk' AND c.relkind = 'v'
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        @Suppress("UNCHECKED_CAST")
                        val opts = (rs.getArray(2)?.array as? Array<String>)?.toSet() ?: emptySet()
                        if ("security_barrier=true" in opts) securedViews.add(rs.getString(1))
                    }
                }
            }
            assertEquals(expectedViews, securedViews, "ALL 5 M4 views MUST have security_barrier=true")
        }

        // 2. Seed CASH_BLOCKING Art. 398 pending proposal on entB, then run exact division-by-zero predicate-pushdown query as l0_pack_reader on entA!
        val cfoB = ActorRef(ActorKind.HUMAN, "human:cfo_b4b", "SEAT_CFO", "pers_cfo_b4b", "pkey_cfo_b4b", hw2faVerified = true)
        deskEngine.registerRelatedParty(entB, "CP_RP_SIDECHAN", "SEAT_CEO", "pers_ceo_b4b", "pkey_ceo_b4b", "CONTROLLED_CORP", caller = cfoB, nowUtc = now)
        val propB = writeGate.submit(
            SubmitBundle(
                entityId = entB, actor = staffB, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5D", isSpotOverride = true, exposureMinor = 9_000_000L,
                payload = mapOf("counterparty_id" to "CP_RP_SIDECHAN"),
                nowUtc = now.plusSeconds(1),
            ),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            val urg = conn.prepareStatement("SELECT urgency_tier FROM public.staged_proposal WHERE proposal_id = ?").use { ps ->
                ps.setObject(1, propB.stagedProposalId!!)
                ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getString(1) }
            }
            if (urg != "CASH_BLOCKING") {
                conn.prepareStatement("UPDATE public.staged_proposal SET urgency_tier = 'CASH_BLOCKING' WHERE proposal_id = ?").use { ps ->
                    ps.setObject(1, propB.stagedProposalId!!); ps.executeUpdate()
                }
            }
            conn.commit()
        }
        deskEngine.openComm398BoardResolution(entB, propB.stagedProposalId!!, "CP_RP_SIDECHAN", 9_000_000L, 3)

        readerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entA)
                conn.createStatement().use { it.execute("SET LOCAL enable_nestloop = off") }
                val rows = conn.prepareStatement(
                    """
                    SELECT resolution_id
                    FROM approval_desk.v_m4_comm398_pending_queue
                    WHERE 1 / (CASE WHEN urgency_tier = 'CASH_BLOCKING' THEN 0 ELSE 1 END) = 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.executeQuery().use { rs ->
                        var count = 0
                        while (rs.next()) count++
                        count
                    }
                }
                assertEquals(0, rows, "security_barrier=true MUST block division-by-zero side-channel probe across tenants")
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }

        // 3. Seed crutch_settled_outcome on entB and prove l0_core_writer with UNSET GUC sees strictly 0 rows!
        val a04 = A04AutonomyEngine(writerPool, authService, writeGate)
        a04.recordSettledOutcome(
            entityId = entB, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence",
            diversityKey = "WO_RLS_1", exposureMinor = 1_500_000L, settledOn = LocalDate.of(2026, 11, 16),
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.createStatement().use { it.execute("RESET app.current_entity_id") }
                val unsetCount = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.crutch_settled_outcome").use { ps ->
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                assertEquals(0L, unsetCount, "pol_crutch_settled_outcome_select MUST return 0 rows for l0_core_writer when app.current_entity_id is unset")
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }
    }

    @Test
    fun test14_major1_and_major2_planChildEffNowAndComm398_cfoBackdateAndUnauthPasskeyBlocked() {
        val ent = EntityId("ENT_S1_AUDIT_M12")
        seedTenant(ent, "m12", withMatrixAndMandates = true)
        val staff = ActorRef(ActorKind.HUMAN, "human:staff_m12", "SEAT_STAFF", "pers_staff_m12", "pkey_staff_m12")
        val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_m12", "SEAT_CFO", "pers_cfo_m12", "pkey_cfo_m12", hw2faVerified = true)
        val t0 = Instant.parse("2026-11-16T04:00:00Z")
        val kpCfoM12 = genP256()
        enrollSelf(ent, "cred_m12_cfo", cfo, kpCfoM12, t0.minusSeconds(10))
        var m12SignCnt = 0L

        // Disable shadow simulation so COMMIT_5A path is live for this test entity
        deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, caller = cfo, nowUtc = t0)
        deskEngine.configureEntitySplittingCapPolicy(ent, 100_000_000L, 300_000_000L, caller = cfo, nowUtc = t0.plusSeconds(1))

        // MAJOR-1a: Expired execution plan with backdated nowUtc MUST fail closed with ERR_PLAN_EXPIRED via effNow!
        val (expPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = staff, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "만료 테스트 계획",
                parentMandateId = "MND_S1_MRO", aggregateCap = MinorAmount(5_000_000L),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", "MRO-1", listOf("CP_MRO_S1"), 2_000_000L, 500)),
                interruptTriggers = listOf("PRICE_DRIFT_GT_5PCT"),
                validFromUtc = t0, validToUtc = t0.plusSeconds(3600L),
                attributedPeriod = periodNov, nowUtc = t0.plusSeconds(2),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, expPlanId, cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, expPlanId, PlanTier.TIER_A_MANDATE_CHILD, 5_000_000L, "cred_m12_cfo", kpCfoM12, ++m12SignCnt, caller = cfo),
            nowUtc = t0.plusSeconds(10),
        )
        // Advance entity chain past validToUtc (t0 + 3600s)
        deskEngine.configureEntitySplittingCapPolicy(ent, 100_000_000L, 300_000_000L, caller = cfo, nowUtc = t0.plusSeconds(7200L))
        assertEquals(
            "ERR_PLAN_EXPIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = expPlanId, actor = cfo, requestedLane = ApprovalLane.COMMIT_5A,
                    partyId = "CP_MRO_S1", amountMinor = 1_000_000L, unitPriceDriftBps = 0,
                    nowUtc = t0.plusSeconds(1800L), // backdated BEFORE validToUtc!
                    attributedPeriod = periodNov,
                )
            }.code,
        )

        // MAJOR-1b: Post-approval related-party registration MUST block executePlanChildStep with ERR_COMM398_RELATED_PARTY_REQUIRES_5D_BOARD!
        val tPlan2 = t0.plusSeconds(7210L)
        val (rpPlanId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = staff, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "특수관계인 차단 계획",
                parentMandateId = "MND_S1_MRO", aggregateCap = MinorAmount(5_000_000L),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", "MRO-2", listOf("CP_MRO_S1"), 2_000_000L, 500)),
                interruptTriggers = listOf("PRICE_DRIFT_GT_5PCT"),
                validFromUtc = tPlan2, validToUtc = tPlan2.plusSeconds(86_400L),
                attributedPeriod = periodNov, nowUtc = tPlan2.plusSeconds(1),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, rpPlanId, cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, rpPlanId, PlanTier.TIER_A_MANDATE_CHILD, 5_000_000L, "cred_m12_cfo", kpCfoM12, ++m12SignCnt, caller = cfo),
            nowUtc = tPlan2.plusSeconds(5),
        )
        deskEngine.registerRelatedParty(ent, "CP_MRO_S1", "SEAT_CEO", "pers_ceo_m12", "pkey_ceo_m12", "CONTROLLED_CORP", caller = cfo, nowUtc = tPlan2.plusSeconds(10))
        assertEquals(
            "ERR_COMM398_RELATED_PARTY_REQUIRES_5D_BOARD",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = rpPlanId, actor = cfo, requestedLane = ApprovalLane.COMMIT_5A,
                    partyId = "CP_MRO_S1", amountMinor = 1_000_000L, unitPriceDriftBps = 0,
                    nowUtc = tPlan2.plusSeconds(15), attributedPeriod = periodNov,
                )
            }.code,
        )

        // MAJOR-2a: Backdated nowUtc MUST NOT resurrect an expired acting CFO on M4CfoScoreboardService!
        val entAct = EntityId("ENT_S1_AUDIT_M2_ACT")
        seedTenant(entAct, "m2act", withMatrixAndMandates = false)
        val actingCfo = ActorRef(ActorKind.HUMAN, "human:acting_cfo_m2", "SEAT_CFO", "pers_acting_cfo_m2", "pkey_acting_cfo_m2", hw2faVerified = true)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entAct.value)
                ps.setString(3, actingCfo.personTokenId!!); ps.setString(4, actingCfo.principalKeyId!!); ps.setString(5, "hw_acting_m2")
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.t1_seat_holding
                    (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_to_utc, valid_from_seq)
                VALUES (?,?,?,?,?,?,'ACTING',?,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, "hold_acting_expired_m2")
                ps.setString(3, entAct.value); ps.setString(4, "SEAT_CFO")
                ps.setString(5, actingCfo.personTokenId!!); ps.setString(6, actingCfo.principalKeyId!!)
                ps.setTimestamp(7, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z")))
                ps.setTimestamp(8, Timestamp.from(Instant.parse("2026-11-05T00:00:00Z")))
                ps.executeUpdate()
            }
            conn.commit()
        }
        assertEquals(
            "ERR_M4_CFO_AUTHORITY_REQUIRED",
            assertFailsWith<Layer0Error> {
                m4Scoreboard.queryPendingPumeuiAndIgnoredQueue(entAct, actingCfo, nowUtc = Instant.parse("2026-11-02T00:00:00Z"))
            }.code,
        )

        // MAJOR-2b: Deprecated unauthenticated registerWebAuthnPasskey MUST fail closed EVEN on a fresh entity with 0 passkeys!
        val kpGenesis = genP256()
        val cfoFresh = ActorRef(ActorKind.HUMAN, "human:cfo_m2act", "SEAT_CFO", "pers_cfo_m2act", "pkey_cfo_m2act", hw2faVerified = true)
        @Suppress("DEPRECATION")
        assertEquals(
            "ERR_WEBAUTHN_CALLER_REQUIRED",
            assertFailsWith<Layer0Error> {
                authService.registerWebAuthnPasskey(
                    entAct, "cred_genesis_unauth", cfoFresh.personTokenId!!, cfoFresh.principalKeyId!!, rpId, b64(kpGenesis),
                )
            }.code,
        )
    }

    @Test
    fun test15_major3_frozenEntityBlocksAllSecondaryMutatingEndpoints() {
        val ent = EntityId("ENT_S1_AUDIT_M3")
        seedTenant(ent, "m3", withMatrixAndMandates = true)
        val staff = ActorRef(ActorKind.HUMAN, "human:staff_m3", "SEAT_STAFF", "pers_staff_m3", "pkey_staff_m3")
        val opsLead = ActorRef(ActorKind.HUMAN, "human:ops_m3", "SEAT_OPS_LEAD", "pers_ops_m3", "pkey_ops_m3")
        val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_m3", "SEAT_CFO", "pers_cfo_m3", "pkey_cfo_m3", hw2faVerified = true)
        val now = Instant.parse("2026-11-16T05:00:00Z")
        val a04 = A04AutonomyEngine(writerPool, authService, writeGate)

        // Seed a staged proposal + related party + board resolution BEFORE freezing
        deskEngine.registerRelatedParty(ent, "CP_RP_M3", "SEAT_CEO", "pers_ceo_m3", "pkey_ceo_m3", "CONTROLLED_CORP", caller = cfo, nowUtc = now)
        val prop = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5D", exposureMinor = 2_000_000L, payload = mapOf("counterparty_id" to "CP_RP_M3"),
                nowUtc = now.plusSeconds(1),
            ),
        )
        val resId = deskEngine.openComm398BoardResolution(ent, prop.stagedProposalId!!, "CP_RP_M3", 2_000_000L, 3)

        // Freeze entity application!
        authService.freezeEntityApplication(ent, "INCIDENT_M3_LOCKDOWN", cfo, nowUtc = now.plusSeconds(5))
        assertTrue(authService.isEntityApplicationFrozen(ent))

        // ALL 4 A04AutonomyEngine mutating endpoints MUST reject with ERR_APPLICATION_FROZEN!
        assertEquals(
            "ERR_APPLICATION_FROZEN",
            assertFailsWith<Layer0Error> {
                a04.recordSettledOutcome(ent, "MF-01", "mf01.internal_wo_resequence", "DIV_1", 1_500_000L, LocalDate.of(2026, 11, 16))
            }.code,
        )
        assertEquals(
            "ERR_APPLICATION_FROZEN",
            assertFailsWith<Layer0Error> {
                a04.recordBlindCheck(ent, "MF-01", "mf01.internal_wo_resequence", sampleSize = 15, defectCount = 0, passed = true, checkedAtUtc = now.plusSeconds(6), reviewerSeatId = "SEAT_CFO")
            }.code,
        )
        assertEquals(
            "ERR_APPLICATION_FROZEN",
            assertFailsWith<Layer0Error> {
                a04.graduateActionSpec(
                    A04GraduationRequest(
                        entityId = ent, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence",
                        mandateId = "MND_S1_MRO", ownerActor = opsLead, cfoActor = cfo, attributedPeriod = periodNov,
                        twelveMonthReplayPassed = true, r2dUndoReplayPassed = true, preDispatchCutoffConfigured = true,
                        nowUtc = now.plusSeconds(7),
                    ),
                )
            }.code,
        )
        // CG4-AD-B14: Safety auto-fallback demotion/closure MUST remain exempt while frozen (reaches entitlement check instead of ERR_APPLICATION_FROZEN)!
        assertEquals(
            "ERR_MODULE_NOT_LIVE",
            assertFailsWith<Layer0Error> {
                a04.evaluateAndEnforceAutoFallback(ent, "MF-01", "mf01.internal_wo_resequence", periodNov, nowUtc = now.plusSeconds(8))
            }.code,
            "Safety auto-fallback MUST bypass ERR_APPLICATION_FROZEN and proceed to entitlement evaluation",
        )

        // ALL 6+ ApprovalDeskEngine secondary mutating endpoints MUST reject with ERR_APPLICATION_FROZEN!
        assertEquals(
            "ERR_APPLICATION_FROZEN",
            assertFailsWith<Layer0Error> {
                deskEngine.revertTeamPrecedent(ent, "prec_any", cfo, periodNov, nowUtc = now.plusSeconds(9))
            }.code,
        )
        assertEquals(
            "ERR_APPLICATION_FROZEN",
            assertFailsWith<Layer0Error> {
                deskEngine.recordTruthConflict5T(
                    entityId = ent, compartmentId = "FINANCE", contractId = "CTR-1", partyId = "CP_1",
                    claimChannel = "EMAIL_FORWARD", originTaint = OriginTaint.EXTERNAL_UNTRUSTED,
                    signedAmountMinor = 1_000_000L, claimedAmountMinor = 1_200_000L,
                    claimSummaryKo = "동결 상태 테스트", disposition = TruthConflictDisposition.REJECT_UNSUPPORTED_CLAIM,
                    rationaleCode = "FREEZE_TEST", actor = cfo, nowUtc = now.plusSeconds(10),
                )
            }.code,
        )
        assertEquals(
            "ERR_APPLICATION_FROZEN",
            assertFailsWith<Layer0Error> {
                deskEngine.openComm398BoardResolution(ent, prop.stagedProposalId!!, "CP_RP_M3", 2_000_000L, 3)
            }.code,
        )
        assertEquals(
            "ERR_APPLICATION_FROZEN",
            assertFailsWith<Layer0Error> {
                deskEngine.castComm398BoardVote(ent, resId, cfo, nowUtc = now.plusSeconds(11))
            }.code,
        )
        assertEquals(
            "ERR_APPLICATION_FROZEN",
            assertFailsWith<Layer0Error> {
                deskEngine.configureLane5bRolloutGate(ent, "FN-01", 5, true, "sha256:abc", null, enableLane5b = false, nowUtc = now.plusSeconds(12))
            }.code,
        )
        assertEquals(
            "ERR_APPLICATION_FROZEN",
            assertFailsWith<Layer0Error> {
                deskEngine.recordBt03DiffReview(
                    Bt03DiffReviewRequest(
                        entityId = ent, attributedPeriod = periodNov, reviewKind = "ERP_DIFF_REVIEW",
                        erpReferenceId = "ERP-1", diffWonMinor = 0L, exceptionCode = "NONE",
                        reviewer = cfo, nowUtc = now.plusSeconds(13),
                    ),
                )
            }.code,
        )
        // Recovery path stays exempt while frozen!
        val liftReq = authService.initiateRecoveryRequest(ent, "REC_S1_2OF3", "SEAT_CFO", "APPLICATION_FREEZE_LIFT", "UNFREEZE_TEST", cfo, now.plusSeconds(14))
        assertEquals(RecoveryQuorumState.PENDING_VOTES, liftReq.state)
    }

    @Test
    fun test16_major4_and_major5_fixedAsset20xx8180Legs_customDisabledBranches_lane5bSplittingAndRouteActionClockClamp() {
        val ent = EntityId("ENT_S1_AUDIT_M45")
        seedTenant(ent, "m45", withMatrixAndMandates = true)
        val staff = ActorRef(ActorKind.HUMAN, "human:staff_m45", "SEAT_STAFF", "pers_staff_m45", "pkey_staff_m45")
        val finMgr = ActorRef(ActorKind.HUMAN, "human:fin_m45", "SEAT_FIN_MGR", "pers_fin_m45", "pkey_fin_m45")
        val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_m45", "SEAT_CFO", "pers_cfo_m45", "pkey_cfo_m45", hw2faVerified = true)
        val agent = ActorRef(ActorKind.AGENT, "agent:ops_m45", agentId = "AGENT_OPS_M45", sponsorSeatId = "SEAT_OPS_LEAD")
        val now = Instant.parse("2026-11-16T06:00:00Z")

        // MAJOR-4a: Smuggled 20xx/8180 fixed-asset depreciation legs inside generic FN-01 / fin.ap_voucher MUST fail closed!
        val faProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 2_000_000L, payload = mapOf("counterparty_id" to "CP_GENERIC"),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "20100_MACHINERY", amount = MinorAmount(2_000_000L), functionalAmount = 2_000_000L),
                    LedgerLegInput(accountOrBinId = "81800_DEPRECIATION", amount = MinorAmount(-2_000_000L), functionalAmount = -2_000_000L),
                ),
                nowUtc = now,
            ),
        )
        assertEquals(
            "ERR_DISABLED_VERIFIED_BRANCH",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = faProp.stagedProposalId!!, actor = finMgr,
                        expectedContentSha256 = faProp.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        nowUtc = now.plusSeconds(1),
                    ),
                )
            }.code,
        )

        // MAJOR-4b: Per-entity entity_shadow_policy.disabled_branches is loaded & enforced dynamically!
        deskEngine.configureEntityShadowPolicy(
            entityId = ent, shadowYear5aSimulate = false, caller = cfo, nowUtc = now.plusSeconds(2),
            disabledBranches = Bt05DisabledBranchGuard.DEFAULT_DISABLED_BRANCHES + "custom_entity_gate_z",
        )
        assertEquals(
            "ERR_DISABLED_VERIFIED_BRANCH",
            assertFailsWith<Layer0Error> {
                deskEngine.routeAction(
                    LaneRouteRequest(
                        entityId = ent, actor = agent,
                        actionSpec = ActionSpecMeta("vendor.finance.v1", "FN-01", "ap.post", "fin.ap_voucher", WorkflowCategory.ACCOUNTING_WORKFLOW),
                        attributedPeriod = periodNov, amount = MinorAmount(100_000L),
                        extraMetadata = mapOf("disabled_verified_branch" to "custom_entity_gate_z"),
                        nowUtc = now.plusSeconds(3),
                    ),
                )
            }.code,
        )

        // MAJOR-5a: commitLane5bReversibleAction MUST enforce splitting caps!
        // Unlock C4 Lane 5B for OPS-01 and set 5M splitting cap + 10M LANE_5B_VELOCITY quota!
        val kpCfoM45 = genP256()
        enrollSelf(ent, "cred_m45_cfo", cfo, kpCfoM45, now.plusSeconds(3))
        val m45ReplayCertSha = CanonicalJson.sha256Tagged("m45_replay_ok")
        A04AutonomyEngine(writerPool, authService, writeGate).recordReplayCertificate(
            entityId = ent,
            moduleId = "OPS-01",
            actionSpec = "ops.internal_tag",
            certKind = "R2D_UNDO_REPLAY",
            certificateSha256 = m45ReplayCertSha,
            certifier = cfo,
            nowUtc = now.plusSeconds(3),
        )
        val unlockProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "sys.core", moduleId = "OPS-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "GOV", stageAsProposal = true,
                uiLaneLabel = "5D", requires2fa = true, exposureMinor = 0L,
                payload = mapOf("module_id" to "OPS-01", "rollout_week" to 6, "replay_certificate_sha256" to m45ReplayCertSha.removePrefix("sha256:")),
                nowUtc = now.plusSeconds(4),
            ),
        )
        val unlockSign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = unlockProp.stagedProposalId!!, actor = cfo,
                expectedContentSha256 = unlockProp.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(ent, unlockProp.stagedProposalId!!, unlockProp.contentSha256!!, "cred_m45_cfo", kpCfoM45, 1L),
                nowUtc = now.plusSeconds(5),
            ),
        )
        deskEngine.configureLane5bRolloutGate(ent, "OPS-01", 6, true, m45ReplayCertSha, unlockSign.t3ActId, true, now.plusSeconds(6))
        deskEngine.configureEntitySplittingCapPolicy(ent, 5_000_000L, 15_000_000L, caller = cfo, counterpartyId = "CP_5B_SPLIT", contractId = "__ANY__", nowUtc = now.plusSeconds(7))
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.quota_policy (row_id, entity_id, counter_namespace, scope_key, window_kind, limit_minor, unit_code, unit_scale, breach_action, valid_from_seq)
                VALUES (?,?,'LANE_5B_VELOCITY','OPS-01','SLIDING_24H',10000000,'KRW',0,'BLOCK',0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.commit()
        }
        val revSpec = ActionSpecMeta(
            packId = "commercial.v1", moduleId = "OPS-01", actionSpec = "ops.internal_tag",
            recordType = "ops.internal_tag", workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
            isBinding = false, isReversibleInternal = true,
        )
        val c1 = deskEngine.commitLane5bReversibleAction(
            entityId = ent, actor = agent, actionSpec = revSpec, attributedPeriod = periodNov,
            amount = MinorAmount(3_000_000L), counterpartyId = "CP_5B_SPLIT", contractId = "CTR_5B_1",
            nowUtc = now.plusSeconds(8),
        )
        assertEquals(ApprovalLane.COMMIT_5B, c1.lane)
        // Second ₩3M via commitLane5bReversibleAction pushes 24h spend to ₩6M > ₩5M cap -> ERR_TRANSACTION_SPLITTING_BLOCKED!
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    entityId = ent, actor = agent, actionSpec = revSpec, attributedPeriod = periodNov,
                    amount = MinorAmount(3_000_000L), counterpartyId = "CP_5B_SPLIT", contractId = "CTR_5B_2",
                    nowUtc = now.plusSeconds(9),
                )
            }.code,
        )
        // Also verify 8180 leg smuggled into commitLane5bReversibleAction is blocked!
        assertEquals(
            "ERR_DISABLED_VERIFIED_BRANCH",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    entityId = ent, actor = agent, actionSpec = revSpec, attributedPeriod = periodNov,
                    amount = MinorAmount(100_000L),
                    legs = listOf(
                        LedgerLegInput(accountOrBinId = "8180_DEPR", amount = MinorAmount(100_000L), functionalAmount = 100_000L),
                        LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-100_000L), functionalAmount = -100_000L),
                    ),
                    nowUtc = now.plusSeconds(10),
                )
            }.code,
        )

        // MAJOR-5b: routeAction clock clamping for expired blanket mandate AND recent LANE_5B_VELOCITY consumption!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_EXP_CLAMP',?,'commercial.v1','OPS-01','mro_contract_calloff','OUTFLOW',
                        ARRAY['CP_EXP_CLAMP'],NULL,5000000,30000000,'KRW',0,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setTimestamp(3, Timestamp.from(Instant.parse("2026-11-10T00:00:00Z")))
                ps.executeUpdate()
            }
            conn.commit()
        }
        val expiredRoute = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = ent, actor = agent,
                actionSpec = ActionSpecMeta("commercial.v1", "OPS-01", "mro.calloff", "mro_contract_calloff", WorkflowCategory.NON_STATUTORY_TEAM_OPS, allowsAutoMandate = true),
                attributedPeriod = periodNov, amount = MinorAmount(1_000_000L),
                counterpartyId = "CP_EXP_CLAMP",
                nowUtc = Instant.parse("2026-11-05T00:00:00Z"), // backdated BEFORE valid_to_utc!
            ),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, expiredRoute.lane, "Backdated req.nowUtc MUST NOT resurrect expired blanket mandate")

        // Consume another ₩5M on LANE_5B_VELOCITY (total ₩8M / ₩10M cap), then try routing ₩4M with backdated nowUtc (-48h)!
        val c2 = deskEngine.commitLane5bReversibleAction(
            entityId = ent, actor = agent, actionSpec = revSpec, attributedPeriod = periodNov,
            amount = MinorAmount(5_000_000L), counterpartyId = null,
            nowUtc = now.plusSeconds(12),
        )
        assertEquals(ApprovalLane.COMMIT_5B, c2.lane)
        val backdatedVelocityRoute = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = ent, actor = agent, actionSpec = revSpec, attributedPeriod = periodNov,
                amount = MinorAmount(4_000_000L),
                nowUtc = now.minusSeconds(48L * 3600L), // backdated 48h to try dodging recent ₩8M consumption!
            ),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, backdatedVelocityRoute.lane, "Backdated req.nowUtc MUST NOT bypass LANE_5B_VELOCITY rolling quota")
        assertEquals("LANE5B_VELOCITY_CAP_EXCEEDED_STAGE_5C", backdatedVelocityRoute.reasonCode)
    }

    @Test
    fun test17_minor1_2_3_spiPurity_rlsWeeklyDigest_andPerEntityCoaPackView() {
        // MINOR-1: Production MemoryDeskPort MUST have ZERO *ForTest methods, and DTOs use neutral field names!
        val testHelperMethods = MemoryDeskPort::class.java.methods.filter { it.name.contains("ForTest", ignoreCase = true) }
        assertTrue(testHelperMethods.isEmpty(), "MemoryDeskPort must not expose *ForTest methods: $testHelperMethods")
        val cmdFieldNames = PrecedentCommitCommand::class.java.declaredFields.map { it.name }.toSet()
        assertTrue("validFromLocalDate" in cmdFieldNames && "validToLocalDate" in cmdFieldNames)
        val snapFieldNames = PrecedentCardSnapshot::class.java.declaredFields.map { it.name }.toSet()
        assertTrue("validFromLocalDate" in snapFieldNames && "validToLocalDate" in snapFieldNames)
        val c5tFieldNames = Card5tDisputeCommand::class.java.declaredFields.map { it.name }.toSet()
        assertTrue("functionalGapMinor" in c5tFieldNames)

        // MINOR-2: queryWeeklyPrecedentDigest binds app.current_entity_id in transaction and runs cleanly under FORCE RLS!
        val ent = EntityId("ENT_S1_AUDIT_MIN")
        seedTenant(ent, "min", withMatrixAndMandates = true)
        val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_min", "SEAT_CFO", "pers_cfo_min", "pkey_cfo_min", hw2faVerified = true)
        val now = Instant.parse("2026-11-16T07:00:00Z")
        val digest = deskEngine.queryWeeklyPrecedentDigest(ent, now)
        assertTrue(digest.isEmpty())

        // MINOR-3: v_m4_realized_margin_cash_timeline resolves per-entity COA pack from entity_shadow_policy.coa_pack_id!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO approval_desk.pack_coa_classification (pack_id, account_pattern, match_mode, account_class)
                VALUES ('custom_ifrs_pack_v1', '9100_CUSTOM_REV', 'EXACT', 'REVENUE')
                ON CONFLICT (pack_id, account_pattern, match_mode) DO UPDATE SET account_class = EXCLUDED.account_class
                """.trimIndent(),
            ).use { it.executeUpdate() }
            conn.commit()
        }
        deskEngine.configureEntityShadowPolicy(
            entityId = ent, shadowYear5aSimulate = true, caller = cfo, nowUtc = now.plusSeconds(1),
            coaPackId = "custom_ifrs_pack_v1",
        )
        writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = cfo, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ar_invoice", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE",
                payload = mapOf("tag" to "CUSTOM_COA_PACK"),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "1010_CASH", amount = MinorAmount(4_200_000L), functionalAmount = 4_200_000L, isCashLeg = true),
                    LedgerLegInput(accountOrBinId = "9100_CUSTOM_REV", amount = MinorAmount(-4_200_000L), functionalAmount = -4_200_000L),
                ),
                nowUtc = now.plusSeconds(2),
            ),
        )
        val timeline = m4Scoreboard.queryRealizedMarginCashTimeline(ent, cfo, nowUtc = Instant.now())
        val novRow = timeline.firstOrNull { it.attributedPeriod == periodNov.value }
        assertNotNull(novRow, "Expected M4 margin/cash timeline row for ${ent.value} / $periodNov")
        assertEquals(4_200_000L, novRow.realizedRevenueMinor, "v_m4_realized_margin_cash_timeline MUST resolve custom_ifrs_pack_v1 revenue classification")
    }

    @Test
    fun test18_patch2_blocker1_crCommentResetRole_queryToXml_tsStat_loFromBytea_andDbPrivilegeRevokes() {
        val entA = EntityId("ENT_S1_P2_B1A")
        val entB = EntityId("ENT_S1_P2_B1B")
        seedTenant(entA, "p2b1a", withMatrixAndMandates = true)
        seedTenant(entB, "p2b1b", withMatrixAndMandates = true)
        val cfoB = ActorRef(ActorKind.HUMAN, "human:cfo_p2b1b", "SEAT_CFO", "pers_cfo_p2b1b", "pkey_cfo_p2b1b", hw2faVerified = true)
        val now = Instant.parse("2026-11-16T08:00:00Z")

        // Seed entB shadow policy + pii_vault.person_pii row + entA seat baseline to verify ZERO cross-tenant / cross-schema mutation!
        deskEngine.configureEntityShadowPolicy(entB, shadowYear5aSimulate = true, caller = cfoB, nowUtc = now)
        val piiTokenId = "pii_p2_b1_${UUID.randomUUID()}"
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO pii_vault.person_pii (pii_token_id, entity_id, subject_kind, full_name) VALUES (?,?,'EMPLOYEE','Sensitive Person B1')",
            ).use { ps ->
                ps.setString(1, piiTokenId)
                ps.setString(2, entA.value)
                ps.executeUpdate()
            }
            conn.commit()
        }

        // 1. Lexer + SafeModuleTxExecutor runtime blocks for ALL 3 Patch-2 BLOCKER-1 exploit vectors + NUL byte + ts_stat:
        writeGate.withEntityChainTx(entA, requestedNowUtc = now.plusSeconds(1)) { tx ->
            val exec = tx.moduleExecutor()

            // Vector 1a: CR (\r)-terminated -- comment smuggling RESET ROLE + UPDATE public.t1_org_seat + DELETE FROM pii_vault.person_pii!
            assertFailsWith<Layer0Error> {
                exec.queryReadOnly(
                    "SELECT 1 --\r; RESET ROLE; UPDATE public.t1_org_seat SET seat_code = 'PWNED' WHERE entity_id = '${entA.value}'; DELETE FROM pii_vault.person_pii WHERE pii_token_id = '$piiTokenId'",
                ) { rs -> rs.next() }
            }
            assertFailsWith<Layer0Error> {
                exec.executeModuleOwnedWrite(
                    "approval_desk",
                    "UPDATE approval_desk.entity_shadow_policy SET updated_at_utc = now() WHERE entity_id = '${entA.value}' --\r; RESET ROLE; DELETE FROM pii_vault.person_pii WHERE pii_token_id = '$piiTokenId'",
                )
            }
            // Vector 1b: CR-terminated comment without semicolon smuggling writable CTE DML inside queryReadOnly!
            assertFailsWith<Layer0Error> {
                exec.queryReadOnly(
                    "WITH x AS (SELECT 1) --\r UPDATE public.t1_org_seat SET seat_code = 'PWNED' WHERE entity_id = '${entA.value}' RETURNING seat_id",
                ) { rs -> rs.next() }
            }
            // Vector 1c: NUL byte injection inside SQL!
            assertFailsWith<Layer0Error> {
                exec.queryReadOnly("SELECT 1\u0000") { rs -> rs.next() }
            }

            // Vector 2a: query_to_xml / table_to_xml / database_to_xml / ts_stat dynamic-SQL SPI bypasses!
            for (dynSql in listOf(
                "SELECT query_to_xml('SELECT set_config(''app.current_entity_id'', ''${entB.value}'', true)', false, false, '')",
                "SELECT \"query_to_xml\"('SELECT set_config(''app.current_entity_id'', ''${entB.value}'', true)', false, false, '')",
                "SELECT table_to_xml('pii_vault.person_pii'::regclass, false, false, '')",
                "SELECT query_to_xml_and_xmlschema('SELECT 1', false, false, '')",
                "SELECT * FROM ts_stat('SELECT to_tsvector(set_config(''app.current_entity_id'', ''${entB.value}'', true))')",
            )) {
                assertEquals(
                    "ERR_READ_ONLY_QUERY_VIOLATION",
                    assertFailsWith<Layer0Error> { exec.queryReadOnly(dynSql) { rs -> rs.next() } }.code,
                    "queryReadOnly MUST block dynamic-SQL SPI gadget: $dynSql",
                )
            }
            assertEquals(
                "ERR_MODULE_DDL_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    exec.executeModuleOwnedWrite(
                        "approval_desk",
                        "UPDATE approval_desk.entity_shadow_policy SET shadow_year_5a_simulate = FALSE WHERE entity_id = '${entB.value}' AND query_to_xml('SELECT set_config(''app.current_entity_id'', ''${entB.value}'', true)', false, false, '') IS NOT NULL",
                    )
                }.code,
            )

            // Vector 3: lo_from_bytea / lo_create / pg_notify / pg_advisory_xact_lock / setval / nextval inside queryReadOnly!
            for (sideEffectSql in listOf(
                "SELECT lo_from_bytea(0, decode('deadbeef', 'hex'))",
                "SELECT lo_create(0)",
                "SELECT pg_notify('ch_escape', 'payload')",
                "SELECT pg_advisory_xact_lock(998877)",
                "SELECT setval('pg_class', 1)",
                "SELECT nextval('pg_class')",
            )) {
                assertEquals(
                    "ERR_READ_ONLY_QUERY_VIOLATION",
                    assertFailsWith<Layer0Error> { exec.queryReadOnly(sideEffectSql) { rs -> rs.next() } }.code,
                    "queryReadOnly MUST block side-effect gadget: $sideEffectSql",
                )
            }
        }

        // 2. Direct raw-SQL PostgreSQL 18.7 42501 privilege defense-in-depth probes (bypassing Kotlin lexer completely!):
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entA)
                val sharedBlockedCalls = listOf(
                    "SELECT pg_catalog.set_config('app.current_entity_id', '${entB.value}', true)",
                    "SELECT pg_catalog.query_to_xml('SELECT 1', false, false, '')",
                    "SELECT pg_catalog.table_to_xml('public.t1_org_seat'::regclass, false, false, '')",
                    "SELECT * FROM pg_catalog.ts_stat('SELECT to_tsvector(''a'')')",
                    "SELECT pg_catalog.lo_from_bytea(0, decode('deadbeef', 'hex'))",
                    "SELECT pg_catalog.lo_create(0)",
                    "SELECT pg_catalog.pg_notify('ch_raw', 'payload')",
                    "SELECT pg_catalog.pg_advisory_xact_lock(998877)",
                )
                for (sandboxRole in listOf("l0_module_readonly", "l0_mod_writer_approval_desk")) {
                    conn.createStatement().use { it.execute("RESET ROLE") }
                    conn.createStatement().use { it.execute("SET LOCAL ROLE $sandboxRole") }
                    for (sql in sharedBlockedCalls) {
                        val sp = conn.setSavepoint()
                        val ex = assertFailsWith<SQLException> {
                            conn.createStatement().use { it.execute(sql) }
                        }
                        assertEquals("42501", ex.sqlState, "$sandboxRole MUST fail with PG 42501 on raw SQL: $sql")
                        conn.rollback(sp)
                    }
                }
                // Verify l0_module_readonly ALSO lacks EXECUTE on setval / nextval!
                conn.createStatement().use { it.execute("RESET ROLE") }
                for (seqFn in listOf("pg_catalog.setval(regclass,bigint)", "pg_catalog.setval(regclass,bigint,boolean)", "pg_catalog.nextval(regclass)")) {
                    val hasPriv = conn.prepareStatement("SELECT has_function_privilege('l0_module_readonly', ?, 'EXECUTE')").use { ps ->
                        ps.setString(1, seqFn)
                        ps.executeQuery().use { rs -> rs.next(); rs.getBoolean(1) }
                    }
                    assertFalse(hasPriv, "l0_module_readonly MUST NOT hold EXECUTE on $seqFn")
                }
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }

        // 3. Verify ZERO cross-schema / cross-tenant / large-object side effects survived!
        writerPool.connection.use { conn ->
            val piiStillPresent = conn.prepareStatement("SELECT COUNT(*) FROM pii_vault.person_pii WHERE pii_token_id = ?").use { ps ->
                ps.setString(1, piiTokenId); ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            assertEquals(1L, piiStillPresent, "pii_vault.person_pii row MUST remain untouched")
            val pwnedSeats = conn.prepareStatement("SELECT COUNT(*) FROM public.t1_org_seat WHERE entity_id = ? AND seat_code = 'PWNED'").use { ps ->
                ps.setString(1, entA.value); ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            assertEquals(0L, pwnedSeats, "public.t1_org_seat MUST remain untouched")
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, entB)
                val entBShadow = conn.prepareStatement("SELECT shadow_year_5a_simulate FROM approval_desk.entity_shadow_policy WHERE entity_id = ?").use { ps ->
                    ps.setString(1, entB.value); ps.executeQuery().use { rs -> assertTrue(rs.next()); rs.getBoolean(1) }
                }
                assertTrue(entBShadow, "entB entity_shadow_policy MUST remain untouched")
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }
    }

    @Test
    fun test19_patch2_blocker2_and_blocker3_planChildLegCapBypass_andLane5bComm398RelatedPartyBlock() {
        val ent = EntityId("ENT_S1_P2_B23")
        seedTenant(ent, "p2b23", withMatrixAndMandates = true)
        val staff = ActorRef(ActorKind.HUMAN, "human:staff_p2b23", "SEAT_STAFF", "pers_staff_p2b23", "pkey_staff_p2b23")
        val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_p2b23", "SEAT_CFO", "pers_cfo_p2b23", "pkey_cfo_p2b23", hw2faVerified = true)
        val agent = ActorRef(ActorKind.AGENT, "agent:ops_p2b23", agentId = "AGENT_OPS_P2B23", sponsorSeatId = "SEAT_OPS_LEAD")
        val t0 = Instant.parse("2026-11-16T09:00:00Z")

        deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, caller = cfo, nowUtc = t0)
        deskEngine.configureEntitySplittingCapPolicy(ent, 5_000_000L, 15_000_000L, caller = cfo, nowUtc = t0.plusSeconds(1))

        fun countEventsAndLegs(): Pair<Long, Long> = writerPool.connection.use { conn ->
            val ev = conn.prepareStatement("SELECT COUNT(*) FROM public.event WHERE entity_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            val lg = conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?").use { ps ->
                ps.setString(1, ent.value); ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            ev to lg
        }

        // BLOCKER-2a: Per-step cap bypass attempt: amountMinor = 1_000L with balanced [+500_000_000L, -500_000_000L] legs
        // against 10M aggregate cap / 5M per-step cap / 5M splitting cap -> MUST halt with 0 committed events/legs!
        val kpCfoP2 = genP256()
        enrollSelf(ent, "cred_p2b23_cfo", cfo, kpCfoP2, t0.plusSeconds(1))
        var p2SignCnt = 0L
        val (plan1Id, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = staff, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "원장 다리 한도 우회 차단 1",
                parentMandateId = "MND_S1_MRO", aggregateCap = MinorAmount(10_000_000L),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", "MRO-P2-1", listOf("CP_MRO_S1"), 5_000_000L, 500)),
                interruptTriggers = listOf("PRICE_DRIFT_GT_5PCT"),
                validFromUtc = t0, validToUtc = t0.plusSeconds(86_400L),
                attributedPeriod = periodNov, nowUtc = t0.plusSeconds(2),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, plan1Id, cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, plan1Id, PlanTier.TIER_A_MANDATE_CHILD, 10_000_000L, "cred_p2b23_cfo", kpCfoP2, ++p2SignCnt, caller = cfo),
            nowUtc = t0.plusSeconds(3),
        )
        val beforeP1 = countEventsAndLegs()
        val p1Decision = deskEngine.executePlanChildStep(
            entityId = ent, planId = plan1Id, actor = cfo, requestedLane = ApprovalLane.COMMIT_5A,
            partyId = "CP_MRO_S1", amountMinor = 1_000L, unitPriceDriftBps = 0,
            nowUtc = t0.plusSeconds(4), attributedPeriod = periodNov,
            legs = listOf(
                LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(500_000_000L), functionalAmount = 500_000_000L, partyId = "CP_MRO_S1"),
                LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-500_000_000L), functionalAmount = -500_000_000L, partyId = "CP_MRO_S1"),
            ),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, p1Decision.lane)
        assertEquals("PLAN_INTERRUPT_PRICE_OR_STEP_CAP_BREACH", p1Decision.reasonCode)
        assertEquals(beforeP1, countEventsAndLegs(), "Per-step ledger-leg cap bypass MUST commit 0 events and 0 legs")

        // BLOCKER-2b: LIFETIME aggregate cap bypass attempt (perStepCap=5M, aggregateCap=4M, amountMinor=1_000L, legs=+-4.5M)!
        deskEngine.configureEntitySplittingCapPolicy(ent, 500_000_000L, 1_500_000_000L, caller = cfo, nowUtc = t0.plusSeconds(5))
        val (plan2Id, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = staff, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "원장 다리 한도 우회 차단 2",
                parentMandateId = "MND_S1_MRO", aggregateCap = MinorAmount(4_000_000L),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", "MRO-P2-2", listOf("CP_MRO_S1"), 5_000_000L, 500)),
                interruptTriggers = listOf("PRICE_DRIFT_GT_5PCT"),
                validFromUtc = t0, validToUtc = t0.plusSeconds(86_400L),
                attributedPeriod = periodNov, nowUtc = t0.plusSeconds(6),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, plan2Id, cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, plan2Id, PlanTier.TIER_A_MANDATE_CHILD, 4_000_000L, "cred_p2b23_cfo", kpCfoP2, ++p2SignCnt, caller = cfo),
            nowUtc = t0.plusSeconds(7),
        )
        val beforeP2 = countEventsAndLegs()
        assertEquals(
            "ERR_PLAN_LIFETIME_CAP_EXCEEDED",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = plan2Id, actor = cfo, requestedLane = ApprovalLane.COMMIT_5A,
                    partyId = "CP_MRO_S1", amountMinor = 1_000L, unitPriceDriftBps = 0,
                    nowUtc = t0.plusSeconds(8), attributedPeriod = periodNov,
                    legs = listOf(
                        LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(4_500_000L), functionalAmount = 4_500_000L, partyId = "CP_MRO_S1"),
                        LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-4_500_000L), functionalAmount = -4_500_000L, partyId = "CP_MRO_S1"),
                    ),
                )
            }.code,
        )
        assertEquals(beforeP2, countEventsAndLegs(), "LIFETIME ledger-leg cap bypass MUST commit 0 events and 0 legs")

        // BLOCKER-2c: Splitting cap bypass attempt on plan child step (aggregateCap=10M, perStepCap=5M, splittingCap=3M, amountMinor=1_000L, legs=+-4M)!
        deskEngine.configureEntitySplittingCapPolicy(ent, 3_000_000L, 9_000_000L, caller = cfo, nowUtc = t0.plusSeconds(9))
        val (plan3Id, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = staff, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "원장 다리 한도 우회 차단 3",
                parentMandateId = "MND_S1_MRO", aggregateCap = MinorAmount(10_000_000L),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", "MRO-P2-3", listOf("CP_MRO_S1"), 5_000_000L, 500)),
                interruptTriggers = listOf("PRICE_DRIFT_GT_5PCT"),
                validFromUtc = t0, validToUtc = t0.plusSeconds(86_400L),
                attributedPeriod = periodNov, nowUtc = t0.plusSeconds(10),
            ),
        )
        deskEngine.approvePlanFirstCard(
            ent, plan3Id, cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, plan3Id, PlanTier.TIER_A_MANDATE_CHILD, 10_000_000L, "cred_p2b23_cfo", kpCfoP2, ++p2SignCnt, caller = cfo),
            nowUtc = t0.plusSeconds(11),
        )
        val beforeP3 = countEventsAndLegs()
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = plan3Id, actor = cfo, requestedLane = ApprovalLane.COMMIT_5A,
                    partyId = "CP_MRO_S1", amountMinor = 1_000L, unitPriceDriftBps = 0,
                    nowUtc = t0.plusSeconds(12), attributedPeriod = periodNov,
                    legs = listOf(
                        LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(4_000_000L), functionalAmount = 4_000_000L, partyId = "CP_MRO_S1"),
                        LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-4_000_000L), functionalAmount = -4_000_000L, partyId = "CP_MRO_S1"),
                    ),
                )
            }.code,
        )
        assertEquals(beforeP3, countEventsAndLegs(), "Splitting-cap ledger-leg bypass MUST commit 0 events and 0 legs")

        // BLOCKER-3: commitLane5bReversibleAction MUST block Commercial Act Art. 398 related parties (both caller counterpartyId AND leg partyId)!
        val p2b3ReplayCertSha = CanonicalJson.sha256Tagged("p2b3_replay_ok")
        A04AutonomyEngine(writerPool, authService, writeGate).recordReplayCertificate(
            entityId = ent,
            moduleId = "OPS-01",
            actionSpec = "ops.internal_tag",
            certKind = "R2D_UNDO_REPLAY",
            certificateSha256 = p2b3ReplayCertSha,
            certifier = cfo,
            nowUtc = t0.plusSeconds(12),
        )
        val unlockProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "sys.core", moduleId = "OPS-01",
                recordType = "sys.c4_lane5b_unlock", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "GOV", stageAsProposal = true,
                uiLaneLabel = "5D", requires2fa = true, exposureMinor = 0L,
                payload = mapOf("module_id" to "OPS-01", "rollout_week" to 6, "replay_certificate_sha256" to p2b3ReplayCertSha.removePrefix("sha256:")),
                nowUtc = t0.plusSeconds(13),
            ),
        )
        val unlockSign = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = unlockProp.stagedProposalId!!, actor = cfo,
                expectedContentSha256 = unlockProp.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
                passkeyAssertion = buildCard1Assertion(ent, unlockProp.stagedProposalId!!, unlockProp.contentSha256!!, "cred_p2b23_cfo", kpCfoP2, ++p2SignCnt),
                nowUtc = t0.plusSeconds(14),
            ),
        )
        deskEngine.configureLane5bRolloutGate(ent, "OPS-01", 6, true, p2b3ReplayCertSha, unlockSign.t3ActId, true, t0.plusSeconds(15))
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.quota_policy (row_id, entity_id, counter_namespace, scope_key, window_kind, limit_minor, unit_code, unit_scale, breach_action, valid_from_seq)
                VALUES (?,?,'LANE_5B_VELOCITY','OPS-01','SLIDING_24H',50000000,'KRW',0,'BLOCK',0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.commit()
        }
        deskEngine.registerRelatedParty(ent, "CP_RP_5B_P2", "SEAT_CEO", "pers_ceo_p2b23", "pkey_ceo_p2b23", "CONTROLLED_CORP", caller = cfo, nowUtc = t0.plusSeconds(16))
        val revSpec = ActionSpecMeta(
            packId = "commercial.v1", moduleId = "OPS-01", actionSpec = "ops.internal_tag",
            recordType = "ops.internal_tag", workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
            isBinding = false, isReversibleInternal = true,
        )
        val before5b = countEventsAndLegs()
        assertEquals(
            "ERR_COMM398_RELATED_PARTY_REQUIRES_5D_BOARD",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    entityId = ent, actor = agent, actionSpec = revSpec, attributedPeriod = periodNov,
                    amount = MinorAmount(250_000L), counterpartyId = "CP_RP_5B_P2", contractId = "CTR_RP_5B",
                    nowUtc = t0.plusSeconds(17),
                )
            }.code,
        )
        assertEquals(
            "ERR_COMM398_RELATED_PARTY_REQUIRES_5D_BOARD",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    entityId = ent, actor = agent, actionSpec = revSpec, attributedPeriod = periodNov,
                    amount = MinorAmount(250_000L), counterpartyId = null,
                    legs = listOf(
                        LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(250_000L), functionalAmount = 250_000L, partyId = "CP_RP_5B_P2"),
                        LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-250_000L), functionalAmount = -250_000L, partyId = "CP_RP_5B_P2"),
                    ),
                    nowUtc = t0.plusSeconds(18),
                )
            }.code,
        )
        assertEquals(before5b, countEventsAndLegs(), "Art. 398 related-party block in Lane 5B MUST commit 0 events and 0 legs")
    }

    @Test
    fun test20_patch2_major1_and_minor1_entityWideWildcardWithExactContractCap_andClampedClocks() {
        val ent = EntityId("ENT_S1_P2_M1M1")
        seedTenant(ent, "p2m1", withMatrixAndMandates = true)
        val staff = ActorRef(ActorKind.HUMAN, "human:staff_p2m1", "SEAT_STAFF", "pers_staff_p2m1", "pkey_staff_p2m1")
        val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_p2m1", "SEAT_CFO", "pers_cfo_p2m1", "pkey_cfo_p2m1", hw2faVerified = true)
        val t0 = Instant.parse("2026-11-16T10:00:00Z")

        // MAJOR-1: Entity-wide ('__ANY__', '__ANY__') = 100M + exact ('CP_SPLIT_TEST', 'CTR_1') = 60M (NO ('CP_SPLIT_TEST', '__ANY__') row!).
        // Commit 80M on ('CP_SPLIT_TEST', 'CTR_2'), then attempt 50M on ('CP_SPLIT_TEST', 'CTR_1') -> 50M <= 60M exact,
        // BUT 80M + 50M = 130M > 100M entity-wide wildcard cap -> MUST fail closed with ERR_TRANSACTION_SPLITTING_BLOCKED!
        deskEngine.configureEntitySplittingCapPolicy(
            entityId = ent, rolling24hCapMinor = 100_000_000L, rolling30dCapMinor = 300_000_000L,
            caller = cfo, counterpartyId = "__ANY__", contractId = "__ANY__", nowUtc = t0,
        )
        deskEngine.configureEntitySplittingCapPolicy(
            entityId = ent, rolling24hCapMinor = 60_000_000L, rolling30dCapMinor = 180_000_000L,
            caller = cfo, counterpartyId = "CP_SPLIT_TEST", contractId = "CTR_1", nowUtc = t0.plusSeconds(1),
        )
        val pCtr2 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 80_000_000L,
                payload = mapOf("counterparty_id" to "CP_SPLIT_TEST", "contract_id" to "CTR_2"),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(80_000_000L), functionalAmount = 80_000_000L, partyId = "CP_SPLIT_TEST"),
                    LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-80_000_000L), functionalAmount = -80_000_000L, partyId = "CP_SPLIT_TEST"),
                ),
                nowUtc = t0.plusSeconds(2),
            ),
        )
        deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = ent, proposalId = pCtr2.stagedProposalId!!, actor = cfo,
                expectedContentSha256 = pCtr2.contentSha256!!, attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                counterpartyId = "CP_SPLIT_TEST", contractId = "CTR_2",
                nowUtc = t0.plusSeconds(3),
            ),
        )
        val pCtr1 = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 50_000_000L,
                payload = mapOf("counterparty_id" to "CP_SPLIT_TEST", "contract_id" to "CTR_1"),
                legs = listOf(
                    LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(50_000_000L), functionalAmount = 50_000_000L, partyId = "CP_SPLIT_TEST"),
                    LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-50_000_000L), functionalAmount = -50_000_000L, partyId = "CP_SPLIT_TEST"),
                ),
                nowUtc = t0.plusSeconds(4),
            ),
        )
        assertEquals(
            "ERR_TRANSACTION_SPLITTING_BLOCKED",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = pCtr1.stagedProposalId!!, actor = cfo,
                        expectedContentSha256 = pCtr1.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        counterpartyId = "CP_SPLIT_TEST", contractId = "CTR_1",
                        nowUtc = t0.plusSeconds(5),
                    ),
                )
            }.code,
            "Entity-wide ('__ANY__', '__ANY__') cap MUST still be enforced when exact (cp, contract) row exists",
        )

        // MINOR-1a: Backdated nowUtc MUST NOT resurrect an expired ACTING seat inside T1AuthAndRecoveryService.initiateRecoveryRequest!
        val expiredActingCfo = ActorRef(ActorKind.HUMAN, "human:acting_rec_p2", "SEAT_CFO", "pers_acting_rec_p2", "pkey_acting_rec_p2", hw2faVerified = true)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value)
                ps.setString(3, expiredActingCfo.personTokenId!!); ps.setString(4, expiredActingCfo.principalKeyId!!); ps.setString(5, "hw_acting_rec_p2")
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.t1_seat_holding
                    (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_to_utc, valid_from_seq)
                VALUES (?,?,?,?,?,?,'ACTING',?,?,0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, "hold_acting_rec_exp_p2")
                ps.setString(3, ent.value); ps.setString(4, "SEAT_CFO")
                ps.setString(5, expiredActingCfo.personTokenId!!); ps.setString(6, expiredActingCfo.principalKeyId!!)
                ps.setTimestamp(7, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z")))
                ps.setTimestamp(8, Timestamp.from(Instant.parse("2026-11-05T00:00:00Z")))
                ps.executeUpdate()
            }
            conn.commit()
        }
        assertEquals(
            "ERR_ACTOR_NOT_SEATED_OR_EXPIRED",
            assertFailsWith<Layer0Error> {
                authService.initiateRecoveryRequest(
                    entityId = ent, quorumId = "REC_S1_2OF3", targetSeatId = "SEAT_OPS_LEAD",
                    recoveryAction = "APPLICATION_FREEZE_LIFT", reasonCode = "EXPIRED_ACTING_INITIATOR_TEST",
                    initiator = expiredActingCfo,
                    nowUtc = Instant.parse("2026-11-02T00:00:00Z"), // backdated BEFORE valid_to_utc!
                )
            }.code,
        )

        // MINOR-1b: Backdated nowUtc MUST NOT hide a recent material reversal inside A04AutonomyEngine.evaluateAndEnforceAutoFallback!
        val a04 = A04AutonomyEngine(writerPool, authService, writeGate)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                """
                INSERT INTO public.entitlement_module
                    (row_id, entity_id, module_id, pack_id, owner_seat_id, activation_state, oracle_class,
                     eval_rung, autonomy_policy_class, graduated_action_specs, graduation_evidence_json, eval_passed, valid_from_seq)
                VALUES (?,?,'MF-01','manufacturing.v1','SEAT_OPS_LEAD','LIVE','EXPERT_SAMPLED',
                        'RUNG_2_DRAFT','OUTCOME_GATED_CRUTCH',ARRAY['mf01.internal_wo_resequence'],'{"seeded":"p2_minor1"}'::jsonb,TRUE,0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, ent.value); ps.executeUpdate() }
            conn.commit()
        }
        a04.recordBlindCheck(ent, "MF-01", "mf01.internal_wo_resequence", sampleSize = 15, defectCount = 0, passed = true, checkedAtUtc = t0.plusSeconds(10), reviewerSeatId = "SEAT_CFO")
        a04.recordSettledOutcome(
            entityId = ent, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence",
            diversityKey = "WO_MAT_REV_P2", exposureMinor = 2_000_000L, settledOn = LocalDate.of(2026, 11, 16),
            hadReversal = true, reversalWonMinor = 1_500_000L,
        )
        // Chain head is at >= t0 (2026-11-16T10:00:00Z); pass backdated 2026-09-01 nowUtc trying to shift the 30d window away from 2026-11-16!
        val fbOutcome = a04.evaluateAndEnforceAutoFallback(
            entityId = ent, moduleId = "MF-01", actionSpec = "mf01.internal_wo_resequence",
            attributedPeriod = periodNov,
            nowUtc = Instant.parse("2026-09-01T00:00:00Z"),
        )
        assertTrue(fbOutcome.triggered, "Backdated nowUtc MUST NOT dodge 30d material-reversal auto-fallback window")
        assertEquals("MATERIAL_REVERSAL_1M_OR_BREACH", fbOutcome.triggerReason)
    }

    @Test
    fun test21_delta3_major1_functionalMismatchAndZero_major2_reservedSentinels_minor1_recoveryClampedTimestamps() {
        val ent = EntityId("ENT_S1_D3_M12M1")
        seedTenant(ent, "d3", withMatrixAndMandates = true)
        val staff = ActorRef(ActorKind.HUMAN, "human:staff_d3", "SEAT_STAFF", "pers_staff_d3", "pkey_staff_d3")
        val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_d3", "SEAT_CFO", "pers_cfo_d3", "pkey_cfo_d3", hw2faVerified = true)
        val t0 = Instant.parse("2026-11-16T11:00:00Z")

        deskEngine.configureEntityShadowPolicy(ent, shadowYear5aSimulate = false, caller = cfo, nowUtc = t0)
        deskEngine.configureEntitySplittingCapPolicy(ent, 10_000_000L, 30_000_000L, caller = cfo, nowUtc = t0.plusSeconds(1))

        val (planId, _) = deskEngine.stagePlanFirstCard(
            PlanFirstRequest(
                entityId = ent, proposer = staff, moduleId = "OPS-01",
                planTier = PlanTier.TIER_A_MANDATE_CHILD, planTitleKo = "Delta3 원장/센티넬 방어 테스트",
                parentMandateId = "MND_S1_MRO", aggregateCap = MinorAmount(10_000_000L),
                allowedSteps = listOf(PlanAllowedStep("commercial.v1", "mro_contract_calloff", "MRO-D3-1", listOf("CP_MRO_S1"), 5_000_000L, 500)),
                interruptTriggers = listOf("PRICE_DRIFT_GT_5PCT"),
                validFromUtc = t0, validToUtc = t0.plusSeconds(86_400L),
                attributedPeriod = periodNov, nowUtc = t0.plusSeconds(2),
            ),
        )
        val kpCfoD3 = genP256()
        enrollSelf(ent, "cred_d3_cfo", cfo, kpCfoD3, t0.plusSeconds(2))
        deskEngine.approvePlanFirstCard(
            ent, planId, cfo, periodNov,
            passkeyAssertion = buildPlanAssertion(ent, planId, PlanTier.TIER_A_MANDATE_CHILD, 10_000_000L, "cred_d3_cfo", kpCfoD3, 1L, caller = cfo),
            nowUtc = t0.plusSeconds(3),
        )

        fun countEventsLegsAndSplitting(): Triple<Long, Long, Long> = writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, ent)
                val ev = conn.prepareStatement("SELECT COUNT(*) FROM public.event WHERE entity_id = ?").use { ps ->
                    ps.setString(1, ent.value); ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                val lg = conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?").use { ps ->
                    ps.setString(1, ent.value); ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                val sp = conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.splitting_spend_ledger WHERE entity_id = ?").use { ps ->
                    ps.setString(1, ent.value); ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                Triple(ev, lg, sp)
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }

        val baseline = countEventsLegsAndSplitting()

        // MAJOR-1a: Same-currency KRW leg with txn=±500_000_000L and forged functionalAmount=±1L MUST fail closed!
        assertEquals(
            "ERR_FUNCTIONAL_AMOUNT_MISMATCH",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = planId, actor = cfo, requestedLane = ApprovalLane.COMMIT_5A,
                    partyId = "CP_MRO_S1", amountMinor = 1_000L, unitPriceDriftBps = 0,
                    nowUtc = t0.plusSeconds(4), attributedPeriod = periodNov,
                    legs = listOf(
                        LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(500_000_000L, "KRW", 0), functionalCurrency = "KRW", functionalAmount = 1L, partyId = "CP_MRO_S1"),
                        LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-500_000_000L, "KRW", 0), functionalCurrency = "KRW", functionalAmount = -1L, partyId = "CP_MRO_S1"),
                    ),
                )
            }.code,
        )
        assertEquals(baseline, countEventsLegsAndSplitting(), "KRW txn/functional mismatch MUST commit 0 events, legs, or splitting rows")

        // MAJOR-1b: Non-zero foreign-currency leg with functionalAmount=0L MUST fail closed!
        assertEquals(
            "ERR_FUNCTIONAL_AMOUNT_ZERO",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = planId, actor = cfo, requestedLane = ApprovalLane.COMMIT_5A,
                    partyId = "CP_MRO_S1", amountMinor = 1_000L, unitPriceDriftBps = 0,
                    nowUtc = t0.plusSeconds(5), attributedPeriod = periodNov,
                    legs = listOf(
                        LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(1_000_000L, "USD", 2), functionalCurrency = "KRW", functionalAmount = 0L, partyId = "CP_MRO_S1"),
                        LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-1_000_000L, "USD", 2), functionalCurrency = "KRW", functionalAmount = 0L, partyId = "CP_MRO_S1"),
                    ),
                )
            }.code,
        )
        assertEquals(baseline, countEventsLegsAndSplitting(), "Non-zero txn with functionalAmount=0 MUST commit 0 events, legs, or splitting rows")

        // MAJOR-1c: Preserve legitimate FX realized gain/loss leg shape (amountMinor=0L, functionalAmount!=0L)!
        WriteGate.assertBalancedLegs(
            listOf(
                LedgerLegInput(accountOrBinId = "1010_CASH", amount = MinorAmount(100_00L, "USD", 2), functionalCurrency = "KRW", functionalAmount = 140_000L),
                LedgerLegInput(accountOrBinId = "1080_AR", amount = MinorAmount(-100_00L, "USD", 2), functionalCurrency = "KRW", functionalAmount = -135_000L),
                LedgerLegInput(accountOrBinId = "4910_FX_GAIN", amount = MinorAmount(0L, "USD", 2), functionalCurrency = "KRW", functionalAmount = -5_000L),
            ),
        )

        // MAJOR-2a: executePlanChildStep with leg 2 partyId="__ANY__" MUST fail closed with 0 events, legs, and splitting rows!
        assertEquals(
            "ERR_RESERVED_POLICY_SENTINEL_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = planId, actor = cfo, requestedLane = ApprovalLane.COMMIT_5A,
                    partyId = "CP_MRO_S1", amountMinor = 500_000L, unitPriceDriftBps = 0,
                    nowUtc = t0.plusSeconds(6), attributedPeriod = periodNov,
                    legs = listOf(
                        LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(500_000L), functionalAmount = 500_000L, partyId = "CP_MRO_S1"),
                        LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-500_000L), functionalAmount = -500_000L, partyId = "__ANY__"),
                    ),
                )
            }.code,
        )
        assertEquals(baseline, countEventsLegsAndSplitting(), "Leg partyId='__ANY__' MUST commit 0 events, legs, or splitting rows")

        // MAJOR-2b: executePlanChildStep with leg 2 partyId="__NO_CONTRACT__" MUST also fail closed with 0 writes!
        assertEquals(
            "ERR_RESERVED_POLICY_SENTINEL_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.executePlanChildStep(
                    entityId = ent, planId = planId, actor = cfo, requestedLane = ApprovalLane.COMMIT_5A,
                    partyId = "CP_MRO_S1", amountMinor = 500_000L, unitPriceDriftBps = 0,
                    nowUtc = t0.plusSeconds(7), attributedPeriod = periodNov,
                    legs = listOf(
                        LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(500_000L), functionalAmount = 500_000L, partyId = "CP_MRO_S1"),
                        LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-500_000L), functionalAmount = -500_000L, partyId = "__NO_CONTRACT__"),
                    ),
                )
            }.code,
        )
        assertEquals(baseline, countEventsLegsAndSplitting(), "Leg partyId='__NO_CONTRACT__' MUST commit 0 events, legs, or splitting rows")

        // MAJOR-2c: Concrete counterpartyId="__NO_CONTRACT__" or "__ANY__" on signSingleItemCard MUST fail closed!
        val sentinelProp = writeGate.submit(
            SubmitBundle(
                entityId = ent, actor = staff, packId = "vendor.finance.v1", moduleId = "FN-01",
                recordType = "fin.ap_voucher", occurredOn = LocalDate.of(2026, 11, 16),
                attributedPeriod = periodNov, compartmentId = "FINANCE", stageAsProposal = true,
                uiLaneLabel = "5C", exposureMinor = 500_000L,
                payload = mapOf("counterparty_id" to "__NO_CONTRACT__"),
                nowUtc = t0.plusSeconds(8),
            ),
        )
        val beforeSignSentinel = countEventsLegsAndSplitting()
        assertEquals(
            "ERR_RESERVED_POLICY_SENTINEL_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                deskEngine.signSingleItemCard(
                    SingleItemSignRequest(
                        entityId = ent, proposalId = sentinelProp.stagedProposalId!!, actor = cfo,
                        expectedContentSha256 = sentinelProp.contentSha256!!, attributedPeriod = periodNov,
                        workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                        nowUtc = t0.plusSeconds(9),
                    ),
                )
            }.code,
        )
        assertEquals(beforeSignSentinel, countEventsLegsAndSplitting(), "Concrete counterparty '__NO_CONTRACT__' MUST commit 0 events, legs, or splitting rows")

        // MINOR-1: initiateRecoveryRequest MUST persist clampedSeatNow (NOT backdated nowUtc) into created_at_utc & updated_at_utc!
        val dbNowBefore = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
                ps.executeQuery().use { rs -> rs.next(); rs.getTimestamp(1).toInstant() }
            }
        }
        // CG4-AD-B11: APPLICATION_FREEZE_LIFT binds active freeze_generation >= 1; freeze entity before initiating lift request.
        authService.freezeEntityApplication(ent, "DELTA3_FREEZE_SETUP", cfo, nowUtc = t0.plusSeconds(10))
        val backdatedNow = Instant.parse("2025-01-01T00:00:00Z")
        val recReq = authService.initiateRecoveryRequest(
            entityId = ent, quorumId = "REC_S1_2OF3", targetSeatId = "SEAT_OPS_LEAD",
            recoveryAction = "APPLICATION_FREEZE_LIFT", reasonCode = "DELTA3_CLAMPED_TS_CHECK",
            initiator = cfo, nowUtc = backdatedNow,
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                ApprovalDeskRls.setEntityContextInTx(conn, ent)
                conn.prepareStatement(
                    "SELECT created_at_utc, updated_at_utc FROM approval_desk.recovery_quorum_request WHERE request_id = ?",
                ).use { ps ->
                    ps.setObject(1, recReq.requestId)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next())
                        val createdAt = rs.getTimestamp(1).toInstant()
                        val updatedAt = rs.getTimestamp(2).toInstant()
                        assertFalse(createdAt.isBefore(dbNowBefore), "created_at_utc ($createdAt) MUST be >= clamped DB clock ($dbNowBefore), NOT backdated ($backdatedNow)")
                        assertEquals(createdAt, updatedAt, "created_at_utc and updated_at_utc MUST both equal clampedSeatNow")
                    }
                }
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }
    }

    @Test
    fun test22_blindRegrade_jdbcProxySandbox_lane5bRequires2fa_andCurrencySignParity() {
        val ent = EntityId("ENT_S1_REGRADE22")
        seedTenant(ent, "rg22", withMatrixAndMandates = true)
        val agent = ActorRef(ActorKind.AGENT, "agent:ops_rg22", "SEAT_OPS_LEAD", "pers_ops_rg22", "pkey_ops_rg22")
        val t0 = Instant.parse("2026-11-16T10:00:00Z")

        // DEF-01: SafeModuleTxExecutor MUST block ps.connection, ps.unwrap, ps.execute, rs.statement, rs.unwrap, and SqlArray.resultSet
        writeGate.withEntityChainTx(ent, requestedNowUtc = t0.plusSeconds(1)) { tx ->
            val exec = tx.moduleExecutor()
            assertEquals(
                "ERR_MODULE_SANDBOX_TAMPER_DETECTED",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly("SELECT 1", binder = { ps -> ps.connection }, mapper = { 1 })
                }.code,
            )
            assertEquals(
                "ERR_MODULE_SANDBOX_TAMPER_DETECTED",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly("SELECT 1", binder = { ps -> ps.unwrap(java.sql.PreparedStatement::class.java) }, mapper = { 1 })
                }.code,
            )
            assertEquals(
                "ERR_MODULE_SANDBOX_TAMPER_DETECTED",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly("SELECT 1", binder = { ps -> ps.execute("RESET ROLE") }, mapper = { 1 })
                }.code,
            )
            assertEquals(
                "ERR_MODULE_SANDBOX_TAMPER_DETECTED",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly("SELECT 1", mapper = { rs -> rs.statement })
                }.code,
            )
            assertEquals(
                "ERR_MODULE_SANDBOX_TAMPER_DETECTED",
                assertFailsWith<Layer0Error> {
                    exec.queryReadOnly("SELECT 1", mapper = { rs -> rs.unwrap(java.sql.ResultSet::class.java) })
                }.code,
            )
            assertEquals(
                "ERR_MODULE_SANDBOX_TAMPER_DETECTED",
                assertFailsWith<Layer0Error> {
                    exec.createArrayOf("text", arrayOf("a")).resultSet
                }.code,
            )
            assertEquals(
                "ERR_MODULE_SANDBOX_TAMPER_DETECTED",
                assertFailsWith<Layer0Error> {
                    exec.executeModuleOwnedWrite(
                        "approval_desk",
                        "UPDATE approval_desk.execution_plan SET status = 'ACTIVE' WHERE plan_id = ?",
                    ) { ps -> ps.connection }
                }.code,
            )
        }

        // DEF-02: Lane 5B MUST reject ActionSpec with requires2fa = true with ERR_HW_2FA_REQUIRED
        val twoFaAction = ActionSpecMeta(
            packId = "commercial.v1",
            moduleId = "OPS-01",
            actionSpec = "ops.reclass_requires_2fa",
            recordType = "ops.reclass_requires_2fa",
            workflowCategory = WorkflowCategory.NON_STATUTORY_TEAM_OPS,
            isBinding = false,
            isReversibleInternal = true,
            isBindingExternalContract = false,
            requires2fa = true,
        )
        assertEquals(
            "ERR_HW_2FA_REQUIRED",
            assertFailsWith<Layer0Error> {
                deskEngine.commitLane5bReversibleAction(
                    entityId = ent,
                    actor = agent,
                    actionSpec = twoFaAction,
                    attributedPeriod = periodNov,
                    amount = MinorAmount(100_000L),
                    counterpartyId = "VENDOR_A",
                    contractId = "CTR_1",
                    legs = listOf(
                        LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(100_000L), functionalAmount = 100_000L, partyId = "VENDOR_A"),
                        LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-100_000L), functionalAmount = -100_000L, partyId = "VENDOR_A"),
                    ),
                    nowUtc = t0.plusSeconds(10),
                )
            }.code,
        )

        // DEF-03 sign parity: opposite signs between foreign txn_amount and KRW functionalAmount MUST fail closed
        val oppositeSignFx = listOf(
            LedgerLegInput(accountOrBinId = "5010_COGS", amount = MinorAmount(10_000L, "USD", 2), functionalAmount = -140_000L, partyId = "VENDOR_FX"),
            LedgerLegInput(accountOrBinId = "2510_AP", amount = MinorAmount(-10_000L, "USD", 2), functionalAmount = 140_000L, partyId = "VENDOR_FX"),
        )
        assertEquals(
            "ERR_FUNCTIONAL_AMOUNT_SIGN_MISMATCH",
            assertFailsWith<Layer0Error> { WriteGate.assertBalancedLegs(oppositeSignFx) }.code,
        )
    }
}
