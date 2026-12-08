package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.MemoryDeskTestSupportLoader
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.time.Instant
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Live PostgreSQL 18.7 release-profile verification tests for `:approval-desk` (`T37` BT-01, `T38` BT-03).
 */
class ApprovalDeskReleaseProfileTests {
    private lateinit var baseCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var authService: T1AuthAndRecoveryService
    private lateinit var deskEngine: ApprovalDeskEngine

    private val shadowEntity = EntityId("ENT_AD_RP_SHADOW")
    private val periodNov = PeriodId("2026-11")

    private val cfo = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:cfo_ad_rp",
        seatId = "SEAT_CFO",
        personTokenId = "pers_cfo_ad_rp",
        principalKeyId = "pkey_cfo_ad_rp",
        hw2faVerified = true,
    )
    private val agent = ActorRef(
        actorKind = ActorKind.AGENT,
        actorId = "agent:ops_ad_rp",
        agentId = "AGENT_AD_RP_01",
        sponsorSeatId = "SEAT_OPS_LEAD",
    )

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        dbName = "os_g4_ad_rp_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        testCfg = baseCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(testCfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(testCfg, listOf(periodNov, PeriodId("2026-12")))
        ApprovalDeskSchemaBootstrap.bootstrap(testCfg, resetApprovalSchema = false)
        MemoryDeskTestSupportLoader.load().bootstrapMemorySchema(testCfg, resetSchemas = false)

        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "g4-ad-rp-writer", maxPoolSize = 6)
        writeGate = WriteGate(writerPool)
        authService = T1AuthAndRecoveryService(writerPool)
        deskEngine = ApprovalDeskEngine(writerPool, writeGate, authService)
        seedShadowEntity()
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::baseCfg.isInitialized && ::dbName.isInitialized) {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                    }
                }
            }
        }
    }

    private fun seedShadowEntity() {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, shadowEntity.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['kr_statutory.v1','vendor.finance.v1'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, shadowEntity.value); ps.executeUpdate() }

            val seats = listOf(
                Triple("SEAT_OPS_LEAD", "OPS_LEAD", emptyArray<String>()),
                Triple("SEAT_CFO", "CFO", arrayOf("CFO")),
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
                    ps.setString(3, shadowEntity.value)
                    ps.setString(4, code)
                    ps.setArray(5, conn.createArrayOf("text", roles))
                    ps.executeUpdate()
                }
            }
            for ((sid, ptok, pkey) in listOf(
                Triple("SEAT_OPS_LEAD", "pers_ops_ad_rp", "pkey_ops_ad_rp"),
                Triple("SEAT_CFO", "pers_cfo_ad_rp", "pkey_cfo_ad_rp"),
            )) {
                conn.prepareStatement(
                    "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,?,?,?,0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, "hold_$sid")
                    ps.setString(3, shadowEntity.value)
                    ps.setString(4, sid)
                    ps.setString(5, ptok)
                    ps.setString(6, pkey)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, shadowEntity.value)
                    ps.setString(3, ptok)
                    ps.setString(4, pkey)
                    ps.setString(5, "hw_$ptok")
                    ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                "INSERT INTO public.t1_agent_identity (row_id, agent_id, entity_id, module_id, sponsor_seat_id, max_auto_commit, status, valid_from_seq) VALUES (?,'AGENT_AD_RP_01',?,'FN-01','SEAT_OPS_LEAD',FALSE,'ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, shadowEntity.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,'FN-01','vendor.finance.v1','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, shadowEntity.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,'SEAT_CFO','vendor.finance.v1','fin.ap_voucher',500000000,1000000000,'KRW',0,0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, shadowEntity.value); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_from_seq)
                VALUES (?,'MND_BT01_SHADOW',?,'vendor.finance.v1','FN-01','fin.ap_voucher','OUTFLOW',ARRAY['CP_BT01'],ARRAY['SKU-BT01'],5000000,25000000,'KRW',0,0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, shadowEntity.value); ps.executeUpdate() }
            conn.commit()
        }
    }

    @Test
    fun test01T37Bt01Lane5aSimulationOnlyAndUntaintedAllowlistLivePg18() {
        val now = Instant.parse("2026-11-15T01:00:00Z")

        // 1. Closed UntaintedPayload<T> allow-list accepts ONLY clean INTERNAL_TRUSTED with zero fenceTags and zero overlayIds.
        val blockedEnvelopes = listOf(
            TaintEnvelope(origin = OriginTaint.EXTERNAL_ORACLE_VERIFIED),
            TaintEnvelope(origin = OriginTaint.EXTERNAL_UNTRUSTED),
            TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED, fenceTags = listOf("OCR_STAGED_UNVERIFIED")),
            TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED, overlayIds = listOf("ovl_ext_01")),
        )
        for (env in blockedEnvelopes) {
            assertEquals(
                "ERR_UNTAINTED_PAYLOAD_REQUIRED",
                assertFailsWith<Layer0Error>("Expected UntaintedPayload allow-list rejection for $env") {
                    UntaintedPayload.wrapOrThrow("voucher", env)
                }.code,
            )
        }
        val cleanWrapped = UntaintedPayload.wrapOrThrow("voucher", TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED))
        assertEquals("voucher", cleanWrapped.value)

        // 2. Shadow-year Lane 5A fail-closed simulation-only: matching 5D mandate NEVER commits live ledger_leg rows!
        deskEngine.configureEntitySplittingCapPolicy(shadowEntity, 50_000_000L, 150_000_000L, caller = cfo, nowUtc = now)
        val apSpec = ActionSpecMeta(
            packId = "vendor.finance.v1",
            moduleId = "FN-01",
            actionSpec = "ap.voucher.post",
            recordType = "fin.ap_voucher",
            workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
            isReversibleInternal = false,
            isBinding = true,
            allowsAutoMandate = true,
        )
        val simDecision = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = shadowEntity,
                actor = agent,
                actionSpec = apSpec,
                attributedPeriod = periodNov,
                amount = MinorAmount(2_000_000L),
                counterpartyId = "CP_BT01",
                itemId = "SKU-BT01",
                taint = TaintEnvelope(origin = OriginTaint.INTERNAL_TRUSTED),
                nowUtc = now.plusSeconds(5),
            ),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, simDecision.lane)
        assertTrue(simDecision.simulatedOnly)
        assertEquals("SHADOW_YEAR_5A_SIMULATION_ONLY", simDecision.reasonCode)
        assertNotNull(simDecision.simulationLogId)

        // Tainted payload cannot even simulate Lane 5A (must route to human review with zero auto-post).
        val taintedDecision = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = shadowEntity,
                actor = agent,
                actionSpec = apSpec,
                attributedPeriod = periodNov,
                amount = MinorAmount(2_000_000L),
                counterpartyId = "CP_BT01",
                itemId = "SKU-BT01",
                taint = TaintEnvelope(origin = OriginTaint.EXTERNAL_UNTRUSTED),
                nowUtc = now.plusSeconds(6),
            ),
        )
        assertEquals(ApprovalLane.STAGE_5C_DEPT, taintedDecision.lane)
        assertEquals(false, taintedDecision.simulatedOnly)

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, shadowEntity)
            try {
                val liveLegs = conn.prepareStatement("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?").use { ps ->
                    ps.setString(1, shadowEntity.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(0, liveLegs, "BT-01 shadow-year Lane 5A simulation must write 0 live ledger_leg rows")
                val simRows = conn.prepareStatement(
                    "SELECT COUNT(*) FROM approval_desk.lane_5a_simulation_log WHERE entity_id = ? AND sim_id = ?",
                ).use { ps ->
                    ps.setString(1, shadowEntity.value)
                    ps.setObject(2, simDecision.simulationLogId)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(1, simRows)
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }
    }

    @Test
    fun test02T38Bt03ShadowErpDiffLabelsAndZeroDailyDoubleApprovalLivePg18() {
        val now = Instant.parse("2026-11-16T01:00:00Z")

        val beforeCount = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, shadowEntity)
            try {
                conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.bt03_diff_review_log WHERE entity_id = ?").use { ps ->
                    ps.setString(1, shadowEntity.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }

        // 1. Daily double approval MUST fail closed with ERR_BT03_INVALID_REVIEW_KIND and write 0 rows.
        for (forbiddenKind in listOf("DAILY_DOUBLE_APPROVAL", "DUAL_LIVE_APPROVAL", "ROUTINE_SHADOW_APPROVAL")) {
            assertEquals(
                "ERR_BT03_INVALID_REVIEW_KIND",
                assertFailsWith<Layer0Error>("BT-03 must reject '$forbiddenKind'") {
                    deskEngine.recordBt03DiffReview(
                        Bt03DiffReviewRequest(
                            entityId = shadowEntity,
                            attributedPeriod = periodNov,
                            reviewKind = forbiddenKind,
                            erpReferenceId = "ERP-BLOCK-$forbiddenKind",
                            diffWonMinor = 0L,
                            reviewer = cfo,
                            nowUtc = now.plusSeconds(1),
                        ),
                    )
                }.code,
            )
        }

        val afterBlockedCount = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, shadowEntity)
            try {
                conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.bt03_diff_review_log WHERE entity_id = ?").use { ps ->
                    ps.setString(1, shadowEntity.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }
        assertEquals(beforeCount, afterBlockedCount, "Blocked BT-03 review kinds must write 0 rows")

        // 2. All 3 canonical BT-03 shadow diff review labels succeed and seal T3 authority acts.
        val allowedKinds = listOf("ERP_DIFF_REVIEW", "SYNTHETIC_SAMPLE_REVIEW", "CLOSE_DIFF_REVIEW")
        allowedKinds.forEachIndexed { idx, kind ->
            val receipt = deskEngine.recordBt03DiffReview(
                Bt03DiffReviewRequest(
                    entityId = shadowEntity,
                    attributedPeriod = periodNov,
                    reviewKind = kind,
                    erpReferenceId = "ERP-2026-11-T38-$idx",
                    diffWonMinor = (idx + 1).toLong() * 10_000L,
                    exceptionCode = "BT03_DIFF_$idx",
                    reviewer = cfo,
                    nowUtc = now.plusSeconds(10L + idx),
                ),
            )
            assertEquals(kind, receipt.reviewKind)
            assertNotNull(receipt.authorityActId)
        }

        val afterAllowedCount = writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, shadowEntity)
            try {
                conn.prepareStatement("SELECT COUNT(*) FROM approval_desk.bt03_diff_review_log WHERE entity_id = ?").use { ps ->
                    ps.setString(1, shadowEntity.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }
        assertEquals(beforeCount + 3, afterAllowedCount)
    }
}
