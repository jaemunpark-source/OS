package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.MemoryDeskTestSupportLoader
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.time.Instant
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * M-01 Runtime Refusal Off-Tests for `:approval-desk` covering EVERY `DISABLED_VERIFIED` gate
 * and branch declared in `contracts/release_profiles_60.json` (`BT-02` & `BT-05`).
 * Each test exercises semantic detection (NO shortcut metadata flag) and proves fail-closed
 * `Layer0Error("ERR_DISABLED_VERIFIED_BRANCH")` with ZERO DB rows written across core and
 * approval-desk tables.
 */
class Bt02Bt05RefusalOffTests {
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var authService: T1AuthAndRecoveryService
    private lateinit var deskEngine: ApprovalDeskEngine

    private val entityId = EntityId("ENT_AD_BT02_BT05_REFUSAL")
    private val periodNov = PeriodId("2026-11")
    private val cfo = ActorRef(ActorKind.HUMAN, "human:cfo_refusal", "SEAT_CFO", "pers_cfo_ref", "pkey_cfo_ref", hw2faVerified = true)

    @BeforeClass
    fun setUp() {
        cfg = PgConfig()
        ensureBootstrappedAndSeeded()
    }

    private fun ensureBootstrappedAndSeeded() {
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-10"), periodNov, PeriodId("2026-12")))
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)
        MemoryDeskTestSupportLoader.load().bootstrapMemorySchema(cfg, resetSchemas = false)

        if (!::writerPool.isInitialized) {
            writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "ad-refusal-writer", maxPoolSize = 8)
            writeGate = WriteGate(writerPool)
            authService = T1AuthAndRecoveryService(writerPool)
            deskEngine = ApprovalDeskEngine(writerPool, writeGate, authService)
        }
        val alreadySeeded = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT 1 FROM public.t1_legal_entity WHERE entity_id = ? LIMIT 1").use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { it.next() }
            }
        }
        if (!alreadySeeded) {
            seedTenant(entityId)
        }
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
    }

    private fun seedTenant(entityId: EntityId) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['kr_statutory.v1','vendor.finance.v1'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, parent_edges_json, compartment_ids, role_tags, status, valid_from_seq)
                VALUES (?,'SEAT_CFO',?,'CFO','INDIVIDUAL_SEAT','[]'::jsonb,ARRAY['FINANCE','OPS','GOV'],ARRAY['CFO'],'ACTIVE',0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,'hold_cfo',?,'SEAT_CFO','pers_cfo_ref','pkey_cfo_ref',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,'pers_cfo_ref','pkey_cfo_ref','hw_cfo_ref','ACTIVE',0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            conn.commit()
        }
    }

    private data class DbSnapshot(
        val events: Long,
        val sealedActs: Long,
        val ledgerLegs: Long,
        val stagedProposals: Long,
        val outboxRows: Long,
        val simLogs: Long,
        val executionPlans: Long,
        val splittingRows: Long,
        val interventionRows: Long,
    )

    private fun snapshotDb(): DbSnapshot {
        ensureBootstrappedAndSeeded()
        return writerPool.connection.use { conn ->
            conn.autoCommit = false
            ApprovalDeskRls.setEntityContextInTx(conn, entityId)
            try {
                fun q(sql: String): Long = conn.prepareStatement(sql).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                DbSnapshot(
                    events = q("SELECT COUNT(*) FROM public.event WHERE entity_id = ?"),
                    sealedActs = q("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ?"),
                    ledgerLegs = q("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?"),
                    stagedProposals = q("SELECT COUNT(*) FROM public.staged_proposal WHERE entity_id = ?"),
                    outboxRows = q("SELECT COUNT(*) FROM public.outbound_dispatch_outbox WHERE entity_id = ?"),
                    simLogs = q("SELECT COUNT(*) FROM approval_desk.lane_5a_simulation_log WHERE entity_id = ?"),
                    executionPlans = q("SELECT COUNT(*) FROM approval_desk.execution_plan WHERE entity_id = ?"),
                    splittingRows = q("SELECT COUNT(*) FROM approval_desk.splitting_spend_ledger WHERE entity_id = ?"),
                    interventionRows = q("SELECT COUNT(*) FROM approval_desk.object_intervention_log WHERE entity_id = ?"),
                )
            } finally {
                conn.rollback()
                conn.autoCommit = true
            }
        }
    }

    private fun assertZeroDbWrites(before: DbSnapshot, branchId: String) {
        assertEquals(before, snapshotDb(), "DISABLED_VERIFIED gate '$branchId' MUST cause 0 DB writes")
    }

    @Test
    fun test01_bt02ImagePdfOcrIntake_disabledVerifiedRefusal_zeroWrites() {
        val gateId = "BT-02_image_pdf_ocr_intake"
        val before = snapshotDb()
        val err = assertFailsWith<Layer0Error> {
            deskEngine.routeAction(
                LaneRouteRequest(
                    entityId = entityId,
                    actor = cfo,
                    actionSpec = ActionSpecMeta("vendor.finance.v1", "FN-01", "doc.ocr_ingest", "fin.ap_voucher", WorkflowCategory.ACCOUNTING_WORKFLOW),
                    attributedPeriod = periodNov,
                    amount = MinorAmount(500_000L),
                    extraMetadata = mapOf("intake_format" to "PDF"),
                    nowUtc = Instant.parse("2026-11-15T01:00:00Z"),
                ),
            )
        }
        assertEquals("ERR_DISABLED_VERIFIED_BRANCH", err.code)
        assertTrue(err.message.contains(gateId), "Expected semantic detection of '$gateId', got: ${err.message}")
        assertZeroDbWrites(before, gateId)
    }

    @Test
    fun test02_bt05FixedAssetsDepreciation_disabledVerifiedRefusal_zeroWrites() {
        val branchId = "fixed_assets_ledger_and_depreciation_20xx_8180"
        val before = snapshotDb()
        val err = assertFailsWith<Layer0Error> {
            deskEngine.routeAction(
                LaneRouteRequest(
                    entityId = entityId,
                    actor = cfo,
                    actionSpec = ActionSpecMeta("vendor.finance.v1", "FA-01", "fa.depreciation", "fin.fixed_asset_depreciation", WorkflowCategory.ACCOUNTING_WORKFLOW),
                    attributedPeriod = periodNov,
                    amount = MinorAmount(12_000_000L),
                    extraMetadata = emptyMap(),
                    nowUtc = Instant.parse("2026-11-15T01:01:00Z"),
                ),
            )
        }
        assertEquals("ERR_DISABLED_VERIFIED_BRANCH", err.code)
        assertTrue(err.message.contains(branchId), "Expected semantic detection of '$branchId', got: ${err.message}")
        assertZeroDbWrites(before, branchId)
    }

    @Test
    fun test03_bt05MultiEntityRollupConsolidation_disabledVerifiedRefusal_zeroWrites() {
        val branchId = "multi_entity_rollup_consolidation"
        val before = snapshotDb()
        val err = assertFailsWith<Layer0Error> {
            deskEngine.routeAction(
                LaneRouteRequest(
                    entityId = entityId,
                    actor = cfo,
                    actionSpec = ActionSpecMeta("vendor.finance.v1", "CONSOL-01", "consol.rollup", "fin.multi_entity_rollup", WorkflowCategory.ACCOUNTING_WORKFLOW),
                    attributedPeriod = periodNov,
                    amount = MinorAmount(50_000_000L),
                    extraMetadata = emptyMap(),
                    nowUtc = Instant.parse("2026-11-15T01:02:00Z"),
                ),
            )
        }
        assertEquals("ERR_DISABLED_VERIFIED_BRANCH", err.code)
        assertTrue(err.message.contains(branchId), "Expected semantic detection of '$branchId', got: ${err.message}")
        assertZeroDbWrites(before, branchId)
    }

    @Test
    fun test04_bt05EmployeeWagePayrollHr03_disabledVerifiedRefusal_zeroWrites() {
        val branchId = "employee_wage_payroll_hr03"
        val before = snapshotDb()
        val err = assertFailsWith<Layer0Error> {
            deskEngine.routeAction(
                LaneRouteRequest(
                    entityId = entityId,
                    actor = cfo,
                    actionSpec = ActionSpecMeta("hr.payroll.v1", "HR-03", "hr.payroll.run", "hr.payroll_run", WorkflowCategory.ACCOUNTING_WORKFLOW),
                    attributedPeriod = periodNov,
                    amount = MinorAmount(35_000_000L),
                    extraMetadata = emptyMap(),
                    nowUtc = Instant.parse("2026-11-15T01:03:00Z"),
                ),
            )
        }
        assertEquals("ERR_DISABLED_VERIFIED_BRANCH", err.code)
        assertTrue(err.message.contains(branchId), "Expected semantic detection of '$branchId', got: ${err.message}")
        assertZeroDbWrites(before, branchId)
    }

    @Test
    fun test05_bt05MultiStagePlantStandardCostingTx03b_disabledVerifiedRefusal_zeroWrites() {
        val branchId = "multi_stage_plant_standard_costing_tx03b"
        val before = snapshotDb()
        val err = assertFailsWith<Layer0Error> {
            deskEngine.routeAction(
                LaneRouteRequest(
                    entityId = entityId,
                    actor = cfo,
                    actionSpec = ActionSpecMeta("vert.plant_qa.v1", "TX-03B", "plant.std_cost", "plant.standard_costing_rollup", WorkflowCategory.ACCOUNTING_WORKFLOW),
                    attributedPeriod = periodNov,
                    amount = MinorAmount(18_000_000L),
                    extraMetadata = emptyMap(),
                    nowUtc = Instant.parse("2026-11-15T01:04:00Z"),
                ),
            )
        }
        assertEquals("ERR_DISABLED_VERIFIED_BRANCH", err.code)
        assertTrue(err.message.contains(branchId), "Expected semantic detection of '$branchId', got: ${err.message}")
        assertZeroDbWrites(before, branchId)
    }

    @Test
    fun test06_bt05LivePopbillEtaxIssuanceKeys_disabledVerifiedRefusal_zeroWrites() {
        val branchId = "live_popbill_etax_issuance_keys"
        val before = snapshotDb()
        val err = assertFailsWith<Layer0Error> {
            deskEngine.routeAction(
                LaneRouteRequest(
                    entityId = entityId,
                    actor = cfo,
                    actionSpec = ActionSpecMeta("vendor.finance.v1", "FN-01", "etax.issue", "fin.popbill_live_issue", WorkflowCategory.ACCOUNTING_WORKFLOW),
                    attributedPeriod = periodNov,
                    amount = MinorAmount(3_300_000L),
                    extraMetadata = mapOf("live_etax_issuance_key" to "SYNTH_KEY"),
                    nowUtc = Instant.parse("2026-11-15T01:05:00Z"),
                ),
            )
        }
        assertEquals("ERR_DISABLED_VERIFIED_BRANCH", err.code)
        assertTrue(err.message.contains(branchId), "Expected semantic detection of '$branchId', got: ${err.message}")
        assertZeroDbWrites(before, branchId)
    }
}
