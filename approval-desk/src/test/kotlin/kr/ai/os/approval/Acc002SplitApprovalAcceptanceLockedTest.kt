package kr.ai.os.approval

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MemoryDeskTestSupportLoader
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.sql.SQLException
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class Acc002SplitApprovalAcceptanceLockedTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var authService: T1AuthAndRecoveryService
    private lateinit var deskEngine: ApprovalDeskEngine

    private val dbName = "os_acc002_locked_${UUID.randomUUID().toString().replace("-", "").take(16)}"
    private var dbCreated = false
    private val entity = EntityId("ENT_ACC002_LOCKED")
    private val periodNov = PeriodId("2026-11")

    private val staffMaker = ActorRef(ActorKind.HUMAN, "human:acc002_staff", "SEAT_STAFF", "pers_acc002_staff", "pkey_acc002_staff")
    private val finMgr = ActorRef(ActorKind.HUMAN, "human:acc002_fin", "SEAT_FIN_MGR", "pers_acc002_fin", "pkey_acc002_fin")
    private val cfo = ActorRef(ActorKind.HUMAN, "human:acc002_cfo", "SEAT_CFO", "pers_acc002_cfo", "pkey_acc002_cfo", hw2faVerified = true)
    private val aiAgent = ActorRef(ActorKind.AGENT, "agent:acc002_ai", agentId = "AGENT_ACC002", sponsorSeatId = "SEAT_FIN_MGR")

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        dbCreated = true
        cfg = baseCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(periodNov, PeriodId("2026-12")))
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)
        MemoryDeskTestSupportLoader.load().bootstrapMemorySchema(cfg, resetSchemas = false)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "acc002-writer", maxPoolSize = 4)
        writeGate = WriteGate(writerPool)
        authService = T1AuthAndRecoveryService(writerPool)
        deskEngine = ApprovalDeskEngine(writerPool, writeGate, authService)
        seedEntity()
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (dbCreated && ::baseCfg.isInitialized) {
            try {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                }
            } catch (ex: SQLException) {
                System.err.println("ACC-002 teardown warning for $dbName: ${ex.message}")
            }
        }
    }

    private fun seedEntity() {
        writeGate.withEntityChainTx(entity) { }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.finance.v1','kr_statutory.v1'],0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            val seats = listOf(
                listOf("SEAT_STAFF", "STAFF", staffMaker.personTokenId!!, staffMaker.principalKeyId!!, emptyArray<String>(), 0L),
                listOf("SEAT_FIN_MGR", "FIN_MGR", finMgr.personTokenId!!, finMgr.principalKeyId!!, emptyArray<String>(), 10_000_000L),
                listOf("SEAT_CFO", "CFO", cfo.personTokenId!!, cfo.principalKeyId!!, arrayOf("CFO"), 100_000_000L),
            )
            for (s in seats) {
                val sid = s[0] as String
                val code = s[1] as String
                val tok = s[2] as String
                val pk = s[3] as String
                @Suppress("UNCHECKED_CAST")
                val roles = s[4] as Array<String>
                val cap = s[5] as Long
                conn.prepareStatement("INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, parent_edges_json, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT','[]'::jsonb,ARRAY['FINANCE','OPS','GOV'],?,'ACTIVE',0)").use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, sid); ps.setString(3, entity.value); ps.setString(4, code)
                    ps.setArray(5, conn.createArrayOf("text", roles)); ps.executeUpdate()
                }
                conn.prepareStatement("INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,?,?,?,0)").use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, "hold_$sid"); ps.setString(3, entity.value); ps.setString(4, sid); ps.setString(5, tok); ps.setString(6, pk); ps.executeUpdate()
                }
                conn.prepareStatement("INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)").use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.setString(3, tok); ps.setString(4, pk); ps.setString(5, "hw_$tok"); ps.executeUpdate()
                }
                if (cap > 0L) {
                    conn.prepareStatement("INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, currency_code, max_amount_minor, max_24h_amount_minor, valid_from_seq) VALUES (?,?,?,'vendor.finance.v1','fin.ap_voucher','KRW',?,?,0)").use { ps ->
                        ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.setString(3, sid); ps.setLong(4, cap); ps.setLong(5, cap * 10); ps.executeUpdate()
                    }
                }
            }
            conn.prepareStatement("INSERT INTO public.t1_agent_identity (row_id, agent_id, entity_id, module_id, sponsor_seat_id, max_auto_commit, status, valid_from_seq) VALUES (?,'AGENT_ACC002',?,'FN-01','SEAT_FIN_MGR',FALSE,'ACTIVE',0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            conn.prepareStatement("INSERT INTO public.entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,'FN-01','vendor.finance.v1','ap','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)").use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.b3a_blanket_mandate
                    (row_id, mandate_id, entity_id, pack_id, module_id, record_type, cash_direction,
                     approved_party_ids, approved_item_ids, per_tx_cap_minor, rolling_cap_minor,
                     currency_code, minor_unit_scale, valid_to_utc, valid_from_seq)
                VALUES (?,'MND_ACC002_AUTO',?,'vendor.finance.v1','FN-01','fin.ap_voucher','OUTBOUND',
                        ARRAY['VENDOR_SPLIT_A'],NULL,10000000,50000000,'KRW',0,NULL,0)
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value); ps.executeUpdate() }
            ApprovalDeskRls.setEntityContextInTx(conn, entity)
            conn.prepareStatement("INSERT INTO approval_desk.entity_shadow_policy (entity_id, shadow_year_5a_simulate, bt03_diff_review_enabled) VALUES (?, FALSE, TRUE)").use { ps ->
                ps.setString(1, entity.value); ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO approval_desk.entity_splitting_cap_policy (
                    policy_id, entity_id, counterparty_id, contract_id, rolling_24h_cap_minor, rolling_30d_cap_minor
                ) VALUES
                    (?, ?, 'VENDOR_SPLIT_A', 'CTR_SPLIT_1', 20000000, 25000000),
                    (?, ?, 'VENDOR_OMIT_BOTH', 'CTR_OMIT_REAL', 20000000, 25000000),
                    (?, ?, 'VENDOR_OMIT_OTHER', 'CTR_OMIT_OTHER', 20000000, 25000000)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setString(2, entity.value)
                ps.setObject(3, UUID.randomUUID()); ps.setString(4, entity.value)
                ps.setObject(5, UUID.randomUUID()); ps.setString(6, entity.value)
                ps.executeUpdate()
            }
            conn.commit()
        }
    }

    private fun stageApProposal(amountKrw: Long, cp: String, contractId: String?, ts: Instant): Pair<UUID, String> {
        val res = writeGate.submit(
            SubmitBundle(
                entityId = entity,
                actor = staffMaker,
                packId = "vendor.finance.v1",
                moduleId = "FN-01",
                recordType = "fin.ap_voucher",
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                stageAsProposal = true,
                uiLaneLabel = "5C",
                exposureMinor = amountKrw,
                payload = buildMap {
                    put("counterparty_id", cp)
                    if (contractId != null) put("contract_id", contractId)
                    put("amount_minor", amountKrw)
                },
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "50100", amount = MinorAmount(amountKrw, "KRW", 0), partyId = cp),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100", amount = MinorAmount(-amountKrw, "KRW", 0), partyId = cp),
                ),
                nowUtc = ts,
            ),
        )
        return res.stagedProposalId!! to res.contentSha256!!
    }

    @Test
    fun test01_acc002ThreeSubCapVouchersBlock24hAnd30dSplitsAndPreserveOmittedCounterpartyAndContract() {
        var now = Instant.parse("2026-11-10T01:00:00Z")

        val autoMandateSpec = ActionSpecMeta(
            packId = "vendor.finance.v1",
            moduleId = "FN-01",
            actionSpec = "fin.ap_voucher.commit",
            recordType = "fin.ap_voucher",
            workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
            isBinding = true,
            allowsAutoMandate = true,
        )
        val preBreachAutoRoute = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = entity,
                actor = finMgr,
                actionSpec = autoMandateSpec,
                attributedPeriod = periodNov,
                amount = MinorAmount(8_000_000L, "KRW", 0),
                singleCapKrwMinor = 10_000_000L,
                cashDirection = "OUTBOUND",
                counterpartyId = "VENDOR_SPLIT_A",
                contractId = "CTR_SPLIT_1",
                nowUtc = now,
            ),
        )
        assertEquals(ApprovalLane.COMMIT_5A, preBreachAutoRoute.lane, "Sub-cap voucher under active mandate with 0 prior spend must route COMMIT_5A")

        for (i in 1..2) {
            val (propId, sha) = stageApProposal(8_000_000L, "VENDOR_SPLIT_A", "CTR_SPLIT_1", now)
            deskEngine.signSingleItemCard(
                SingleItemSignRequest(
                    entityId = entity,
                    proposalId = propId,
                    actor = finMgr,
                    expectedContentSha256 = sha,
                    attributedPeriod = periodNov,
                    workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                    counterpartyId = "VENDOR_SPLIT_A",
                    contractId = "CTR_SPLIT_1",
                    nowUtc = now.plusSeconds(30),
                ),
            )
            now = now.plusSeconds(3600)
        }

        val blockedSplitRoute = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = entity,
                actor = finMgr,
                actionSpec = autoMandateSpec,
                attributedPeriod = periodNov,
                amount = MinorAmount(8_000_000L, "KRW", 0),
                singleCapKrwMinor = 10_000_000L,
                counterpartyId = "VENDOR_SPLIT_A",
                contractId = "CTR_SPLIT_1",
                cashDirection = "OUTBOUND",
                nowUtc = now.plusSeconds(15),
            ),
        )
        assertEquals(ApprovalLane.BLOCK, blockedSplitRoute.lane, "3rd sub-cap ₩8M voucher within 24h window must deterministically BLOCK auto-approval")
        assertEquals("ERR_TRANSACTION_SPLITTING_BLOCKED", blockedSplitRoute.blockErrorCode)

        val (thirdProp, thirdSha) = stageApProposal(8_000_000L, "VENDOR_SPLIT_A", "CTR_SPLIT_1", now)
        val split24hErr = assertFailsWith<Layer0Error>("3rd split voucher (₩24M > ₩20M 24h cap) must fail closed") {
            deskEngine.signSingleItemCard(
                SingleItemSignRequest(
                    entityId = entity,
                    proposalId = thirdProp,
                    actor = finMgr,
                    expectedContentSha256 = thirdSha,
                    attributedPeriod = periodNov,
                    workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                    counterpartyId = "VENDOR_SPLIT_A",
                    contractId = "CTR_SPLIT_1",
                    nowUtc = now.plusSeconds(30),
                ),
            )
        }
        assertEquals("ERR_TRANSACTION_SPLITTING_BLOCKED", split24hErr.code)
        assertTrue(split24hErr.message.contains("24000000") && split24hErr.message.contains("20000000"))

        val day3Now = Instant.parse("2026-11-12T05:00:00Z")
        val (day3Prop, day3Sha) = stageApProposal(10_000_000L, "VENDOR_SPLIT_A", "CTR_SPLIT_1", day3Now)
        val split30dErr = assertFailsWith<Layer0Error>("48h later ₩10M breaches 30d cumulative cap (₩26M > ₩25M)") {
            deskEngine.signSingleItemCard(
                SingleItemSignRequest(
                    entityId = entity,
                    proposalId = day3Prop,
                    actor = finMgr,
                    expectedContentSha256 = day3Sha,
                    attributedPeriod = periodNov,
                    workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                    counterpartyId = "VENDOR_SPLIT_A",
                    contractId = "CTR_SPLIT_1",
                    nowUtc = day3Now.plusSeconds(30),
                ),
            )
        }
        assertEquals("ERR_TRANSACTION_SPLITTING_BLOCKED", split30dErr.code)
        assertTrue(split30dErr.message.contains("26000000") && split30dErr.message.contains("25000000"))

        var nullFieldsNow = Instant.parse("2026-11-13T01:00:00Z")
        for (i in 1..2) {
            val (pId, pSha) = stageApProposal(8_000_000L, "VENDOR_OMIT_BOTH", "CTR_OMIT_REAL", nullFieldsNow)
            deskEngine.signSingleItemCard(
                SingleItemSignRequest(
                    entityId = entity,
                    proposalId = pId,
                    actor = finMgr,
                    expectedContentSha256 = pSha,
                    attributedPeriod = periodNov,
                    workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                    counterpartyId = null,
                    contractId = null,
                    nowUtc = nullFieldsNow.plusSeconds(30),
                ),
            )
            nullFieldsNow = nullFieldsNow.plusSeconds(1800)
        }
        // Positive control: a different staged (party, contract) with both request fields omitted must NOT collide into a shared fallback bucket.
        val (otherPartyProp, otherPartySha) = stageApProposal(8_000_000L, "VENDOR_OMIT_OTHER", "CTR_OMIT_OTHER", nullFieldsNow)
        val otherPartyRes = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = entity,
                proposalId = otherPartyProp,
                actor = finMgr,
                expectedContentSha256 = otherPartySha,
                attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                counterpartyId = null,
                contractId = null,
                nowUtc = nullFieldsNow.plusSeconds(15),
            ),
        )
        assertTrue(otherPartyRes.eventId != UUID(0L, 0L), "Distinct staged (party, contract) must not be blocked by VENDOR_OMIT_BOTH spend")

        val (thirdNullProp, thirdNullSha) = stageApProposal(8_000_000L, "VENDOR_OMIT_BOTH", "CTR_OMIT_REAL", nullFieldsNow.plusSeconds(60))
        val nullBothErr = assertFailsWith<Layer0Error>("Omitting both counterpartyId and contractId must still enforce cumulative cap from staged payload/legs") {
            deskEngine.signSingleItemCard(
                SingleItemSignRequest(
                    entityId = entity,
                    proposalId = thirdNullProp,
                    actor = finMgr,
                    expectedContentSha256 = thirdNullSha,
                    attributedPeriod = periodNov,
                    workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                    counterpartyId = null,
                    contractId = null,
                    nowUtc = nullFieldsNow.plusSeconds(90),
                ),
            )
        }
        assertEquals("ERR_TRANSACTION_SPLITTING_BLOCKED", nullBothErr.code)
        assertTrue(nullBothErr.message.contains("24000000") && nullBothErr.message.contains("20000000"))

        val agentSignErr = assertFailsWith<Layer0Error>("AI agent must never hold binding approval authority") {
            deskEngine.signSingleItemCard(
                SingleItemSignRequest(
                    entityId = entity,
                    proposalId = thirdNullProp,
                    actor = aiAgent,
                    expectedContentSha256 = thirdNullSha,
                    attributedPeriod = periodNov,
                    workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                    counterpartyId = "VENDOR_OMIT_BOTH",
                    contractId = null,
                    nowUtc = nullFieldsNow.plusSeconds(60),
                ),
            )
        }
        assertEquals("ERR_AGENT_NO_JEONGYEOL", agentSignErr.code)

        val escalatedRoute = deskEngine.routeAction(
            LaneRouteRequest(
                entityId = entity,
                actor = finMgr,
                actionSpec = ActionSpecMeta(
                    packId = "vendor.finance.v1",
                    moduleId = "FN-01",
                    actionSpec = "fin.ap_voucher.commit",
                    recordType = "fin.ap_voucher",
                    workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                    isBinding = true,
                ),
                attributedPeriod = periodNov,
                amount = MinorAmount(15_000_000L, "KRW", 0),
                singleCapKrwMinor = 10_000_000L,
                counterpartyId = "VENDOR_CLEAN_HIGH",
                contractId = "CTR_HIGH_01",
                nowUtc = nullFieldsNow.plusSeconds(120),
            ),
        )
        assertEquals(ApprovalLane.STAGE_5D_CFO_2FA, escalatedRoute.lane, "Above-single-cap voucher must escalate to higher 5D authority")

        val (highProp, highSha) = stageApProposal(15_000_000L, "VENDOR_CLEAN_HIGH", "CTR_HIGH_01", nullFieldsNow.plusSeconds(150))
        val capErr = assertFailsWith<Layer0Error>("Department manager must be blocked above delegated ₩10M cap") {
            deskEngine.signSingleItemCard(
                SingleItemSignRequest(
                    entityId = entity,
                    proposalId = highProp,
                    actor = finMgr,
                    expectedContentSha256 = highSha,
                    attributedPeriod = periodNov,
                    workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                    counterpartyId = "VENDOR_CLEAN_HIGH",
                    contractId = "CTR_HIGH_01",
                    nowUtc = nullFieldsNow.plusSeconds(160),
                ),
            )
        }
        assertEquals("ERR_EXCEEDS_AUTHORITY_CAP", capErr.code)
    }
}
