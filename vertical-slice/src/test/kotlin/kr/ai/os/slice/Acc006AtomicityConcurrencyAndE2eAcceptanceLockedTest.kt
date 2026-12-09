package kr.ai.os.slice

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.accounting.ApVoucherRequest
import kr.ai.os.accounting.ArSalesInvoiceRequest
import kr.ai.os.accounting.CommercialParamKey
import kr.ai.os.accounting.JeongyeolAndSplittingGuard
import kr.ai.os.accounting.JournalEntryRequest
import kr.ai.os.accounting.KoreanAccountingCoreService
import kr.ai.os.accounting.KoreanAccounts
import kr.ai.os.accounting.Layer1AccountingModule
import kr.ai.os.accounting.Layer1AccountingSchema
import kr.ai.os.accounting.Layer1PolicyStore
import kr.ai.os.accounting.ThreeWayMatchInput
import kr.ai.os.approval.ApprovalDeskEngine
import kr.ai.os.approval.ApprovalDeskRls
import kr.ai.os.approval.ApprovalDeskSchemaBootstrap
import kr.ai.os.approval.SingleItemSignRequest
import kr.ai.os.approval.T1AuthAndRecoveryService
import kr.ai.os.approval.WorkflowCategory
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.BatchItemDecision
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
import kr.ai.os.cpa.Sw01BundleExporter
import kr.ai.os.cpa.Sw01OfflineVerifier
import kr.ai.os.cpa.Tx05aPbcPackager
import kr.ai.os.ingest.Cp949ApParser
import kr.ai.os.ingest.KoreanAmountParser
import kr.ai.os.memory.AssembleContextRequest
import kr.ai.os.memory.DeterministicHashEmbeddingProvider
import kr.ai.os.memory.MemoryDatabaseBootstrap
import kr.ai.os.memory.MemoryEngine
import kr.ai.os.memory.PlaybookCardCommand
import kr.ai.os.memory.PlaybookLifecycleState
import kr.ai.os.memory.PlaybookTier
import kr.ai.os.memory.PrecedentDomain
import kr.ai.os.memory.RatificationChannel
import kr.ai.os.memory.RecordMemoryEventRequest
import kr.ai.os.memory.SessionMode
import kr.ai.os.memory.StaffAiSession
import kr.ai.os.memory.WriteGateLane
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.charset.Charset
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.sql.DriverManager
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class Acc006AtomicityConcurrencyAndE2eAcceptanceLockedTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var cpaCfg: CpaAuditorPgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var auditorPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var coreService: KoreanAccountingCoreService
    private lateinit var deskEngine: ApprovalDeskEngine
    private lateinit var memEngine: MemoryEngine
    private lateinit var workDir: Path
    private lateinit var policyAnchorActId: UUID

    private val dbName = "os_acc006_locked_${UUID.randomUUID().toString().replace("-", "").take(16)}"
    private var dbCreated = false
    private val entity = EntityId("ENT_ACC006_E2E")
    private val periodJan = PeriodId("2026-01")
    private val periodOct = PeriodId("2026-10")
    private val periodNov = PeriodId("2026-11")
    private val periodDec = PeriodId("2026-12")

    private val staffMaker = ActorRef(ActorKind.HUMAN, "human:acc006_staff", "SEAT_STAFF", "pers_acc006_staff", "pkey_acc006_staff")
    private val finMgr = ActorRef(ActorKind.HUMAN, "human:acc006_fin", "SEAT_FIN_MGR", "pers_acc006_fin", "pkey_acc006_fin")
    private val cfo = ActorRef(ActorKind.HUMAN, "human:acc006_cfo", "SEAT_CFO", "pers_acc006_cfo", "pkey_acc006_cfo", hw2faVerified = true)

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        workDir = Files.createTempDirectory("os-acc006-locked-")
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        dbCreated = true
        cfg = baseCfg.copy(database = dbName)
        cpaCfg = CpaAuditorPgConfig(base = cfg)

        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(
            cfg,
            (1..12).map { PeriodId(String.format("2026-%02d", it)) } + PeriodId("2026-12-ADJ1"),
        )
        MemoryDatabaseBootstrap.bootstrapMemorySchema(cfg, resetMemorySchemas = false)
        Layer1AccountingSchema.bootstrap(cfg, resetLayer1 = false)
        ApprovalDeskSchemaBootstrap.bootstrap(cfg, resetApprovalSchema = false)
        CpaAuditSchemaBootstrap.applyMigration(cpaCfg)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "acc006-writer", maxPoolSize = 16)
        auditorPool = CpaAuditSchemaBootstrap.createAuditorReadOnlyPool(cpaCfg, poolName = "acc006-auditor", maxPoolSize = 2)
        writeGate = WriteGate(writerPool)
        coreService = KoreanAccountingCoreService(writerPool, writeGate)
        deskEngine = ApprovalDeskEngine(writerPool, writeGate, T1AuthAndRecoveryService(writerPool))
        memEngine = MemoryEngine(writerPool = writerPool, embeddingProvider = DeterministicHashEmbeddingProvider(), pgConfig = cfg)

        seedSingleEntityWithWriteGateGovernance()
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::auditorPool.isInitialized) auditorPool.close()
        if (::writerPool.isInitialized) writerPool.close()
        if (::workDir.isInitialized) workDir.toFile().deleteRecursively()
        if (dbCreated && ::baseCfg.isInitialized) {
            try {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                }
            } catch (ex: SQLException) {
                System.err.println("ACC-006 teardown warning for $dbName: ${ex.message}")
            }
        }
    }

    private fun seedSingleEntityWithWriteGateGovernance() {
        val eid = entity.value
        val holdIso = "2026-01-01T00:00:00Z"
        val baseTs = Instant.parse(holdIso)
        val leRowId = UUID.randomUUID()
        val seatStaffRowId = UUID.randomUUID()
        val seatFinRowId = UUID.randomUUID()
        val seatCfoRowId = UUID.randomUUID()
        val holdStaffRowId = UUID.randomUUID()
        val holdFinRowId = UUID.randomUUID()
        val holdCfoRowId = UUID.randomUUID()
        val cpVendorRowId = UUID.randomUUID()
        val cpCustRowId = UUID.randomUUID()
        val itemRowId = UUID.randomUUID()
        val leExt = mapOf("biz_reg_no" to "110-81-60001")
        val leAttr = mapOf("tier" to "ACC006_E2E")
        val cpAttr = mapOf("tier" to "ACC006_E2E")
        val itemAttr = mapOf("tier" to "ACC006_E2E")
        val reqPacks = listOf(Layer1AccountingModule.PACK_ID_STATUTORY, Layer1AccountingModule.PACK_ID_FINANCE)

        writeGate.withEntityChainTx(entity) { }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, functional_minor_unit_scale, external_reg_ids_json, iana_timezone, fiscal_year_end_mmdd, required_packs, attributes_json, valid_from_seq) VALUES (?,?,'KR','KRW',0,?::jsonb,'Asia/Seoul','12-31',?,?::jsonb,0)",
            ).use { ps ->
                ps.setObject(1, leRowId)
                ps.setString(2, eid)
                ps.setString(3, CanonicalJson.serialize(leExt))
                ps.setArray(4, conn.createArrayOf("text", reqPacks.toTypedArray()))
                ps.setString(5, CanonicalJson.serialize(leAttr))
                ps.executeUpdate()
            }
            val seats = listOf(
                Triple(seatStaffRowId, staffMaker.seatId!!, Pair("STAFF", arrayOf("FINANCE"))),
                Triple(seatFinRowId, finMgr.seatId!!, Pair("FIN_MGR", arrayOf("FINANCE"))),
                Triple(seatCfoRowId, cfo.seatId!!, Pair("CFO", arrayOf("FINANCE", "GOV"))),
            )
            for ((rid, sid, meta) in seats) {
                conn.prepareStatement(
                    "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',?,ARRAY[]::TEXT[],'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, rid); ps.setString(2, sid); ps.setString(3, eid); ps.setString(4, meta.first)
                    ps.setArray(5, conn.createArrayOf("text", meta.second)); ps.executeUpdate()
                }
            }
            val holdings = listOf(
                Triple(holdStaffRowId, "hold_${eid}_STAFF", staffMaker),
                Triple(holdFinRowId, "hold_${eid}_FIN_MGR", finMgr),
                Triple(holdCfoRowId, "hold_${eid}_CFO", cfo),
            )
            for ((rid, hid, act) in holdings) {
                conn.prepareStatement(
                    "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid)
                    ps.setString(3, act.personTokenId!!); ps.setString(4, act.principalKeyId!!)
                    ps.setString(5, "hw_${act.personTokenId}"); ps.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY',?,0)",
                ).use { ps ->
                    ps.setObject(1, rid); ps.setString(2, hid); ps.setString(3, eid); ps.setString(4, act.seatId!!)
                    ps.setString(5, act.personTokenId!!); ps.setString(6, act.principalKeyId!!)
                    ps.setTimestamp(7, Timestamp.from(baseTs)); ps.executeUpdate()
                }
            }
            for ((rid, pid, name, biz, bank) in listOf(
                listOf(cpVendorRowId, "VENDOR_ACC006", "(주)공급사ACC006", "110-81-60002", "BANK-V-6"),
                listOf(cpCustRowId, "CUST_ACC006", "(주)고객사ACC006", "220-81-60003", "BANK-C-6"),
            )) {
                conn.prepareStatement(
                    "INSERT INTO t1_counterparty (row_id, party_id, entity_id, external_reg_ids_json, canonical_name, alias_names, party_roles, bank_master_ref, attributes_json, valid_from_seq) VALUES (?,?,?,?::jsonb,?,ARRAY[]::TEXT[],ARRAY['VENDOR','CUSTOMER'],?,?::jsonb,0)",
                ).use { ps ->
                    ps.setObject(1, rid as UUID); ps.setString(2, pid as String); ps.setString(3, eid)
                    ps.setString(4, CanonicalJson.serialize(mapOf("biz_reg_no" to biz as String)))
                    ps.setString(5, name as String); ps.setString(6, bank as String)
                    ps.setString(7, CanonicalJson.serialize(cpAttr)); ps.executeUpdate()
                }
            }
            conn.prepareStatement(
                "INSERT INTO t1_item (row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json, valid_from_seq) VALUES (?,'SKU_ACC006_01',?,'SKU-ACC006-01','EA',0,?::jsonb,0)",
            ).use { ps ->
                ps.setObject(1, itemRowId); ps.setString(2, eid); ps.setString(3, CanonicalJson.serialize(itemAttr)); ps.executeUpdate()
            }
            for (mod in listOf(Layer1AccountingModule.MOD_TX01_GL_CLOSE, Layer1AccountingModule.MOD_TX02_VAT, Layer1AccountingModule.MOD_FN01_AP, Layer1AccountingModule.MOD_SL03_AR_SALES)) {
                conn.prepareStatement(
                    "INSERT INTO entitlement_module (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id, activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq) VALUES (?,?,?,'vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)",
                ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.setString(3, mod); ps.executeUpdate() }
            }
            for (seat in listOf("SEAT_FIN_MGR", "SEAT_CFO")) {
                for (rt in listOf("fin.ap_voucher", "ar.sales_invoice")) {
                    conn.prepareStatement(
                        "INSERT INTO b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale, valid_from_seq) VALUES (?,?,?,'vendor.finance.v1',?,50000000,100000000,'KRW',0,0)",
                    ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.setString(3, seat); ps.setString(4, rt); ps.executeUpdate() }
                }
            }
            ApprovalDeskRls.setEntityContextInTx(conn, entity)
            conn.prepareStatement("INSERT INTO approval_desk.entity_shadow_policy (entity_id, shadow_year_5a_simulate, bt03_diff_review_enabled) VALUES (?, FALSE, TRUE)").use { ps ->
                ps.setString(1, eid); ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO approval_desk.entity_splitting_cap_policy (policy_id, entity_id, counterparty_id, contract_id, rolling_24h_cap_minor, rolling_30d_cap_minor) VALUES (?, ?, '__ANY__', '__ANY__', 500000000, 1500000000)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, eid); ps.executeUpdate() }
            conn.commit()
        }

        var step = 10L
        fun commitGov(rt: String, payload: Map<String, Any?>) {
            step += 10L
            writeGate.submit(
                SubmitBundle(
                    entityId = entity,
                    actor = cfo,
                    packId = "sys.core",
                    moduleId = "CORE",
                    recordType = rt,
                    occurredOn = LocalDate.of(2026, 1, 1),
                    attributedPeriod = periodJan,
                    compartmentId = "GOV",
                    payload = payload,
                    nowUtc = baseTs.plusSeconds(step),
                ),
            )
        }
        commitGov("sys.legal_entity", mapOf("row_id" to leRowId.toString(), "entity_id" to eid, "jurisdiction_code" to "KR", "functional_currency" to "KRW", "functional_minor_unit_scale" to 0L, "external_reg_ids_json" to leExt, "iana_timezone" to "Asia/Seoul", "fiscal_year_end_mmdd" to "12-31", "required_packs" to reqPacks, "attributes_json" to leAttr, "valid_from_seq" to 0L, "valid_to_seq" to null))
        commitGov("sys.org_seat", mapOf("row_id" to seatStaffRowId.toString(), "seat_id" to "SEAT_STAFF", "seat_code" to "STAFF", "seat_kind" to "INDIVIDUAL_SEAT", "compartment_ids" to listOf("FINANCE"), "role_tags" to emptyList<String>(), "status" to "ACTIVE", "valid_from_seq" to 0L, "valid_to_seq" to null))
        commitGov("sys.org_seat", mapOf("row_id" to seatFinRowId.toString(), "seat_id" to "SEAT_FIN_MGR", "seat_code" to "FIN_MGR", "seat_kind" to "INDIVIDUAL_SEAT", "compartment_ids" to listOf("FINANCE"), "role_tags" to emptyList<String>(), "status" to "ACTIVE", "valid_from_seq" to 0L, "valid_to_seq" to null))
        commitGov("sys.org_seat", mapOf("row_id" to seatCfoRowId.toString(), "seat_id" to "SEAT_CFO", "seat_code" to "CFO", "seat_kind" to "INDIVIDUAL_SEAT", "compartment_ids" to listOf("FINANCE", "GOV"), "role_tags" to emptyList<String>(), "status" to "ACTIVE", "valid_from_seq" to 0L, "valid_to_seq" to null))
        commitGov("sys.org_seat_holding", mapOf("row_id" to holdStaffRowId.toString(), "holding_id" to "hold_${eid}_STAFF", "seat_id" to "SEAT_STAFF", "person_token_id" to staffMaker.personTokenId!!, "principal_key_id" to staffMaker.principalKeyId!!, "holding_type" to "PRIMARY", "effective_from_utc" to holdIso, "valid_to_utc" to null, "valid_from_seq" to 0L, "valid_to_seq" to null))
        commitGov("sys.org_seat_holding", mapOf("row_id" to holdFinRowId.toString(), "holding_id" to "hold_${eid}_FIN_MGR", "seat_id" to "SEAT_FIN_MGR", "person_token_id" to finMgr.personTokenId!!, "principal_key_id" to finMgr.principalKeyId!!, "holding_type" to "PRIMARY", "effective_from_utc" to holdIso, "valid_to_utc" to null, "valid_from_seq" to 0L, "valid_to_seq" to null))
        commitGov("sys.org_seat_holding", mapOf("row_id" to holdCfoRowId.toString(), "holding_id" to "hold_${eid}_CFO", "seat_id" to "SEAT_CFO", "person_token_id" to cfo.personTokenId!!, "principal_key_id" to cfo.principalKeyId!!, "holding_type" to "PRIMARY", "effective_from_utc" to holdIso, "valid_to_utc" to null, "valid_from_seq" to 0L, "valid_to_seq" to null))
        commitGov("sys.counterparty", mapOf("row_id" to cpVendorRowId.toString(), "party_id" to "VENDOR_ACC006", "external_reg_ids_json" to mapOf("biz_reg_no" to "110-81-60002"), "canonical_name" to "(주)공급사ACC006", "alias_names" to emptyList<String>(), "party_roles" to listOf("VENDOR", "CUSTOMER"), "bank_master_ref" to "BANK-V-6", "attributes_json" to cpAttr, "valid_from_seq" to 0L, "valid_to_seq" to null))
        commitGov("sys.counterparty", mapOf("row_id" to cpCustRowId.toString(), "party_id" to "CUST_ACC006", "external_reg_ids_json" to mapOf("biz_reg_no" to "220-81-60003"), "canonical_name" to "(주)고객사ACC006", "alias_names" to emptyList<String>(), "party_roles" to listOf("VENDOR", "CUSTOMER"), "bank_master_ref" to "BANK-C-6", "attributes_json" to cpAttr, "valid_from_seq" to 0L, "valid_to_seq" to null))
        commitGov("sys.item", mapOf("row_id" to itemRowId.toString(), "item_id" to "SKU_ACC006_01", "sku_code" to "SKU-ACC006-01", "unit_of_measure" to "EA", "unit_scale" to 0L, "attributes_json" to itemAttr, "valid_from_seq" to 0L, "valid_to_seq" to null))

        val obRes = writeGate.submit(
            SubmitBundle(
                entityId = entity,
                actor = cfo,
                packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "gl.opening_balance_rp06a",
                occurredOn = LocalDate.of(2026, 1, 1),
                attributedPeriod = periodJan,
                compartmentId = "FINANCE",
                uiLaneLabel = "DIRECT",
                payload = mapOf("opening" to "RP06A_ACC006"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CASH_BANK, amount = MinorAmount(50_000_000L, "KRW", 0), isCashLeg = true),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "3110", amount = MinorAmount(-50_000_000L, "KRW", 0)),
                ),
                nowUtc = baseTs.plusSeconds(600),
            ),
        )
        assertEquals("COMMITTED", obRes.outcome)

        val policyAct = writeGate.submit(
            SubmitBundle(
                entityId = entity,
                actor = cfo,
                packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "sys.d3_policy_bootstrap",
                occurredOn = LocalDate.of(2026, 11, 1),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                uiLaneLabel = "5D",
                payload = mapOf("init" to "acc006"),
                nowUtc = Instant.parse("2026-11-01T00:00:00Z"),
            ),
        ).t3ActId
        policyAnchorActId = policyAct
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.AP_PRICE_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100L), policyAct, 1L)
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.AP_QTY_VARIANCE_TOLERANCE_BPS, mapOf("bps" to 100L), policyAct, 1L)
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.DEFAULT_PAYMENT_TERMS_DAYS, mapOf("days" to 30L), policyAct, 1L)
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR, mapOf("amount_minor" to 10_000_000L), policyAct, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR, mapOf("amount_minor" to 20_000_000L), policyAct, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR, mapOf("amount_minor" to 100_000_000L), policyAct, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.AR_CREDIT_LIMIT_MINOR, mapOf("amount_minor" to 100_000_000L), policyAct, 1L, "KRW", 0)
            Layer1PolicyStore.configureEntityParam(conn, entity, CommercialParamKey.SALES_MARGIN_FLOOR_BPS, mapOf("bps" to 500L), policyAct, 1L)
            conn.commit()
        }
    }

    private fun countCoreTables(): List<Long> = writerPool.connection.use { conn ->
        listOf(
            "SELECT COUNT(*) FROM public.event WHERE entity_id = ?",
            "SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?",
            "SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ?",
            "SELECT COUNT(*) FROM public.outbound_dispatch_outbox WHERE entity_id = ?",
            "SELECT COUNT(*) FROM l1_acct.counterparty_contract_spend_log WHERE entity_id = ?",
        ).map { sql ->
            conn.prepareStatement(sql).use { ps ->
                ps.setString(1, entity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
        }
    }

    @Test
    fun test01_acc006SingleTransactionCrashAtomicityConcurrencyAndFullCrossModuleE2eToSw01Verifier() {
        val beforeFault = countCoreTables()
        val faultTs = Instant.parse("2026-11-05T01:00:00Z")
        val injectedCrash = IllegalStateException("SIMULATED_MID_TX_CRASH_${UUID.randomUUID()}")
        var sawOutboxInTx = false
        var sawSpendInTx = false
        val caughtCrash = assertFailsWith<IllegalStateException>("Injected mid-step fault after staging outbox + spend log must roll back atomically") {
            writeGate.submit(
                SubmitBundle(
                    entityId = entity,
                    actor = finMgr,
                    packId = Layer1AccountingModule.PACK_ID_FINANCE,
                    moduleId = Layer1AccountingModule.MOD_FN01_AP,
                    recordType = "fin.ap_voucher",
                    occurredOn = LocalDate.of(2026, 11, 5),
                    attributedPeriod = periodNov,
                    compartmentId = "FINANCE",
                    uiLaneLabel = "5C",
                    payload = mapOf("probe" to "CRASH_ATOMICITY"),
                    queueOutboxExportKey = "ACC006-FAULT-OUTBOX-KEY",
                    queueOutboxChannel = "TAX_INVOICE_DRAFT_XML",
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(1_000_000L, "KRW", 0), partyId = "VENDOR_ACC006"),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-1_000_000L, "KRW", 0), partyId = "VENDOR_ACC006"),
                    ),
                    nowUtc = faultTs,
                ),
            ) { conn, _ ->
                JeongyeolAndSplittingGuard.recordCounterpartyContractSpendInTx(
                    conn = conn,
                    entityId = entity,
                    counterpartyId = "VENDOR_ACC006",
                    contractId = "CTR_FAULT_ROLLBACK",
                    recordType = "fin.ap_voucher",
                    functionalKrwAmount = 1_000_000L,
                    recordedAtUtc = faultTs,
                    eventId = null,
                    stagedProposalId = null,
                    actorSeatId = finMgr.seatId,
                    authorityActId = policyAnchorActId,
                )
                sawOutboxInTx = conn.prepareStatement(
                    "SELECT COUNT(*) FROM public.outbound_dispatch_outbox WHERE entity_id = ? AND export_batch_key = 'ACC006-FAULT-OUTBOX-KEY'",
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.executeQuery().use { rs -> rs.next() && rs.getInt(1) == 1 }
                }
                sawSpendInTx = conn.prepareStatement(
                    "SELECT COUNT(*) FROM l1_acct.counterparty_contract_spend_log WHERE entity_id = ? AND contract_id = 'CTR_FAULT_ROLLBACK'",
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.executeQuery().use { rs -> rs.next() && rs.getInt(1) == 1 }
                }
                throw injectedCrash
            }
        }
        assertSame(injectedCrash, caughtCrash, "Exact injected crash exception must propagate from preCommitHook")
        assertTrue(sawOutboxInTx, "In-flight outbox row must exist inside transaction before injected fault")
        assertTrue(sawSpendInTx, "In-flight spend row must exist inside transaction before injected fault")
        assertEquals(beforeFault, countCoreTables(), "Injected mid-step fault must roll back event, legs, sealed_act, outbox, and spend log atomically")

        // Concurrent 8-thread double-finalize race on ONE staged proposal: strictly 1 COMMITTED, 7 rejected.
        val doubleRaceStaged = writeGate.submit(
            SubmitBundle(
                entityId = entity,
                actor = staffMaker,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_FN01_AP,
                recordType = "fin.ap_voucher",
                occurredOn = LocalDate.of(2026, 11, 5),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                stageAsProposal = true,
                uiLaneLabel = "5C",
                exposureMinor = 1_000_000L,
                payload = mapOf("counterparty_id" to "VENDOR_ACC006", "voucher_no" to "RACE-DOUBLE-FIN"),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(1_000_000L, "KRW", 0), partyId = "VENDOR_ACC006"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-1_000_000L, "KRW", 0), partyId = "VENDOR_ACC006"),
                ),
                nowUtc = Instant.parse("2026-11-05T02:00:00Z"),
            ),
        )
        run {
            val raceThreads = 8
            val start = CountDownLatch(1)
            val done = CountDownLatch(raceThreads)
            val pool = Executors.newFixedThreadPool(raceThreads)
            val wins = AtomicInteger(0)
            val rejected = AtomicInteger(0)
            val unexpected = CopyOnWriteArrayList<Throwable>()
            try {
                for (i in 0 until raceThreads) {
                    pool.submit {
                        try {
                            start.await()
                            deskEngine.signSingleItemCard(
                                SingleItemSignRequest(
                                    entityId = entity,
                                    proposalId = doubleRaceStaged.stagedProposalId!!,
                                    actor = finMgr,
                                    expectedContentSha256 = doubleRaceStaged.contentSha256!!,
                                    attributedPeriod = periodNov,
                                    workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                                    counterpartyId = "VENDOR_ACC006",
                                    contractId = "CTR_DOUBLE_FIN",
                                    nowUtc = Instant.parse("2026-11-05T02:01:00Z").plusSeconds(i.toLong()),
                                ),
                            )
                            wins.incrementAndGet()
                        } catch (err: Layer0Error) {
                            if (err.code in setOf("ERR_PROPOSAL_NOT_PENDING", "ERR_CAS_RECORD_HEAD_MUTATED", "ERR_PROPOSAL_ALREADY_FINALIZED")) {
                                rejected.incrementAndGet()
                            } else {
                                unexpected.add(err)
                            }
                        } catch (t: Throwable) {
                            unexpected.add(t)
                        } finally {
                            done.countDown()
                        }
                    }
                }
                start.countDown()
                assertTrue(done.await(30, TimeUnit.SECONDS), "Double-finalize race timed out")
            } finally {
                pool.shutdownNow()
            }
            assertTrue(unexpected.isEmpty(), "Unexpected double-finalize errors: $unexpected")
            assertEquals(1, wins.get(), "Strictly 1 of 8 concurrent signers may finalize a single proposal")
            assertEquals(7, rejected.get(), "Remaining 7 concurrent signers must fail closed")

            writerPool.connection.use { conn ->
                val committedEventIds = conn.prepareStatement(
                    "SELECT event_id FROM public.event WHERE entity_id = ? AND payload_json->>'voucher_no' = 'RACE-DOUBLE-FIN'",
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.executeQuery().use { rs ->
                        buildList { while (rs.next()) add(rs.getObject(1, UUID::class.java)) }
                    }
                }
                assertEquals(1, committedEventIds.size, "Strictly 1 committed event must exist for double-finalize proposal")
                val legAmounts = conn.prepareStatement(
                    "SELECT account_or_bin_id, functional_amount FROM public.ledger_leg WHERE entity_id = ? AND event_id = ? ORDER BY account_or_bin_id",
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.setObject(2, committedEventIds.single())
                    ps.executeQuery().use { rs ->
                        buildMap<String, Long> { while (rs.next()) put(rs.getString(1), rs.getLong(2)) }
                    }
                }
                assertEquals(
                    mapOf(
                        KoreanAccounts.AP_TRADE to -1_000_000L,
                        KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE to 1_000_000L,
                    ),
                    legAmounts,
                    "Double-finalize winner must persist exact single set of ledger legs with zero duplicates",
                )
                val propState = conn.prepareStatement("SELECT status FROM public.staged_proposal WHERE proposal_id = ?").use { ps ->
                    ps.setObject(1, doubleRaceStaged.stagedProposalId!!)
                    ps.executeQuery().use { rs -> rs.next(); rs.getString(1) }
                }
                assertEquals("APPROVED_COMMITTED", propState)
            }
        }

        // Batch approval atomic cap block: 3 x ₩8M (= ₩24M > ₩20M cap) fails closed with 0 partial batch commits.
        val batchTs = Instant.parse("2026-11-05T03:00:00Z")
        val batchProposals = (1..3).map { idx ->
            writeGate.submit(
                SubmitBundle(
                    entityId = entity,
                    actor = staffMaker,
                    packId = Layer1AccountingModule.PACK_ID_FINANCE,
                    moduleId = Layer1AccountingModule.MOD_FN01_AP,
                    recordType = "fin.ap_voucher",
                    occurredOn = LocalDate.of(2026, 11, 5),
                    attributedPeriod = periodNov,
                    compartmentId = "FINANCE",
                    stageAsProposal = true,
                    uiLaneLabel = "5C",
                    exposureMinor = 8_000_000L,
                    payload = mapOf("counterparty_id" to "VENDOR_ACC006", "contract_id" to "CTR_BATCH_ATOMIC", "idx" to idx),
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(8_000_000L, "KRW", 0), partyId = "VENDOR_ACC006"),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-8_000_000L, "KRW", 0), partyId = "VENDOR_ACC006"),
                    ),
                    nowUtc = batchTs.plusSeconds(idx.toLong()),
                ),
            )
        }
        val batchErr = assertFailsWith<Layer0Error>("Batch totaling ₩24M > ₩20M cap must roll back atomically") {
            deskEngine.signBatchCard(
                entityId = entity,
                itemDecisions = batchProposals.map { BatchItemDecision(it.stagedProposalId!!, "APPROVE", it.contentSha256!!) },
                actor = finMgr,
                itemCounterparties = batchProposals.associate { it.stagedProposalId!! to "VENDOR_ACC006" },
                rolling24hCapMinor = 20_000_000L,
                rolling30dCapMinor = 100_000_000L,
                nowUtc = batchTs.plusSeconds(30),
            )
        }
        assertEquals("ERR_TRANSACTION_SPLITTING_BLOCKED", batchErr.code)
        writerPool.connection.use { conn ->
            for (bp in batchProposals) {
                val st = conn.prepareStatement("SELECT status FROM public.staged_proposal WHERE proposal_id = ?").use { ps ->
                    ps.setObject(1, bp.stagedProposalId!!)
                    ps.executeQuery().use { rs -> rs.next(); rs.getString(1) }
                }
                assertEquals("PENDING_APPROVAL", st, "Failed batch approval must leave 0 partially committed proposals")
            }
        }

        // Concurrent closed-period TOCTOU race: hold entity chain lock while both posters and close pass pre-lock OPEN check and queue on advisory lock simultaneously.
        run {
            val postThreads = 6
            val lockHeld = CountDownLatch(1)
            val releaseLock = CountDownLatch(1)
            val done = CountDownLatch(postThreads + 2)
            val pool = Executors.newFixedThreadPool(postThreads + 2)
            val unexpected = CopyOnWriteArrayList<Throwable>()
            val octRaceTs = Instant.parse("2026-11-05T04:00:00Z")
            try {
                pool.submit {
                    try {
                        writeGate.withEntityChainTx(entity) {
                            lockHeld.countDown()
                            releaseLock.await(10, TimeUnit.SECONDS)
                        }
                    } catch (t: Throwable) {
                        unexpected.add(t)
                    } finally {
                        done.countDown()
                    }
                }
                assertTrue(lockHeld.await(10, TimeUnit.SECONDS), "Barrier thread failed to acquire entity chain lock")

                for (i in 0 until postThreads) {
                    pool.submit {
                        try {
                            coreService.postJournalEntry(
                                JournalEntryRequest(
                                    entityId = entity,
                                    actor = finMgr,
                                    occurredOn = LocalDate.of(2026, 10, 20),
                                    attributedPeriod = periodOct,
                                    legs = listOf(
                                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(250_000L, "KRW", 0), partyId = "VENDOR_ACC006"),
                                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-250_000L, "KRW", 0), partyId = "VENDOR_ACC006"),
                                    ),
                                    payload = mapOf("race_idx" to i),
                                    nowUtc = octRaceTs.plusSeconds(i.toLong()),
                                ),
                            )
                        } catch (err: Layer0Error) {
                            if (err.code != "ERR_PERIOD_CLOSED_FOR_ROUTINE_POST") unexpected.add(err)
                        } catch (t: Throwable) {
                            unexpected.add(t)
                        } finally {
                            done.countDown()
                        }
                    }
                }
                pool.submit {
                    try {
                        coreService.transitionPeriodState(entity, "STATUTORY", periodOct, "CLOSED_CORRECTION_WINDOW", cfo, octRaceTs.plusSeconds(20))
                    } catch (t: Throwable) {
                        unexpected.add(t)
                    } finally {
                        done.countDown()
                    }
                }
                // Wait until PostgreSQL confirms multiple contending sessions passed their unlocked pre-check and are simultaneously queued on the entity advisory lock.
                var blockedContenders = 0
                DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
                    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                    while (System.nanoTime() < deadline && blockedContenders < postThreads + 1) {
                        blockedContenders = adminConn.prepareStatement(
                            """
                            SELECT COUNT(*)
                            FROM pg_stat_activity
                            WHERE datname = current_database()
                              AND wait_event_type = 'Lock'
                              AND wait_event = 'advisory'
                            """.trimIndent(),
                        ).use { ps ->
                            ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                        }
                        if (blockedContenders < postThreads + 1) Thread.sleep(25)
                    }
                }
                assertTrue(
                    blockedContenders >= 2,
                    "Expected >=2 contending poster/close threads simultaneously queued at entity advisory lock boundary, observed $blockedContenders",
                )
                releaseLock.countDown()
                assertTrue(done.await(30, TimeUnit.SECONDS), "Period-close TOCTOU race timed out")
            } finally {
                releaseLock.countDown()
                pool.shutdownNow()
            }
            assertTrue(unexpected.isEmpty(), "Unexpected period-close TOCTOU errors: $unexpected")
            writerPool.connection.use { conn ->
                val (periodState, closedAtSeq) = conn.prepareStatement(
                    """
                    SELECT state, closed_at_seq
                    FROM public.period
                    WHERE entity_id = ? AND book_id = 'STATUTORY' AND period_id = ? AND valid_to_seq IS NULL
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.setString(2, periodOct.value)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next(), "Closed 2026-10 period row must exist")
                        rs.getString(1) to (rs.getObject(2) as? Number)?.toLong()
                    }
                }
                assertEquals("CLOSED_CORRECTION_WINDOW", periodState)
                val closedSeq = assertNotNull(closedAtSeq, "Closed 2026-10 period must stamp closed_at_seq")

                val latePostsAfterClose = conn.prepareStatement(
                    """
                    SELECT COUNT(*)
                    FROM public.event
                    WHERE entity_id = ?
                      AND attributed_period = ?
                      AND record_type = 'gl.journal_entry'
                      AND recorded_seq > ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.setString(2, periodOct.value)
                    ps.setLong(3, closedSeq)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                assertEquals(
                    0,
                    latePostsAfterClose,
                    "Zero racing gl.journal_entry rows may commit with recorded_seq > closed_at_seq ($closedSeq)",
                )

                val octTbNet = conn.prepareStatement(
                    """
                    SELECT COALESCE(SUM(l.functional_amount), 0)
                    FROM public.ledger_leg l
                    JOIN public.event e ON e.event_id = l.event_id
                    WHERE l.entity_id = ? AND e.attributed_period = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entity.value)
                    ps.setString(2, periodOct.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                assertEquals(0L, octTbNet, "2026-10 trial balance after TOCTOU race must net to exactly ₩0")
            }
            val postAfterCloseErr = assertFailsWith<Layer0Error>("Any post after concurrent close must fail closed") {
                coreService.postJournalEntry(
                    JournalEntryRequest(
                        entityId = entity,
                        actor = cfo,
                        occurredOn = LocalDate.of(2026, 10, 25),
                        attributedPeriod = periodOct,
                        legs = listOf(
                            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(100_000L, "KRW", 0)),
                            LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-100_000L, "KRW", 0)),
                        ),
                        payload = mapOf("after_close" to true),
                        nowUtc = octRaceTs.plusSeconds(60),
                    ),
                )
            }
            assertEquals("ERR_PERIOD_CLOSED_FOR_ROUTINE_POST", postAfterCloseErr.code)
        }

        val threads = 8
        val startLatch = CountDownLatch(1)
        val doneLatch = CountDownLatch(threads)
        val exec = Executors.newFixedThreadPool(threads)
        val succeeded = AtomicInteger(0)
        val blocked = AtomicInteger(0)
        val unexpectedErrors = CopyOnWriteArrayList<Throwable>()
        val raceTs = Instant.parse("2026-11-06T02:00:00Z")

        try {
            for (i in 0 until threads) {
                exec.submit {
                    try {
                        startLatch.await()
                        coreService.postApVoucher(
                            ApVoucherRequest(
                                entityId = entity,
                                actor = finMgr,
                                occurredOn = LocalDate.of(2026, 11, 6),
                                attributedPeriod = periodNov,
                                counterpartyId = "VENDOR_ACC006",
                                contractId = "CTR_RACE_20M",
                                supplyAmountKrw = 7_000_000L,
                                expenseAccountId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE,
                                threeWayMatch = ThreeWayMatchInput(7_000_000L, 1L, 1L, 7_000_000L, 1L),
                                nowUtc = raceTs.plusSeconds(i.toLong()),
                            ),
                        )
                        succeeded.incrementAndGet()
                    } catch (err: Layer0Error) {
                        if (err.code == "ERR_TRANSACTION_SPLITTING_BLOCKED") {
                            blocked.incrementAndGet()
                        } else {
                            unexpectedErrors.add(err)
                        }
                    } catch (t: Throwable) {
                        unexpectedErrors.add(t)
                    } finally {
                        doneLatch.countDown()
                    }
                }
            }
            startLatch.countDown()
            assertTrue(doneLatch.await(30, TimeUnit.SECONDS), "Concurrent 8-thread cap race timed out")
        } finally {
            exec.shutdownNow()
        }
        assertTrue(unexpectedErrors.isEmpty(), "Unexpected concurrent race errors: $unexpectedErrors")
        assertEquals(2, succeeded.get(), "Exactly 2 of 8 concurrent ₩7.7M vouchers may pass under ₩20M 24h cap (₩15.4M <= ₩20M < ₩23.1M)")
        assertEquals(6, blocked.get(), "Remaining 6 concurrent vouchers must block deterministically")

        val cp949Csv = "전표번호,거래일자,거래처명,사업자유형,공급가액,부가세,적요,비고_담당자연락처\r\nAP202611-0001,2026-11-10,\"(주)공급사ACC006\",CORP,2000000,200000,\"원자재납품정산\",\"정기매입 세금계산서 수취완료\"\r\n"
            .toByteArray(Charset.forName("x-windows-949"))
        val parsed = Cp949ApParser.parseDirtyCsvBytesStrict(cp949Csv)
        assertEquals(1, parsed.vouchers.size)
        val parsedVoucher = parsed.vouchers.first()
        val parsedSupply = KoreanAmountParser.parseKoreanAmountMinor(parsedVoucher.supplyAmountKrw.toString())
        val parsedVat = KoreanAmountParser.parseKoreanAmountMinor(parsedVoucher.vatAmountKrw.toString())
        val parsedTotal = KoreanAmountParser.parseKoreanAmountMinor(parsedVoucher.totalAmountKrw.toString())
        assertEquals(2_000_000L, parsedSupply)
        assertEquals(200_000L, parsedVat)
        assertEquals(2_200_000L, parsedTotal)

        val memAnchor = writeGate.submit(
            SubmitBundle(
                entityId = entity,
                actor = cfo,
                packId = Layer1AccountingModule.PACK_ID_STATUTORY,
                moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                recordType = "sys.policy_memory_anchor",
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                uiLaneLabel = "5D",
                payload = mapOf("policy" to "ACC006_MEM"),
                nowUtc = Instant.parse("2026-11-10T01:00:00Z"),
            ),
        ).t3ActId
        memEngine.recordEvent(
            RecordMemoryEventRequest.RatifiedPlaybook(
                PlaybookCardCommand(
                    cardId = "CARD_ACC006_AP_RULE",
                    entityId = entity,
                    ruleCode = "ACC006-AP",
                    titleKo = "공급사 정산 매입 계정 규칙",
                    tier = PlaybookTier.TIER_A_STATUTORY_SAFETY,
                    lifecycleState = PlaybookLifecycleState.ACTIVE_RATIFIED,
                    ratificationChannel = RatificationChannel.FORMAL_POLICY_APPROVAL,
                    precedentDomain = PrecedentDomain.STATUTORY_POLICY,
                    compartmentIds = listOf("FINANCE"),
                    workflowTypes = listOf("FN-01"),
                    taintVerifiedClean = true,
                    proseRuleKo = "공급사ACC006 원재료 매입은 50100 계정으로 기표",
                    writeGateLane = WriteGateLane.STAGE_5C_DEPT,
                    validFromKst = LocalDate.of(2026, 11, 1),
                    createdBySeatId = "SEAT_CFO",
                    sourceApprovalActId = memAnchor,
                ),
            ),
        )
        val ctx = memEngine.assembleContext(
            AssembleContextRequest(
                session = StaffAiSession("sess_acc006", entity, finMgr, SessionMode.READ_ONLY_QUERY),
                queryText = "공급사ACC006 매입 계정",
                workflowType = "FN-01",
                nowUtc = Instant.parse("2026-11-10T01:05:00Z"),
            ),
        )
        assertTrue(ctx.tierAPinnedCards.any { it.cardId == "CARD_ACC006_AP_RULE" })

        val staged = writeGate.submit(
            SubmitBundle(
                entityId = entity,
                actor = staffMaker,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_FN01_AP,
                recordType = "fin.ap_voucher",
                occurredOn = LocalDate.of(2026, 11, 10),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                stageAsProposal = true,
                uiLaneLabel = "5C",
                exposureMinor = parsedTotal,
                payload = mapOf(
                    "counterparty_id" to "VENDOR_ACC006",
                    "voucher_no" to "AP-E2E-1",
                    "supply_amount_krw" to parsedSupply,
                    "vat_amount_krw" to parsedVat,
                    "total_payable_krw" to parsedTotal,
                ),
                legs = listOf(
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.CONTRACTOR_SERVICE_EXPENSE, amount = MinorAmount(parsedSupply, "KRW", 0), partyId = "VENDOR_ACC006"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.VAT_INPUT, amount = MinorAmount(parsedVat, "KRW", 0), partyId = "VENDOR_ACC006"),
                    LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = KoreanAccounts.AP_TRADE, amount = MinorAmount(-parsedTotal, "KRW", 0), partyId = "VENDOR_ACC006"),
                ),
                nowUtc = Instant.parse("2026-11-10T01:10:00Z"),
            ),
        )
        val signedCard = deskEngine.signSingleItemCard(
            SingleItemSignRequest(
                entityId = entity,
                proposalId = staged.stagedProposalId!!,
                actor = finMgr,
                expectedContentSha256 = staged.contentSha256!!,
                attributedPeriod = periodNov,
                workflowCategory = WorkflowCategory.ACCOUNTING_WORKFLOW,
                counterpartyId = "VENDOR_ACC006",
                contractId = "CTR_E2E_01",
                nowUtc = Instant.parse("2026-11-10T01:15:00Z"),
            ),
        )
        assertTrue(signedCard.eventId != UUID(0L, 0L))

        val arPosted = coreService.postArSalesInvoice(
            ArSalesInvoiceRequest(
                entityId = entity,
                actor = finMgr,
                occurredOn = LocalDate.of(2026, 11, 12),
                attributedPeriod = periodNov,
                counterpartyId = "CUST_ACC006",
                supplyAmountKrw = 4_000_000L,
                nowUtc = Instant.parse("2026-11-12T01:00:00Z"),
            ),
        )
        assertEquals("TAX_INVOICE_DRAFT_XML", arPosted.outboxChannel)

        val readTs = Instant.parse("2026-11-30T08:05:00Z")
        val hourBucket = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH").withZone(ZoneOffset.UTC).format(readTs)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            PiiVault.recordReadAccess(
                conn = conn,
                entityId = entity,
                actor = cfo,
                targetKind = "PERSON_PII",
                targetIds = listOf("pii_acc006_probe"),
                piiVaultRefs = listOf("pii_acc006_probe"),
                accessAction = "VIEW",
                reasonCode = "CLOSE_AUDIT",
                nowUtc = readTs,
            )
            conn.commit()
        }
        writeGate.sealReadAccessHour(entity, hourBucket)
        writeGate.sealStatutoryKeyState(entity)

        coreService.transitionPeriodState(entity, "STATUTORY", periodNov, "CLOSED_CORRECTION_WINDOW", cfo, Instant.parse("2026-12-01T01:00:00Z"))

        val pbcDir = workDir.resolve("acc006_pbc")
        val sw01Dir = workDir.resolve("acc006_sw01")
        auditorPool.connection.use { aConn ->
            val pbc = Tx05aPbcPackager.generatePackage(aConn, entity, 2026, pbcDir)
            assertEquals(9, pbc.files.size)
            assertTrue(pbc.allTieOutsZero())
            Sw01BundleExporter.exportBundle(aConn, entity, 2026, sw01Dir)
        }

        val cleanReport = Sw01OfflineVerifier.verifyBundle(sw01Dir)
        assertTrue(cleanReport.isPass(), "Cross-module E2E SW01 audit bundle must verify PASS; defects=${cleanReport.defects}")

        val exportedLegsText = Files.readAllLines(sw01Dir.resolve("b1_ledger_legs.jsonl"), StandardCharsets.UTF_8)
            .filter { it.contains(signedCard.eventId.toString()) }
        assertTrue(
            exportedLegsText.any { it.contains(KoreanAccounts.VAT_INPUT) && it.contains("\"functional_amount\":200000") },
            "Exported SW01 ledger must include ₩200,000 VAT_INPUT leg for approved invoice ${signedCard.eventId}; lines=$exportedLegsText",
        )
        assertTrue(
            exportedLegsText.any { it.contains(KoreanAccounts.AP_TRADE) && it.contains("\"functional_amount\":-2200000") },
            "Exported SW01 ledger must include -₩2,200,000 AP_TRADE payable leg for approved invoice ${signedCard.eventId}; lines=$exportedLegsText",
        )

        val tamperDir = workDir.resolve("acc006_sw01_tampered")
        Files.walk(sw01Dir).use { stream ->
            stream.forEach { src ->
                val dst = tamperDir.resolve(sw01Dir.relativize(src))
                if (Files.isDirectory(src)) Files.createDirectories(dst)
                else {
                    Files.createDirectories(dst.parent)
                    Files.copy(src, dst)
                }
            }
        }
        val legsFile = tamperDir.resolve("b1_ledger_legs.jsonl")
        val lines = Files.readAllLines(legsFile, StandardCharsets.UTF_8).filter { it.isNotBlank() }
        val tampered = lines[0].replace(Regex("\"functional_amount\":(-?[0-9]+)")) { m ->
            "\"functional_amount\":${m.groupValues[1].toLong() + 1L}"
        }
        assertFalse(tampered == lines[0])
        Files.write(legsFile, listOf(tampered) + lines.drop(1), StandardCharsets.UTF_8)

        val tamperReport = Sw01OfflineVerifier.verifyBundle(tamperDir)
        assertFalse(tamperReport.isPass(), "+1 KRW tamper on E2E SW01 bundle must fail closed")
    }
}
