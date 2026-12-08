package kr.ai.os.slice

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.accounting.CascadeUnwindEngine
import kr.ai.os.accounting.CommercialParamKey
import kr.ai.os.accounting.ForeignApInvoiceRequest
import kr.ai.os.accounting.FxAccountingService
import kr.ai.os.accounting.KoreanAccountingCoreService
import kr.ai.os.accounting.Layer1AccountingModule
import kr.ai.os.accounting.Layer1PolicyStore
import kr.ai.os.accounting.OfficialFxRate
import kr.ai.os.accounting.OfficialFxRateSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.ScaledDecimal
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import kr.ai.os.gateway.CloudProvider
import kr.ai.os.gateway.HarnessProfile
import kr.ai.os.gateway.InMemoryTenantCredentialVault
import kr.ai.os.gateway.ModelSlot
import kr.ai.os.gateway.OutboundAuthStrippingProxy
import kr.ai.os.gateway.PromptCachePolicy
import kr.ai.os.gateway.StatelessModelGateway
import kr.ai.os.gateway.TwoBoxTelemetryService
import kr.ai.os.gateway.VaultInjectedCredential
import kr.ai.os.gateway.WireReplayFixture
import kr.ai.os.gateway.WireReplayTransport
import kr.ai.os.memory.AssembleContextRequest
import kr.ai.os.memory.MemoryEngine
import kr.ai.os.memory.MemorySourceKind
import kr.ai.os.memory.MemorySourceRecordCommand
import kr.ai.os.memory.RecordMemoryEventRequest
import kr.ai.os.memory.SessionMode
import kr.ai.os.memory.StaffAiSession
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * `VS-08` Unified 5-Schema Boot & `t3.sealed_act` Linkage Integration Test:
 * - Boots all 5 schemas (`public/t3/pii_vault`, `core_memory/brain`, `l1_acct`, `gateway`, `audit_ro`).
 * - Persists real `t3.sealed_act` approvals linked via FK to `gateway.model_version_pin.approval_act_id`
 *   and `gateway.box1_triage_grant.customer_approval_act_id`.
 * - Runs the full Golden Thread across `:memory-engine` (`pgvector` + `pg_bigm`) -> `:model-gateway-harness`
 *   (`WireReplayTransport` Seoul Bedrock + Box 1 trace/spend + triage read) -> `:layer1-accounting` (`OfficialFxRate`)
 *   -> `r2d` unwind with `MemoryPurgePort` lineage purge + side-table contra-reversal.
 */
class Wave2GatewayBootIntegrationTest {
    private lateinit var adminSeedCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate

    private val entity = EntityId("ENT_W2_VS08")
    private val periodNov = PeriodId("2026-11")
    private val baseNow: Instant = Instant.parse("2026-11-20T06:00:00Z")

    private val cfo = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:cfo_vs08",
        seatId = "SEAT_CFO",
        personTokenId = "pers_cfo_vs08",
        principalKeyId = "pkey_cfo_vs08",
        hw2faVerified = true,
    )

    @BeforeClass
    fun setUp() {
        adminSeedCfg = PgConfig()
        dbName = "os_w2_vs08_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { it.execute("CREATE DATABASE $dbName") }
        }
        testCfg = adminSeedCfg.copy(database = dbName)
        Wave2UnifiedBoot.bootstrapAllFiveSchemas(testCfg, listOf(periodNov, PeriodId("2026-12")), reset = true)
        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "w2-vs08-writer", maxPoolSize = 8)
        writeGate = WriteGate(writerPool)
        seedEntity(writerPool, writeGate, entity, periodNov, cfo, baseNow)
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::adminSeedCfg.isInitialized) {
            runCatching {
                DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)") }
                }
            }
        }
    }

    @Test
    fun `test01 unified 5-schema boot wires gateway to real t3 sealed_act approvals and completes Golden Thread with r2d unwind`() {
        DriverManager.getConnection(testCfg.jdbcUrl(), testCfg.superUser, testCfg.superPassword).use { adminConn ->
            adminConn.autoCommit = true
            val schemas = mutableSetOf<String>()
            adminConn.createStatement().use { st ->
                st.executeQuery(
                    "SELECT nspname FROM pg_namespace WHERE nspname IN ('t3','pii_vault','core_memory','brain','l1_acct','gateway','audit_ro')",
                ).use { rs ->
                    while (rs.next()) schemas.add(rs.getString(1))
                }
            }
            assertEquals(setOf("t3", "pii_vault", "core_memory", "brain", "l1_acct", "gateway", "audit_ro"), schemas)
        }

        val memoryEngine = MemoryEngine(writerPool = writerPool, pgConfig = testCfg)
        val seoulHost = "bedrock-runtime.ap-northeast-2.amazonaws.com"
        val replay = WireReplayTransport(
            listOf(
                WireReplayFixture(
                    fixtureKey = "vs08-seoul-converse",
                    expectedUrlContains = "/converse",
                    responseHeaders = mapOf(
                        "X-Cache-Retention" to listOf("EPHEMERAL"),
                        "X-ZDR-Enforced" to listOf("true"),
                    ),
                    responseBody = """
                        {
                          "output_text": "AP 외화 전표 검토 완료 (선급금 정산 기준 확인)",
                          "structured_output": {"decision": "STAGE_5C_REVIEW"},
                          "usage": {
                            "input_tokens": 1100,
                            "output_tokens": 220,
                            "cache_read_tokens": 0,
                            "cache_write_tokens": 0,
                            "reasoning_tokens": 310
                          }
                        }
                    """.trimIndent(),
                ),
            ),
        )
        val vault = InMemoryTenantCredentialVault().apply {
            register(entity, "$seoulHost:443", VaultInjectedCredential("vault://vs08/seoul", "X-Amz-Security-Token", "tok"))
        }
        val proxy = OutboundAuthStrippingProxy(setOf(seoulHost), vault, wireTransport = replay)
        val telemetry = TwoBoxTelemetryService(writerPool = writerPool, enclaveRegion = "ap-northeast-2")
        val gateway = StatelessModelGateway(writerPool, HarnessProfile.bedrockSeoulDefault(), proxy, telemetry)
        val coreService = KoreanAccountingCoreService(writerPool, writeGate)
        val fxService = FxAccountingService(writerPool, writeGate)
        val unwindEngine = CascadeUnwindEngine(writerPool, writeGate, coreService)

        val composite = Wave2GoldenThreadComposite(
            writerPool = writerPool,
            writeGate = writeGate,
            contextPort = memoryEngine,
            memoryPurgePort = memoryEngine.purgePort,
            gatewayPort = gateway,
            telemetryPort = telemetry,
            fxService = fxService,
            unwindEngine = unwindEngine,
        )

        val (pinActId, pinRecord) = composite.pinGatewayModelLinkedToSealedAct(
            entityId = entity,
            cfoActor = cfo,
            period = periodNov,
            modelSlot = ModelSlot.PRIMARY_STANDARD,
            provider = CloudProvider.AWS_BEDROCK_SEOUL,
            endpointRegion = "ap-northeast-2",
            modelOrigin = HarnessProfile.BEDROCK_SEOUL_ORIGIN,
            modelSnapshotId = HarnessProfile.DEFAULT_SONNET5_SNAPSHOT,
            quarterTag = "2026-Q4",
            pinnedFromUtc = baseNow.minus(Duration.ofDays(1)),
            pinnedUntilUtc = baseNow.plus(Duration.ofDays(60)),
            nowUtc = baseNow,
        )
        assertEquals(pinActId, pinRecord.approvalActId)

        fxService.recordOfficialFxRate(
            OfficialFxRate(
                rateDate = LocalDate.of(2026, 11, 20),
                currencyCode = "USD",
                rate = ScaledDecimal(140_000L, 2),
                rateSource = OfficialFxRateSource.ECOS_731Y001,
            ),
        )
        memoryEngine.recordEvent(
            RecordMemoryEventRequest.SourceRecord(
                MemorySourceRecordCommand(
                    entityId = entity,
                    sourceKind = MemorySourceKind.EVENT_NOTE,
                    originTaint = OriginTaint.INTERNAL_TRUSTED,
                    compartmentId = "FINANCE",
                    occurredAtUtc = baseNow.minusSeconds(3600),
                    bodyText = "외화 선급금 정산은 ECOS 731Y001 매매기준율 적용 FX-ECOS-01",
                ),
            ),
        )

        val outcome = composite.executeGoldenThreadForeignAp(
            contextReq = AssembleContextRequest(
                session = StaffAiSession(
                    sessionId = "sess_vs08_ap",
                    entityId = entity,
                    actor = cfo,
                    mode = SessionMode.WRITE_OR_DRAFT,
                    workUnitId = "FINANCE",
                ),
                queryText = "선급금 정산",
                workflowType = "FN-01",
                nowUtc = baseNow.plusSeconds(30),
            ),
            apReq = ForeignApInvoiceRequest(
                entityId = entity,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 20),
                attributedPeriod = periodNov,
                counterpartyId = "SUPPLIER_VS08_USD",
                contractId = "CTR_VS08",
                foreignAmount = MinorAmount(600_000L, "USD", 2),
                nowUtc = baseNow.plusSeconds(30),
            ),
            promptCachePolicy = PromptCachePolicy.UNCACHED_BASELINE_FIRST,
        )
        assertTrue(outcome.contextResult.retrievedDocs.isNotEmpty(), "pgvector/pg_bigm context assembly must return finance doc")
        assertFalse(outcome.gatewayResponse.kvPrefixCacheEnabled, "BT-04 defaults to uncached first")
        assertTrue(outcome.apResult.triggeredForeignExchangeActAlert)
        assertNotNull(outcome.apResult.unsignedExportPack)

        val (grantActId, grant) = composite.grantBox1TriageLinkedToSealedAct(
            entityId = entity,
            customerSeatActor = cfo,
            period = periodNov,
            granteeEngineerId = "eng_oncall_kr_01",
            purposeCode = "VS08_TRACE_VERIFICATION",
            duration = Duration.ofHours(2),
            nowUtc = baseNow.plusSeconds(60),
        )
        assertEquals(grantActId, grant.customerApprovalActId)
        val trace = telemetry.readDetailedBox1Trace(entity, outcome.box1TraceId, "eng_oncall_kr_01", grant.grantId, baseNow.plusSeconds(90))
        assertEquals(outcome.gatewayResponse.callId, trace.callId)

        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val pinJoin = conn.prepareStatement(
                "SELECT COUNT(*) FROM gateway.model_version_pin p JOIN t3.sealed_act a ON a.act_id = p.approval_act_id WHERE p.pin_id = ?",
            ).use { ps ->
                ps.setObject(1, pinRecord.pinId)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(1, pinJoin, "gateway.model_version_pin must link to real committed t3.sealed_act")

            val grantJoin = conn.prepareStatement(
                "SELECT COUNT(*) FROM gateway.box1_triage_grant g JOIN t3.sealed_act a ON a.act_id = g.customer_approval_act_id WHERE g.grant_id = ?",
            ).use { ps ->
                ps.setObject(1, grant.grantId)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(1, grantJoin, "gateway.box1_triage_grant must link to real committed t3.sealed_act")
        }

        memoryEngine.recordEvent(
            RecordMemoryEventRequest.SourceRecord(
                MemorySourceRecordCommand(
                    entityId = entity,
                    sourceKind = MemorySourceKind.EVENT_NOTE,
                    sourceEventId = outcome.apResult.eventId,
                    originTaint = OriginTaint.INTERNAL_TRUSTED,
                    compartmentId = "FINANCE",
                    occurredAtUtc = baseNow.plusSeconds(45),
                    bodyText = "SUPPLIER_VS08_USD 외화 매입 전표 파생 요약",
                ),
            ),
        )
        val unwind = composite.executeGoldenThreadUnwindWithMemoryPurge(
            entityId = entity,
            rootEventId = outcome.apResult.eventId,
            rootEventPeriod = periodNov,
            actor = cfo,
            unwindPeriod = periodNov,
            unwindReasonCode = "VS08_UNWIND_PROOF",
            nowUtc = baseNow.plusSeconds(180),
        )
        assertEquals(1, unwind.cascadeResult.reversedSpendLogIds.size)
        assertEquals(1, unwind.purgedMemoryDocs)
    }

    companion object {
        internal fun seedEntity(
            writerPool: HikariDataSource,
            writeGate: WriteGate,
            entity: EntityId,
            period: PeriodId,
            cfo: ActorRef,
            nowUtc: Instant,
        ) {
            writerPool.connection.use { conn ->
                conn.autoCommit = false
                conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING").use {
                    it.setString(1, entity.value)
                    it.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.finance.v1','vendor.kr_statutory.v1'],0)",
                ).use {
                    it.setObject(1, UUID.randomUUID())
                    it.setString(2, entity.value)
                    it.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',ARRAY['FINANCE','PLANT','FIRM_PUBLIC'],'ACTIVE',0)",
                ).use {
                    it.setObject(1, UUID.randomUUID())
                    it.setString(2, cfo.seatId!!)
                    it.setString(3, entity.value)
                    it.setString(4, "CFO")
                    it.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use {
                    it.setObject(1, UUID.randomUUID())
                    it.setString(2, entity.value)
                    it.setString(3, cfo.personTokenId!!)
                    it.setString(4, cfo.principalKeyId!!)
                    it.setString(5, "hwk_${entity.value}")
                    it.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?,?,?,?,?,?,'PRIMARY',TIMESTAMPTZ '2025-01-01 00:00:00+00',0)",
                ).use {
                    it.setObject(1, UUID.randomUUID())
                    it.setString(2, "hold_${entity.value}")
                    it.setString(3, entity.value)
                    it.setString(4, cfo.seatId!!)
                    it.setString(5, cfo.personTokenId!!)
                    it.setString(6, cfo.principalKeyId!!)
                    it.executeUpdate()
                }
                conn.prepareStatement(
                    "INSERT INTO public.b3a_authority_matrix (row_id, entity_id, seat_id, pack_id, record_type, currency_code, max_amount_minor, max_24h_amount_minor, valid_from_seq) VALUES (?,?,?,?,?,'KRW',50000000,50000000,0)",
                ).use {
                    it.setObject(1, UUID.randomUUID())
                    it.setString(2, entity.value)
                    it.setString(3, cfo.seatId!!)
                    it.setString(4, Layer1AccountingModule.PACK_ID_FINANCE)
                    it.setString(5, "fin.ap_foreign_invoice")
                    it.executeUpdate()
                }
                val modules = listOf(
                    Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                    Layer1AccountingModule.MOD_TX02_VAT,
                    Layer1AccountingModule.MOD_TX03A_COGS,
                    Layer1AccountingModule.MOD_FN01_AP,
                    Layer1AccountingModule.MOD_FN04_PAYOUT,
                    Layer1AccountingModule.MOD_FN05_AR_CASH,
                    Layer1AccountingModule.MOD_SL03_AR_SALES,
                    Layer1AccountingModule.MOD_CS040_FX,
                    Layer1AccountingModule.MOD_CS051_WHT,
                )
                for (mod in modules) {
                    conn.prepareStatement(
                        """
                        INSERT INTO public.entitlement_module
                            (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                             activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                        VALUES (?,?,?,'vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)
                        """.trimIndent(),
                    ).use {
                        it.setObject(1, UUID.randomUUID())
                        it.setString(2, entity.value)
                        it.setString(3, mod)
                        it.executeUpdate()
                    }
                }
                conn.commit()
            }

            val anchorAct = writeGate.submit(
                SubmitBundle(
                    entityId = entity,
                    actor = cfo,
                    packId = Layer1AccountingModule.PACK_ID_FINANCE,
                    moduleId = Layer1AccountingModule.MOD_TX01_GL_CLOSE,
                    recordType = "fin.policy_anchor",
                    occurredOn = LocalDate.of(2026, 11, 1),
                    attributedPeriod = period,
                    compartmentId = "FINANCE",
                    uiLaneLabel = "5D",
                    payload = mapOf("anchor" to entity.value),
                    nowUtc = nowUtc.minusSeconds(60),
                ),
            ).t3ActId

            writerPool.connection.use { conn ->
                conn.autoCommit = false
                Layer1PolicyStore.configureEntityParam(
                    conn, entity, CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR,
                    mapOf("amount_minor" to 20_000_000L), anchorAct, 1L, "KRW", 0,
                )
                Layer1PolicyStore.configureEntityParam(
                    conn, entity, CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR,
                    mapOf("amount_minor" to 25_000_000L), anchorAct, 1L, "KRW", 0,
                )
                Layer1PolicyStore.configureEntityParam(
                    conn, entity, CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR,
                    mapOf("amount_minor" to 100_000_000L), anchorAct, 1L, "KRW", 0,
                )
                conn.commit()
            }
        }
    }
}
