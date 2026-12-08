package kr.ai.os.slice

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.accounting.CascadeUnwindEngine
import kr.ai.os.accounting.ForeignApInvoiceRequest
import kr.ai.os.accounting.FxAccountingService
import kr.ai.os.accounting.KoreanAccountingCoreService
import kr.ai.os.accounting.OfficialFxRate
import kr.ai.os.accounting.OfficialFxRateSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.ModuleTxExecutor
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.ScaledDecimal
import kr.ai.os.core.TaintEnvelope
import kr.ai.os.core.WriteGate
import kr.ai.os.gateway.CloudProvider
import kr.ai.os.gateway.HarnessProfile
import kr.ai.os.gateway.InMemoryTenantCredentialVault
import kr.ai.os.gateway.ModelSlot
import kr.ai.os.gateway.OutboundAuthStrippingProxy
import kr.ai.os.gateway.StatelessModelGateway
import kr.ai.os.gateway.TwoBoxTelemetryService
import kr.ai.os.gateway.VaultInjectedCredential
import kr.ai.os.gateway.WireReplayFixture
import kr.ai.os.gateway.WireReplayTransport
import kr.ai.os.memory.AssembleContextRequest
import kr.ai.os.memory.AssembledContext
import kr.ai.os.memory.ContextPort
import kr.ai.os.memory.MemoryDocStatus
import kr.ai.os.memory.MemoryPurgePort
import kr.ai.os.memory.MemorySourceKind
import kr.ai.os.memory.MemoryWriteGateDecision
import kr.ai.os.memory.MemoryWriteGateRequest
import kr.ai.os.memory.RecordMemoryEventRequest
import kr.ai.os.memory.RecordMemoryEventResult
import kr.ai.os.memory.RetrievedMemoryDoc
import kr.ai.os.memory.SessionMode
import kr.ai.os.memory.StaffAiSession
import kr.ai.os.memory.WriteGateLane
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.Connection
import java.sql.DriverManager
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * `BT-12` / `W2-4` Executable Crude Stub Reset Rehearsal:
 * Swaps `:memory-engine` internals completely behind the thin compiled `ContextPort` + `MemoryPurgePort`
 * interfaces for a crude in-memory/SQL stub, proving the full Golden Thread compiles and passes
 * against live PostgreSQL 18 with **0 edits to neighboring modules** (`Wave2GoldenThreadComposite`,
 * `:core-layer0`, `:layer1-accounting`, `:model-gateway-harness`).
 */
class Wave2Bt12MemoryStubResetRehearsalTest {
    private lateinit var adminSeedCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate

    private val entity = EntityId("ENT_W2_BT12")
    private val periodNov = PeriodId("2026-11")
    private val baseNow: Instant = Instant.parse("2026-11-22T06:00:00Z")

    private val cfo = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:cfo_bt12",
        seatId = "SEAT_CFO",
        personTokenId = "pers_cfo_bt12",
        principalKeyId = "pkey_cfo_bt12",
        hw2faVerified = true,
    )

    private class CrudeInMemoryContextAndPurgeStub : ContextPort, MemoryPurgePort {
        data class StubNote(val docId: UUID, val sourceEventId: UUID?, val text: String, var revoked: Boolean = false)
        val notes = mutableListOf<StubNote>()

        override fun assembleContext(request: AssembleContextRequest): AssembledContext {
            val hits = notes.filter { !it.revoked && it.text.contains(request.queryText) }
            val docs = hits.map {
                RetrievedMemoryDoc(
                    docId = it.docId,
                    sourceRecordId = it.docId,
                    sourceKind = MemorySourceKind.EVENT_NOTE,
                    sourceEventId = it.sourceEventId,
                    contractId = request.contractId,
                    partyId = request.partyId,
                    compartmentId = "FINANCE",
                    derivedWallSet = listOf("FINANCE"),
                    securityFenceTags = emptyList(),
                    originTaint = OriginTaint.INTERNAL_TRUSTED,
                    docStatus = MemoryDocStatus.ACTIVE,
                    authorityRank = 2,
                    searchText = it.text,
                    rrfScore = 1.0,
                    matchedCodes = 0,
                    totalQueryCodes = 0,
                    metadata = emptyMap(),
                )
            }
            return AssembledContext(
                entityId = request.session.entityId,
                policyEpoch = 1L,
                effectiveWalls = listOf("FINANCE"),
                expandedQueryText = request.queryText,
                tierAPinnedCards = emptyList(),
                tierBShortlistCards = emptyList(),
                pinnedContractDoc = null,
                retrievedDocs = docs,
                crossDeptConflictStubs = emptyList(),
                conflictDetected = false,
                routedToHumanReview = false,
                retiredTermWarnings = emptyList(),
                carriedTaint = TaintEnvelope(OriginTaint.INTERNAL_TRUSTED),
                watermarks = emptyList(),
            )
        }

        override fun recordEvent(request: RecordMemoryEventRequest): RecordMemoryEventResult {
            val id = UUID.randomUUID()
            if (request is RecordMemoryEventRequest.SourceRecord) {
                notes.add(StubNote(id, request.command.sourceEventId, request.command.bodyText))
            }
            return RecordMemoryEventResult(kind = request::class.simpleName ?: "STUB", primaryId = id.toString())
        }

        override fun checkWriteGate(request: MemoryWriteGateRequest): MemoryWriteGateDecision =
            MemoryWriteGateDecision(allowed = true, effectiveLane = WriteGateLane.STAGE_5C_DEPT)

        override fun purgeForUnwindInTx(
            conn: Connection,
            entityId: EntityId,
            impactedEventIds: List<UUID>,
            taintedCardIds: List<String>,
        ): Int {
            conn.createStatement().use { st -> st.executeQuery("SELECT 1").use { rs -> rs.next() } }
            return revokeMatchingNotes(impactedEventIds)
        }

        override fun purgeForUnwindInTx(
            exec: ModuleTxExecutor,
            entityId: EntityId,
            impactedEventIds: List<UUID>,
            taintedCardIds: List<String>,
        ): Int {
            exec.queryReadOnly("SELECT 1") { rs -> rs.next() }
            return revokeMatchingNotes(impactedEventIds)
        }

        private fun revokeMatchingNotes(impactedEventIds: List<UUID>): Int {
            var purged = 0
            for (n in notes) {
                if (!n.revoked && n.sourceEventId in impactedEventIds) {
                    n.revoked = true
                    purged++
                }
            }
            return purged
        }
    }

    @BeforeClass
    fun setUp() {
        adminSeedCfg = PgConfig()
        dbName = "os_w2_bt12_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(adminSeedCfg.jdbcUrl(), adminSeedCfg.superUser, adminSeedCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { it.execute("CREATE DATABASE $dbName") }
        }
        testCfg = adminSeedCfg.copy(database = dbName)
        Wave2UnifiedBoot.bootstrapAllFiveSchemas(testCfg, listOf(periodNov, PeriodId("2026-12")), reset = true)
        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "w2-bt12-writer", maxPoolSize = 4)
        writeGate = WriteGate(writerPool)
        Wave2GatewayBootIntegrationTest.seedEntity(writerPool, writeGate, entity, periodNov, cfo, baseNow)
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
    fun `test01 BT-12 swapping memory-engine internals behind ContextPort and MemoryPurgePort runs full Golden Thread with zero neighbor edits`() {
        val stub = CrudeInMemoryContextAndPurgeStub()
        stub.notes.add(
            CrudeInMemoryContextAndPurgeStub.StubNote(
                docId = UUID.randomUUID(),
                sourceEventId = null,
                text = "외화 매입 전표는 ECOS 731Y001 공식 환율 기준 검증",
            ),
        )

        val seoulHost = "bedrock-runtime.ap-northeast-2.amazonaws.com"
        val replay = WireReplayTransport(
            listOf(
                WireReplayFixture(
                    fixtureKey = "bt12-seoul-converse",
                    expectedUrlContains = "/converse",
                    responseHeaders = mapOf(
                        "X-Cache-Retention" to listOf("EPHEMERAL"),
                        "X-ZDR-Enforced" to listOf("true"),
                    ),
                    responseBody = """
                        {
                          "output_text": "CRUDE_STUB_GOLDEN_THREAD_OK",
                          "structured_output": {"status": "OK"},
                          "usage": {"input_tokens": 500, "output_tokens": 90, "cache_read_tokens": 0, "cache_write_tokens": 0, "reasoning_tokens": 120}
                        }
                    """.trimIndent(),
                ),
            ),
        )
        val vault = InMemoryTenantCredentialVault().apply {
            register(entity, "$seoulHost:443", VaultInjectedCredential("vault://bt12/seoul", "X-Amz-Security-Token", "tok"))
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
            contextPort = stub,
            memoryPurgePort = stub,
            gatewayPort = gateway,
            telemetryPort = telemetry,
            fxService = fxService,
            unwindEngine = unwindEngine,
        )

        composite.pinGatewayModelLinkedToSealedAct(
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
        fxService.recordOfficialFxRate(
            OfficialFxRate(
                rateDate = LocalDate.of(2026, 11, 22),
                currencyCode = "USD",
                rate = ScaledDecimal(140_000L, 2),
                rateSource = OfficialFxRateSource.ECOS_731Y001,
            ),
        )

        val apOutcome = composite.executeGoldenThreadForeignAp(
            contextReq = AssembleContextRequest(
                session = StaffAiSession(
                    sessionId = "sess_bt12_stub",
                    entityId = entity,
                    actor = cfo,
                    mode = SessionMode.WRITE_OR_DRAFT,
                    workUnitId = "FINANCE",
                ),
                queryText = "외화 매입",
                workflowType = "FN-01",
                nowUtc = baseNow.plusSeconds(20),
            ),
            apReq = ForeignApInvoiceRequest(
                entityId = entity,
                actor = cfo,
                occurredOn = LocalDate.of(2026, 11, 22),
                attributedPeriod = periodNov,
                counterpartyId = "SUPPLIER_BT12",
                contractId = "CTR_BT12",
                foreignAmount = MinorAmount(200_000L, "USD", 2),
                nowUtc = baseNow.plusSeconds(20),
            ),
        )
        assertEquals(1, apOutcome.contextResult.retrievedDocs.size)
        assertEquals("CRUDE_STUB_GOLDEN_THREAD_OK", apOutcome.gatewayResponse.rawOutputText)
        assertEquals(2_800_000L, apOutcome.apResult.krwFunctionalAmount)

        stub.notes.add(
            CrudeInMemoryContextAndPurgeStub.StubNote(
                docId = UUID.randomUUID(),
                sourceEventId = apOutcome.apResult.eventId,
                text = "SUPPLIER_BT12 이벤트 파생",
            ),
        )
        val unwind = composite.executeGoldenThreadUnwindWithMemoryPurge(
            entityId = entity,
            rootEventId = apOutcome.apResult.eventId,
            rootEventPeriod = periodNov,
            actor = cfo,
            unwindPeriod = periodNov,
            unwindReasonCode = "BT12_STUB_UNWIND_PROOF",
            nowUtc = baseNow.plusSeconds(60),
        )
        assertEquals(1, unwind.cascadeResult.reversedSpendLogIds.size)
        assertEquals(1, unwind.purgedMemoryDocs)
        assertTrue(stub.notes.single { it.sourceEventId == apOutcome.apResult.eventId }.revoked)
    }
}
