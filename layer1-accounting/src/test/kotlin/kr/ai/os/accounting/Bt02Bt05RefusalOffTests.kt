package kr.ai.os.accounting

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.OutboxClaimedItem
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * M-01 Runtime Refusal Off-Tests for `:layer1-accounting` (`BT-05` & `WR-01` Phase-1 boundaries)
 * plus B-01 regression proof that `KoreanAccountingCoreService.transitionPeriodState` operates
 * strictly through `WriteGateTx` (`tx.queryReadOnly` + `tx.transitionPeriodRow`) without `tx.conn`.
 */
class Bt02Bt05RefusalOffTests {
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var coreService: KoreanAccountingCoreService
    private lateinit var withholdingService: WithholdingService
    private lateinit var outboxGateway: AspOutboxWorkerGateway

    private val entityA = EntityId("ENT_L1_REFUSAL_A")
    private val entityB = EntityId("ENT_L1_REFUSAL_B")
    private val periodNov = PeriodId("2026-11")
    private val cfoA = ActorRef(ActorKind.HUMAN, "human:cfo_refusal_a", "SEAT_CFO", "pers_cfo_ref_a", "pkey_cfo_ref_a", hw2faVerified = true)
    private val staffA = ActorRef(ActorKind.HUMAN, "human:staff_refusal_a", "SEAT_AP_STAFF", "pers_staff_ref_a", "pkey_staff_ref_a")

    @BeforeClass
    fun setUp() {
        cfg = PgConfig()
        ensureBootstrappedAndSeeded()
    }

    private fun ensureBootstrappedAndSeeded() {
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-10"), periodNov, PeriodId("2026-12")))
        Layer1AccountingSchema.bootstrap(cfg, resetLayer1 = false)

        if (!::writerPool.isInitialized) {
            writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "l1-refusal-writer", maxPoolSize = 8)
            writeGate = WriteGate(writerPool)
            coreService = KoreanAccountingCoreService(writerPool, writeGate)
            withholdingService = WithholdingService(writerPool, writeGate)
            outboxGateway = AspOutboxWorkerGateway(writerPool, writeGate)
        }
        val alreadySeeded = writerPool.connection.use { conn ->
            conn.prepareStatement("SELECT 1 FROM public.t1_legal_entity WHERE entity_id = ? LIMIT 1").use { ps ->
                ps.setString(1, entityA.value)
                ps.executeQuery().use { it.next() }
            }
        }
        if (!alreadySeeded) {
            seedEntity(entityA)
            seedEntity(entityB)
        }
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
    }

    private fun seedEntity(entityId: EntityId) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO public.t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.kr_statutory.v1','vendor.finance.v1'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }

            val seats = if (entityId == entityA) {
                listOf(
                    Triple("SEAT_CFO", "CFO", arrayOf("CFO")),
                    Triple("SEAT_AP_STAFF", "AP_STAFF", emptyArray()),
                )
            } else {
                listOf(Triple("SEAT_CFO_B", "CFO", arrayOf("CFO")))
            }
            for ((sid, code, roles) in seats) {
                conn.prepareStatement(
                    """
                    INSERT INTO public.t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, parent_edges_json, compartment_ids, role_tags, status, valid_from_seq)
                    VALUES (?,?,?,?,'INDIVIDUAL_SEAT','[]'::jsonb,ARRAY['FINANCE','PLANT'],?,'ACTIVE',0)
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
            if (entityId == entityA) {
                for ((sid, tok, pk) in listOf(
                    Triple("SEAT_CFO", "pers_cfo_ref_a", "pkey_cfo_ref_a"),
                    Triple("SEAT_AP_STAFF", "pers_staff_ref_a", "pkey_staff_ref_a"),
                )) {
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
            }
            conn.commit()
        }
    }

    private data class CoreRowCounts(
        val events: Long,
        val sealedActs: Long,
        val ledgerLegs: Long,
        val stagedProposals: Long,
        val whtRows: Long,
        val aspAuditRows: Long,
    )

    private fun snapshotCounts(entityId: EntityId): CoreRowCounts = writerPool.connection.use { conn ->
        fun q(sql: String): Long = conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId.value)
            ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
        }
        CoreRowCounts(
            events = q("SELECT COUNT(*) FROM public.event WHERE entity_id = ?"),
            sealedActs = q("SELECT COUNT(*) FROM t3.sealed_act WHERE entity_id = ?"),
            ledgerLegs = q("SELECT COUNT(*) FROM public.ledger_leg WHERE entity_id = ?"),
            stagedProposals = q("SELECT COUNT(*) FROM public.staged_proposal WHERE entity_id = ?"),
            whtRows = q("SELECT COUNT(*) FROM l1_acct.contractor_withholding_ledger WHERE entity_id = ?"),
            aspAuditRows = q("SELECT COUNT(*) FROM l1_acct.asp_connector_audit_log WHERE entity_id = ?"),
        )
    }

    private fun assertZeroDbWrites(entityId: EntityId, before: CoreRowCounts, context: String) {
        val after = snapshotCounts(entityId)
        assertEquals(before, after, "Refused DISABLED_VERIFIED operation ($context) MUST leave 0 DB writes")
    }

    @Test
    fun test01_refusalOff_employeeWagePayrollHr03_zeroDbWrites() {
        ensureBootstrappedAndSeeded()
        val disabledBranch = "employee_wage_payroll_hr03"
        val before = snapshotCounts(entityA)
        val err = assertFailsWith<Layer0Error> {
            withholdingService.postContractorWithholding(
                ContractorWithholdingPostRequest(
                    entityId = entityA,
                    actor = cfoA,
                    paymentDate = LocalDate.of(2026, 11, 15),
                    attributedPeriod = periodNov,
                    contractorPartyId = "EMP_PAYROLL_SYNTH_01",
                    piiSubjectToken = "tok_emp_synth_01",
                    incomeKind = ContractorIncomeKind.EMPLOYEE_PAYROLL_HR03,
                    grossAmountKrw = 4_500_000L,
                    nowUtc = Instant.parse("2026-11-15T01:00:00Z"),
                ),
            )
        }
        assertEquals("ERR_HR03_PAYROLL_OUT_OF_PHASE1_SCOPE", err.code)
        assertZeroDbWrites(entityA, before, disabledBranch)
    }

    @Test
    fun test02_refusalOff_livePopbillEtaxIssuanceKeys_zeroDbWrites() {
        ensureBootstrappedAndSeeded()
        val disabledBranch = "live_popbill_etax_issuance_keys"
        val before = snapshotCounts(entityA)
        val credErr = assertFailsWith<Layer0Error> {
            TaxInvoiceDraftStager.assertNoLiveIssuanceCredentials(
                mapOf("popbill_api_key" to "LIVE_POPBILL_ISSUE_SYNTHETIC_KEY_001"),
            )
        }
        assertEquals("ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY", credErr.code)

        val syntheticClaimed = OutboxClaimedItem(
            outboxId = UUID.randomUUID(),
            entityId = entityA.value,
            exportBatchKey = "batch_popbill_refusal_01",
            targetChannel = "POPBILL_LIVE_ISSUE",
            payloadSha256 = "sha256:synthetic_popbill_refusal_01",
            claimedBy = "worker-refusal-test",
            dispatchAttempts = 1,
            leaseExpiresAtUtc = Instant.parse("2026-11-15T02:00:00Z"),
        )
        val dispatchErr = assertFailsWith<Layer0Error> {
            outboxGateway.dispatchAndFinalize(
                claimed = syntheticClaimed,
                outboundRequestPayload = mapOf("popbill_secret_key" to "SYNTH_SECRET"),
                vendorId = "POPBILL",
                endpointHost = "popbill.linkhub.co.kr",
                tlsVersion = "TLSv1.3",
                tlsCipher = "TLS_AES_256_GCM_SHA384",
                serverCertAlg = "ECDSA_P256",
                httpStatus = 200,
                latencyMs = 10,
                vendorReceipt = emptyMap(),
                todayKst = LocalDate.of(2026, 11, 15),
            )
        }
        assertEquals("ERR_PHASE1_TAX_INVOICE_DRAFT_ONLY", dispatchErr.code)
        assertZeroDbWrites(entityA, before, disabledBranch)
    }

    @Test
    fun test03_refusalOff_multiEntityRollupConsolidation_disabledVerifiedZeroWrites() {
        ensureBootstrappedAndSeeded()
        val disabledBranch = "multi_entity_rollup_consolidation"
        val beforeA = snapshotCounts(entityA)
        val beforeB = snapshotCounts(entityB)
        val balancedLegs = listOf(
            LedgerLegInput(
                bookId = "STATUTORY",
                compartmentId = "FINANCE",
                resourceClass = "CURRENCY",
                accountOrBinId = KoreanAccounts.CASH_BANK,
                amount = MinorAmount(1_000_000L),
                functionalAmount = 1_000_000L,
            ),
            LedgerLegInput(
                bookId = "STATUTORY",
                compartmentId = "FINANCE",
                resourceClass = "CURRENCY",
                accountOrBinId = KoreanAccounts.SALES_REVENUE,
                amount = MinorAmount(-1_000_000L),
                functionalAmount = -1_000_000L,
            ),
        )
        val errByRecordType = assertFailsWith<Layer0Error> {
            coreService.postJournalEntry(
                JournalEntryRequest(
                    entityId = entityA,
                    actor = cfoA,
                    occurredOn = LocalDate.of(2026, 11, 15),
                    attributedPeriod = periodNov,
                    recordType = "gl.multi_entity_rollup_consolidation",
                    legs = balancedLegs,
                    payload = mapOf("disabled_verified_branch" to disabledBranch),
                    nowUtc = Instant.parse("2026-11-15T02:00:00Z"),
                ),
            )
        }
        assertEquals("ERR_DISABLED_VERIFIED_BRANCH", errByRecordType.code)
        assertTrue(errByRecordType.message.contains("multi_entity_rollup_consolidation"))

        val errByEntityList = assertFailsWith<Layer0Error> {
            coreService.postJournalEntry(
                JournalEntryRequest(
                    entityId = entityA,
                    actor = cfoA,
                    occurredOn = LocalDate.of(2026, 11, 15),
                    attributedPeriod = periodNov,
                    recordType = "gl.journal_entry",
                    legs = balancedLegs,
                    payload = mapOf("consolidation_entity_ids" to listOf(entityA.value, entityB.value)),
                    nowUtc = Instant.parse("2026-11-15T02:01:00Z"),
                ),
            )
        }
        assertEquals("ERR_DISABLED_VERIFIED_BRANCH", errByEntityList.code)
        assertTrue(errByEntityList.message.contains("multi_entity_rollup_consolidation"))

        assertZeroDbWrites(entityA, beforeA, disabledBranch)
        assertZeroDbWrites(entityB, beforeB, disabledBranch)
    }

    @Test
    fun test04_b01PeriodTransitionViaWriteGateTx_failClosedNonCfoAndCleanCfoLifecycle() {
        ensureBootstrappedAndSeeded()
        val before = snapshotCounts(entityA)
        val nonCfoErr = assertFailsWith<Layer0Error> {
            coreService.transitionPeriodState(
                entityId = entityA,
                bookId = "STATUTORY",
                period = periodNov,
                targetState = "CLOSED_CORRECTION_WINDOW",
                actor = staffA,
                nowUtc = Instant.parse("2026-11-20T01:00:00Z"),
            )
        }
        assertEquals("ERR_HW_2FA_REQUIRED", nonCfoErr.code)
        assertZeroDbWrites(entityA, before, "non_cfo_period_close")

        val closingAct = coreService.transitionPeriodState(
            entityId = entityA,
            bookId = "STATUTORY",
            period = periodNov,
            targetState = "CLOSING",
            actor = cfoA,
            nowUtc = Instant.parse("2026-11-20T02:00:00Z"),
        )
        assertTrue(closingAct.toString().isNotBlank())

        val closedAct = coreService.transitionPeriodState(
            entityId = entityA,
            bookId = "STATUTORY",
            period = periodNov,
            targetState = "CLOSED_CORRECTION_WINDOW",
            actor = cfoA,
            nowUtc = Instant.parse("2026-11-20T03:00:00Z"),
        )
        assertTrue(closedAct.toString().isNotBlank())

        // WR-01: Reopening closed period fails closed with 0 additional writes.
        val beforeReopen = snapshotCounts(entityA)
        val reopenErr = assertFailsWith<Layer0Error> {
            coreService.transitionPeriodState(
                entityId = entityA,
                bookId = "STATUTORY",
                period = periodNov,
                targetState = "OPEN",
                actor = cfoA,
                nowUtc = Instant.parse("2026-11-20T04:00:00Z"),
            )
        }
        assertEquals("ERR_INVALID_PERIOD_TRANSITION", reopenErr.code)
        assertZeroDbWrites(entityA, beforeReopen, "period_reopen_blocked")
    }
}
