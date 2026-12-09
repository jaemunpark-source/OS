package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.postgresql.util.PSQLException
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.io.ByteArrayOutputStream
import java.lang.reflect.Modifier
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.sql.Connection
import java.sql.DriverManager
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Brand-new `status A` Core Gate CG3/CG4 adversarial security & accounting regression suite for `:onboarding-sbs-ingest`.
 * Proves closure of:
 * - `CG4-OB-B01`..`CG4-OB-B11`
 * - `DEF-03`, `MN-PR27-01`
 * - `CG4 §4.2` Majors `#3`..`#13` & Minors `#1`..`#2`
 * - Additive `V005__onboarding_cg3_cg4_hardening.sql` PostgreSQL 18.7 CHECK/FK/UNIQUE/TRIGGER invariants
 */
class Cg3Cg4OnboardingHardeningTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate

    private val testDbName = "os_cg3_cg4_hardening_test"
    private val entityA = EntityId("KR-CG4-ENT-A")
    private val entityB = EntityId("KR-CG4-ENT-B")
    private val entityNoPeriod = EntityId("KR-CG4-NO-PERIOD")

    private lateinit var cfoActorA: ActorRef
    private lateinit var salesActorA: ActorRef
    private lateinit var cfoActorB: ActorRef
    private lateinit var agentActorA: ActorRef

    private val localSalt = "cg4-hardening-salt-2026-kr-strict"
    private val fixedNow = Instant.parse("2026-12-08T09:00:00Z")

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        cfg = baseCfg.copy(database = testDbName)
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $testDbName WITH (FORCE)")
                st.execute("CREATE DATABASE $testDbName")
            }
        }
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-11"), PeriodId("2026-12")))
        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "cg4-h2-writer", maxPoolSize = 6)
        writeGate = WriteGate(writerPool)

        cfoActorA = seedEntityAndSeats(entityA, seedOpenPeriod = true).first
        salesActorA = seedEntityAndSeatsSales(entityA)
        cfoActorB = seedEntityAndSeats(entityB, seedOpenPeriod = true).first
        seedEntityAndSeats(entityNoPeriod, seedOpenPeriod = false)
        agentActorA = ActorRef(
            actorKind = ActorKind.AGENT,
            actorId = "agent:ai_${entityA.value}",
            seatId = cfoActorA.seatId,
            personTokenId = cfoActorA.personTokenId,
            principalKeyId = cfoActorA.principalKeyId,
            hw2faVerified = false,
        )
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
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
    }

    private fun seedEntityAndSeats(
        entity: EntityId,
        seedOpenPeriod: Boolean,
        targetPool: HikariDataSource = writerPool,
    ): Pair<ActorRef, String> {
        val e = entity.value
        val seatId = "SEAT_CFO_$e"
        val personTok = "pers_cfo_$e"
        val pkey = "pkey_cfo_$e"
        targetPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING").use { ps ->
                ps.setString(1, e)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?, ?, 'KR', 'KRW', ARRAY['vendor.onboarding.v1'], 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, e)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_book (row_id, entity_id, book_id, book_kind, currency_code, valid_from_seq) VALUES (?, ?, 'STATUTORY', 'STATUTORY', 'KRW', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, e)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, ?, ?, 'CFO', 'INDIVIDUAL_SEAT', ARRAY['FINANCE','GOV']::TEXT[], ARRAY['CFO','ACCOUNTING_MANAGER']::TEXT[], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, seatId)
                ps.setString(3, e)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, 'hw_cfo', 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, e)
                ps.setString(3, personTok)
                ps.setString(4, pkey)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, ?, ?, ?, ?, ?, 'PRIMARY', ?, 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, "hold_cfo_$e")
                ps.setString(3, e)
                ps.setString(4, seatId)
                ps.setString(5, personTok)
                ps.setString(6, pkey)
                ps.setTimestamp(7, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z")))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO entitlement_module (
                    row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                    activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq
                ) VALUES (?, ?, 'SBS_TRANSFER', 'vendor.onboarding.v1', 'SBS_ERP_GL', ?,
                          'LIVE', 'INTERNAL_STATE', 'RUNG_2_DRAFT', 'ORACLE_ELIGIBLE', TRUE, 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, e)
                ps.setString(3, seatId)
                ps.executeUpdate()
            }
            if (seedOpenPeriod) {
                conn.prepareStatement(
                    "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?, ?, 'STATUTORY', '2026-11', DATE '2026-11-01', DATE '2026-11-30', 'OPEN', 0)",
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, e)
                    ps.executeUpdate()
                }
            }
            conn.commit()
        }
        return ActorRef(ActorKind.HUMAN, "human:cfo_$e", seatId, personTok, pkey, hw2faVerified = true) to seatId
    }

    private fun seedEntityAndSeatsSales(entity: EntityId): ActorRef {
        val e = entity.value
        val seatId = "SEAT_SALES_$e"
        val personTok = "pers_sales_$e"
        val pkey = "pkey_sales_$e"
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, ?, ?, 'SALES_REP', 'INDIVIDUAL_SEAT', ARRAY['SALES']::TEXT[], ARRAY['SALES_REP']::TEXT[], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, seatId)
                ps.setString(3, e)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, 'hw_sales', 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, e)
                ps.setString(3, personTok)
                ps.setString(4, pkey)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, ?, ?, ?, ?, ?, 'PRIMARY', ?, 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, "hold_sales_$e")
                ps.setString(3, e)
                ps.setString(4, seatId)
                ps.setString(5, personTok)
                ps.setString(6, pkey)
                ps.setTimestamp(7, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z")))
                ps.executeUpdate()
            }
            conn.commit()
        }
        return ActorRef(ActorKind.HUMAN, "human:sales_$e", seatId, personTok, pkey, hw2faVerified = true)
    }

    private fun seedEntityControllerSeat(entity: EntityId): ActorRef {
        val e = entity.value
        val seatId = "SEAT_CTRL_$e"
        val personTok = "pers_ctrl_$e"
        val pkey = "pkey_ctrl_$e"
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, ?, ?, 'CONTROLLER', 'INDIVIDUAL_SEAT', ARRAY['FINANCE']::TEXT[], ARRAY['CONTROLLER']::TEXT[], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, seatId)
                ps.setString(3, e)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, 'hw_ctrl', 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, e)
                ps.setString(3, personTok)
                ps.setString(4, pkey)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, ?, ?, ?, ?, ?, 'PRIMARY', ?, 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, "hold_ctrl_$e")
                ps.setString(3, e)
                ps.setString(4, seatId)
                ps.setString(5, personTok)
                ps.setString(6, pkey)
                ps.setTimestamp(7, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z")))
                ps.executeUpdate()
            }
            conn.commit()
        }
        return ActorRef(ActorKind.HUMAN, "human:ctrl_$e", seatId, personTok, pkey, hw2faVerified = true)
    }

    private fun buildXlsxWithParts(parts: Map<String, ByteArray>): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zout ->
            for ((name, bytes) in parts) {
                val ze = ZipEntry(name)
                ze.time = 0L
                zout.putNextEntry(ze)
                zout.write(bytes)
                zout.closeEntry()
            }
        }
        return baos.toByteArray()
    }

    private fun sampleSbsMaster(): SbsMasterSnapshot = SbsMasterSnapshot(
        entityId = entityA,
        erpProfile = SbsErpProfile.DOUZONE,
        capturedAtUtc = fixedNow,
        accountCodes = setOf("50100", "25100", "10300", "13500"),
        partnerCodes = setOf("V-100", "V-200"),
    )

    private fun sampleSbsVoucher(
        eventId: UUID = UUID.randomUUID(),
        debitKrw: Long = 1_000_000L,
        memo: String = "매입 전표 처리",
        lineMemo: String = "원자재 매입",
    ): SbsVoucherInput = SbsVoucherInput(
        sourceEventId = eventId,
        revisionNo = 1,
        postingDate = LocalDate.of(2026, 11, 15),
        voucherType = "PURCHASE",
        headerMemo = memo,
        lines = listOf(
            SbsVoucherLine(
                lineNo = 1,
                accountCode = "50100",
                partnerCode = "V-100",
                debitKrw = debitKrw,
                creditKrw = 0L,
                lineMemo = lineMemo,
            ),
            SbsVoucherLine(
                lineNo = 2,
                accountCode = "25100",
                partnerCode = "V-100",
                debitKrw = 0L,
                creditKrw = debitKrw,
                lineMemo = lineMemo,
            ),
        ),
    )

    @Test
    fun test01Cg4B01ShadowScopeNonOverridableAllowlistExplicitModeAndSbsBundleBinding() {
        // 1. Mandatory DISABLED_VERIFIED branches cannot be omitted or overridden.
        val overrideErr = assertFailsWith<OnboardingError> {
            Firm1ShadowScopeConfig(
                allowedEntityId = entityA,
                disabledBranches = DisabledBranchId.entries.toSet() - DisabledBranchId.BT05_HR03_PAYROLL,
            )
        }
        assertEquals("ERR_BT05_MANDATORY_DISABLED_BRANCH_OVERRIDE_FORBIDDEN", overrideErr.code)

        val scope = Firm1ShadowScopeConfig(allowedEntityId = entityA)

        // 2. Non-P2P workflow code rejected.
        val wfErr = assertFailsWith<OnboardingError> {
            Bt05ShadowScopeGate.assertEntityAndWorkflowInScope(scope, listOf(entityA), "O2C_REVENUE_SHADOW")
        }
        assertEquals("ERR_BT05_WORKFLOW_NOT_IN_SHADOW_SCOPE", wfErr.code)

        // 3. P2P allowlist enforced AFTER classification (revenue 40100 has zero disabled-branch keywords yet is outside P2P!).
        val nonP2pLines = listOf(
            NormalizedJournalLine(
                sourceLineNo = 2,
                erpProfile = Sw00ErpProfile.DOUZONE,
                voucherNo = "V-REV-1",
                postingDate = LocalDate.of(2026, 11, 10),
                accountCode = "10800",
                accountName = "외상매출금",
                counterpartyCode = "C-01",
                debitKrw = 500_000L,
                creditKrw = 0L,
                memo = "제품 매출",
            ),
            NormalizedJournalLine(
                sourceLineNo = 3,
                erpProfile = Sw00ErpProfile.DOUZONE,
                voucherNo = "V-REV-1",
                postingDate = LocalDate.of(2026, 11, 10),
                accountCode = "40100",
                accountName = "상품매출",
                counterpartyCode = "C-01",
                debitKrw = 0L,
                creditKrw = 500_000L,
                memo = "제품 매출",
            ),
        )
        val allowlistErr = assertFailsWith<OnboardingError> {
            Bt05ShadowScopeGate.assertJournalLinesWithinShadowScope(scope, nonP2pLines)
        }
        assertEquals("ERR_BT05_NON_P2P_LEDGER_OUT_OF_SHADOW_SCOPE", allowlistErr.code)

        // 4. Sw00FreeScanService fails closed when shadowScope == null in default FIRM1_SHADOW_SCOPED mode,
        //    and rejects ambiguous NON_SHADOW_FREE_SCAN + non-null shadowScope.
        val missingScopeErr = assertFailsWith<OnboardingError> {
            Sw00FreeScanService(writerPool = writerPool)
        }
        assertEquals("ERR_BT05_SHADOW_SCOPE_REQUIRED", missingScopeErr.code)

        val ambigErr = assertFailsWith<OnboardingError> {
            Sw00FreeScanService(
                writerPool = writerPool,
                shadowScope = scope,
                executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
            )
        }
        assertEquals("ERR_BT05_AMBIGUOUS_SHADOW_MODE", ambigErr.code)

        // Even in explicit NON_SHADOW_FREE_SCAN mode, disabled branches stay unconditionally blocked!
        val nonShadowSvc = Sw00FreeScanService(
            writerPool = writerPool,
            shadowScope = null,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
        )
        val cleanCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요
            2026-11-10,V-1,50100,상품매입,V-100,100000,0,매입
            2026-11-10,V-1,25100,외상매입금,V-100,0,100000,매입
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("p2p.csv", cleanCsv), localSalt, entityA)
        assertEquals(
            "ERR_BT01_LANE5A_SIMULATION_ONLY",
            assertFailsWith<OnboardingError> {
                nonShadowSvc.executeAndPersistScan(art, actor = cfoActorA, requestLane5aLiveAutoPost = true)
            }.code,
        )
        assertEquals(
            "ERR_M4_STAFF_AI_DISABLED_PRE_CUTOVER",
            assertFailsWith<OnboardingError> {
                nonShadowSvc.executeAndPersistScan(art, actor = cfoActorA, requestStaffAi = true)
            }.code,
        )
        assertEquals(
            "ERR_BT03_DOUBLE_APPROVAL_DISABLED_IN_SHADOW",
            assertFailsWith<OnboardingError> {
                nonShadowSvc.executeAndPersistScan(art, actor = cfoActorA, requestDailyDoubleApproval = true)
            }.code,
        )

        // 5. SBS vouchersByTag cryptographically bound to manifest tags BEFORE shadow-scope & DB persistence!
        val realBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-CG4-BIND-01",
            entityId = entityA,
            businessDate = LocalDate.of(2026, 11, 15),
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(sampleSbsVoucher()),
            masterSnapshot = sampleSbsMaster(),
            nowUtc = fixedNow,
        )
        val tag = realBundle.manifest.vouchers.single().shortRefTag
        val swappedVoucher = realBundle.vouchersByTag.getValue(tag).copy(headerMemo = "위조된 적요 변경")
        val forgedBundle = realBundle.copy(vouchersByTag = mapOf(tag to swappedVoucher))

        val bindErr = assertFailsWith<OnboardingError> {
            SbsTransferProtocol.verifyBundleBinding(forgedBundle)
        }
        assertEquals("ERR_BATCH_TAMPER_DETECTED", bindErr.code)

        val sbsSvc = SbsErpTransferService(writerPool, writeGate = writeGate)
        val svcBindErr = assertFailsWith<OnboardingError> {
            sbsSvc.persistExportBundle(forgedBundle)
        }
        assertEquals("ERR_BATCH_TAMPER_DETECTED", svcBindErr.code)
    }

    @Test
    fun test02Cg4B02FailClosedBoardApproved398AcrossNormalizerXmlAndBt17() {
        // 1. Tabular CSV normalizer: missing, blank, N, NO, INVALID -> false; Y, TRUE -> true.
        val csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요,특수관계자,이사회승인
            2026-11-10,V-RP1,50100,상품매입,V-REL,20000000,0,특수관계 매입,Y,
            2026-11-10,V-RP1,25100,외상매입금,V-REL,0,20000000,특수관계 매입,Y,
            2026-11-11,V-RP2,50100,상품매입,V-REL,15000000,0,오타 승인표기,Y,MAYBE
            2026-11-11,V-RP2,25100,외상매입금,V-REL,0,15000000,오타 승인표기,Y,INVALID
            2026-11-12,V-RP3,50100,상품매입,V-REL,12000000,0,정식 이사회 승인,Y,Y
            2026-11-12,V-RP3,25100,외상매입금,V-REL,0,12000000,정식 이사회 승인,Y,TRUE
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("rp398.csv", csv), localSalt, entityA)
        val norm = Sw00ErpNormalizer.normalizeScrubbedArtifact(art)
        val byV = norm.lines.groupBy { it.voucherNo }
        assertTrue(byV.getValue("V-RP1").all { !it.boardApproved398 }, "Blank board_approved must fail closed to false")
        assertTrue(byV.getValue("V-RP2").all { !it.boardApproved398 }, "Malformed board_approved must fail closed to false")
        assertTrue(byV.getValue("V-RP3").all { it.boardApproved398 }, "Explicit Y/TRUE board_approved must be true")

        // Verify WF36_COMM_ACT_398_UNAPPROVED catches both blank (V-RP1) and malformed (V-RP2) while sparing approved (V-RP3)!
        val scan = Sw00FreeScanAnalyzer.analyze(
            artifact = art,
            asOfDate = LocalDate.of(2026, 12, 5),
            nowUtc = fixedNow,
        )
        val wf398Docs = scan.findings
            .filter { it.workflowCode == "WF36_COMM_ACT_398_UNAPPROVED" }
            .map { it.sourceDocId }
            .toSet()
        assertTrue("V-RP1" in wf398Docs && "V-RP2" in wf398Docs, "WF36 §398 must flag missing & malformed board approval: $wf398Docs")
        assertFalse("V-RP3" in wf398Docs, "WF36 §398 must not flag explicit Y/TRUE board approval")

        // 2. Hometax XML normalizer: omitted <BoardApproved398> defaults to false.
        val xml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <TaxInvoice>
                <IssueID>20261110-41000001-00000001</IssueID>
                <IssueDate>2026-11-10</IssueDate>
                <SupplyDate>2026-11-10</SupplyDate>
                <InvoicerParty><ID>214-86-12345</ID></InvoicerParty>
                <ChargeTotalAmount>1000000</ChargeTotalAmount>
                <TaxTotalAmount>100000</TaxTotalAmount>
                <DescriptionText>부품 공급</DescriptionText>
            </TaxInvoice>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val xmlArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("htx_398.xml", xml), localSalt, entityA)
        val xmlNorm = Sw00ErpNormalizer.normalizeScrubbedArtifact(xmlArt)
        assertTrue(xmlNorm.lines.all { !it.boardApproved398 }, "XML without explicit BoardApproved398=Y must fail closed to false")

        // 3. BT-17 applyFrozenMapper: missing/blank/malformed board_approved -> false; Y/TRUE -> true.
        val bt17Csv = """
            결표일;문서키;과목코드;과목명;상대처;차금액;대금액;비고란;특관여부;승인여부
            2026-11-10;B17-1;50100;상품매입;V-REL;5000000;0;매입;Y;
            2026-11-10;B17-1;25100;외상매입금;V-REL;0;5000000;매입;Y;NOPE
            2026-11-11;B17-2;50100;상품매입;V-REL;5000000;0;매입;Y;Y
            2026-11-11;B17-2;25100;외상매입금;V-REL;0;5000000;매입;Y;TRUE
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val bt17Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("bt17_398.csv", bt17Csv), localSalt, entityA)
        val bt17Svc = Bt17UnseenSchemaService(writerPool)
        val hyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(bt17Art)
        val bt17Res = bt17Svc.discoverFreezeAndMap(
            entityId = entityA,
            artifact = bt17Art,
            discoveryProvider = RecordedFixtureSchemaDiscoveryProvider(
                fixturesByHeaderFingerprint = mapOf(
                    hyg.headerFingerprintSha256 to Bt17SchemaDiscoveryProposal(
                        discoveredProfileId = ErpProfileId("BT17_CG4_B02_398"),
                        canonicalToColumnIndex = mapOf(
                            "date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3,
                            "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7,
                            "related_party" to 8, "board_approved" to 9,
                        ),
                        providerId = "test-fixture",
                    ),
                ),
            ),
        )
        val bt17ByV = bt17Res.ledger.lines.groupBy { it.voucherNo }
        assertTrue(bt17ByV.getValue("B17-1").all { !it.boardApproved398 })
        assertTrue(bt17ByV.getValue("B17-2").all { it.boardApproved398 })
    }

    @Test
    fun test03Cg4B04VerifierHeldAuthMacAndNoExportedPlaintextFingerprintKey() {
        val keyA = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val keyB = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요,담당자
            2026-11-10,V-1,50100,상품매입,V-100,100000,0,김철수 처리,김철수
            2026-11-10,V-1,25100,외상매입금,V-100,0,100000,정산,이영희
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val art = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("김철수_원장.csv", csv),
            localSalt = localSalt,
            entityId = entityA,
            verifierKey = keyA,
        )

        // 1. Plaintext leakFingerprintKey MUST NOT be exported on the transferable certificate!
        assertNull(art.certificate.leakFingerprintKey, "CG4-OB-B04: leakFingerprintKey must never be exported inside certificate")
        assertNotNull(art.certificate.verifierAuthMacSha256)
        assertTrue(art.certificate.verifierAuthMacSha256!!.startsWith("hmac-sha256:"))
        assertTrue(art.fileName.startsWith("sw00_") && art.fileName.endsWith(".csv"))
        assertEquals(art.fileName, art.certificate.sanitizedFileName)

        // 2. Valid verifierKey passes; wrong verifierKey fails closed!
        Sw00LocalPiiScrubber.assertAirLockZeroPii(art, verifierKey = keyA)
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(art, verifierKey = keyB)
            }.code,
        )

        // 3. Injecting exported plaintext leakFingerprintKey fails closed.
        val exportedKeyArt = art.copy(certificate = art.certificate.copy(leakFingerprintKey = "leaked-key"))
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(exportedKeyArt, verifierKey = keyA)
            }.code,
        )

        // 4. Forging a self-consistent certificateSha256 (e.g., changing discoveredProfileId) without verifierKey fails!
        val c = art.certificate
        val forgedCertSha = Sw00LocalPiiScrubber.computeCertificateSha256(
            certId = c.certId,
            entityId = c.entityId,
            scanId = c.scanId,
            inputFormat = c.inputFormat,
            erpProfile = c.erpProfile,
            inputSha256 = c.inputSha256,
            scrubbedOutputSha256 = c.scrubbedOutputSha256,
            redactionCountsByKind = c.redactionCountsByKind,
            totalRedactions = c.totalRedactions,
            residualLeakCount = c.residualLeakCount,
            pipaBasis = c.pipaBasis,
            issuedAtUtc = c.issuedAtUtc,
            discoveredProfileId = "FORGED_PROFILE",
            leakFingerprintsSealSha256 = c.leakFingerprintsSealSha256,
        )
        val forgedProfileArt = art.copy(
            certificate = c.copy(discoveredProfileId = "FORGED_PROFILE", certificateSha256 = forgedCertSha),
        )
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(forgedProfileArt, verifierKey = keyA)
            }.code,
        )
    }

    @Test
    fun test04Cg4B05ZeroPiiAirLockOoxmlCdataCommentsOddHeaderFilenameBankStmtAndSbsPhone() {
        val mail = "ceo" + "\u0040" + "hanbit.co.kr"
        // 1. Adversarial OOXML .xlsx packing external .rels hyperlink, xl/media/idcard.png, xl/embeddings/secret.bin,
        //    <headerFooter><oddHeader>, XML comments, PIs, CDATA, comment-split phone, PII in header row, AND PII in fileName!
        val sheetXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!-- 850101-1234566 -->
            <?leak-pi 010-4444-5555?>
            <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
              <sheetData>
                <row r="1">
                  <c r="A1" t="inlineStr"><is><t>전표일자</t></is></c>
                  <c r="B1" t="inlineStr"><is><t>전표번호</t></is></c>
                  <c r="C1" t="inlineStr"><is><t>계정코드</t></is></c>
                  <c r="D1" t="inlineStr"><is><t>계정과목</t></is></c>
                  <c r="E1" t="inlineStr"><is><t>거래처코드</t></is></c>
                  <c r="F1" t="inlineStr"><is><t>차변</t></is></c>
                  <c r="G1" t="inlineStr"><is><t>대변</t></is></c>
                  <c r="H1" t="inlineStr"><is><t>적요_010-9999-1111</t></is></c>
                </row>
                <row r="2">
                  <c r="A2" t="inlineStr"><is><t>2026-11-10</t></is></c>
                  <c r="B2" t="inlineStr"><is><t>V-1</t></is></c>
                  <c r="C2" t="inlineStr"><is><t>50100</t></is></c>
                  <c r="D2" t="inlineStr"><is><t>상품매입</t></is></c>
                  <c r="E2" t="inlineStr"><is><t>V-100</t></is></c>
                  <c r="F2"><v>500000</v></c>
                  <c r="G2"><v>0</v></c>
                  <c r="H2" t="inlineStr"><is><t><![CDATA[담당자 남궁 민수 110-123456789]]></t></is></c>
                </row>
                <row r="3">
                  <c r="A3" t="inlineStr"><is><t>2026-11-10</t></is></c>
                  <c r="B3" t="inlineStr"><is><t>V-1</t></is></c>
                  <c r="C3" t="inlineStr"><is><t>25100</t></is></c>
                  <c r="D3" t="inlineStr"><is><t>외상매입금</t></is></c>
                  <c r="E3" t="inlineStr"><is><t>V-100</t></is></c>
                  <c r="F3"><v>0</v></c>
                  <c r="G3"><v>500000</v></c>
                  <c r="H3" t="inlineStr"><is><t>연락 010-<!--split-->7777-8888 김철 수 110123 456789</t></is></c>
                </row>
              </sheetData>
              <headerFooter>
                <oddHeader>대표자 홍길동 010-2222-3333 $mail</oddHeader>
                <oddFooter>기밀 출력</oddFooter>
              </headerFooter>
            </worksheet>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val evilRels = """
            <?xml version="1.0" encoding="UTF-8"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="mailto:$mail" TargetMode="External"/>
              <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/idcard.png"/>
            </Relationships>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val evilXlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Ledger" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to sheetXml,
                "xl/worksheets/_rels/sheet1.xml.rels" to evilRels,
                "xl/media/idcard.png" to byteArrayOf(0x01, 0x02, 0x03, 0x04),
                "xl/embeddings/secret.bin" to "홍길동 850101-1234566".toByteArray(StandardCharsets.UTF_8),
            ),
        )

        val scrubbedXlsx = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("홍길동_850101-1234566_원장.xlsx", evilXlsx),
            localSalt,
            entityA,
        )
        Sw00LocalPiiScrubber.assertAirLockZeroPii(scrubbedXlsx)
        assertFalse(scrubbedXlsx.fileName.contains("홍길동"))
        assertFalse(scrubbedXlsx.fileName.contains("850101"))

        val outEntries = linkedMapOf<String, ByteArray>()
        ZipInputStream(scrubbedXlsx.scrubbedBytes.inputStream()).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                outEntries[e.name.lowercase()] = zis.readBytes()
                zis.closeEntry()
            }
        }
        assertFalse("xl/media/idcard.png" in outEntries, "Non-allowlisted media part must be stripped")
        assertFalse("xl/embeddings/secret.bin" in outEntries, "Non-allowlisted embedded part must be stripped")
        val allText = outEntries.values.joinToString("\n") { String(it, StandardCharsets.UTF_8) }
        for (secret in listOf("850101", "010-4444-5555", "010-9999-1111", "010-2222-3333", "7777-8888", "홍길동", "남궁 민수", "김철 수", "123456789", "456789", mail, "mailto:")) {
            assertFalse(allText.contains(secret), "Scrubbed XLSX must not contain raw PII/external target '$secret'")
        }

        // 2. XML with EUC-KR declaration + CDATA + comment-split PII -> UTF-8 declaration & 0 raw PII.
        val cp949XmlStr = """
            <?xml version="1.0" encoding="EUC-KR"?>
            <TaxInvoice>
              <IssueID>20261110-41000001-00000002</IssueID>
              <IssueDate>2026-11-10</IssueDate>
              <SupplyDate>2026-11-10</SupplyDate>
              <InvoicerParty><ID>214-86-12345</ID></InvoicerParty>
              <ChargeTotalAmount>100000</ChargeTotalAmount>
              <TaxTotalAmount>10000</TaxTotalAmount>
              <DescriptionText><![CDATA[담당자 김철수 010-]]><!--x--><![CDATA[5555-6666]]></DescriptionText>
            </TaxInvoice>
        """.trimIndent()
        val cp949XmlArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("htx_cp949.xml", cp949XmlStr.toByteArray(Sw00LocalPiiScrubber.CP949)),
            localSalt,
            entityA,
        )
        Sw00LocalPiiScrubber.assertAirLockZeroPii(cp949XmlArt)
        val outXml = String(cp949XmlArt.scrubbedBytes, StandardCharsets.UTF_8)
        assertTrue(outXml.contains("""encoding="UTF-8""""), "CP949 XML declaration must be normalized to UTF-8")
        assertFalse(outXml.contains("김철수") || outXml.contains("5555-6666"))

        // 3. Compact unhyphenated 13-digit RRN (valid mod-11 check digit: 8501011234566) harvested into harvestedRrnCompact
        //    so second occurrence even inside a serial column is ALSO scrubbed!
        val rrnCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요
            2026-11-10,V-1,50100,상품매입,V-100,100000,0,주민번호 8501011234566 확인
            2026-11-10,8501011234566,25100,외상매입금,V-100,0,100000,동일번호 재등장
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val rrnArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("rrn_compact.csv", rrnCsv), localSalt, entityA)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(rrnArt)
        assertFalse(String(rrnArt.scrubbedBytes, StandardCharsets.UTF_8).contains("8501011234566"))

        // 4. Structured Sw00BankStatementRow air-lock rejects raw PII in memo/counterpartyCode/bankTxRef (`CG4-OB-B05(e)`).
        val nonShadowSvc = Sw00FreeScanService(
            writerPool = writerPool,
            shadowScope = null,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
        )
        val cleanCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요
            2026-11-10,V-1,50100,상품매입,V-100,100000,0,매입
            2026-11-10,V-1,25100,외상매입금,V-100,0,100000,매입
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val cleanArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("clean.csv", cleanCsv), localSalt, entityA)
        val bankPiiErr = assertFailsWith<OnboardingError> {
            nonShadowSvc.executeAndPersistScan(
                artifact = cleanArt,
                actor = cfoActorA,
                bankStatements = listOf(
                    Sw00BankStatementRow(
                        bankTxRef = "BTX-01",
                        txDate = LocalDate.of(2026, 11, 10),
                        counterpartyCode = "V-100",
                        depositKrw = 100_000L,
                        withdrawalKrw = 0L,
                        memo = "홍길동 010-1234-5678 송금",
                    ),
                ),
            )
        }
        assertEquals("ERR_SW00_UNREDACTED_PII_LEAK", bankPiiErr.code)

        // 5. SbsSecurityFirewall catches parenthesized `(010)` / `+82 (010)` / dot phone numbers (`CG4-OB-B05(f)`).
        for (badPhone in listOf("문의 (010) 1234-5678", "연락 +82 (010) 9999-8888", "전화 010.2222.3333")) {
            val fwErr = assertFailsWith<OnboardingError> {
                SbsTransferProtocol.exportDailyBatch(
                    batchId = "SBS-PHONE-TEST",
                    entityId = entityA,
                    businessDate = LocalDate.of(2026, 11, 15),
                    erpProfile = SbsErpProfile.DOUZONE,
                    encoding = SbsFileEncoding.UTF8_BOM,
                    vouchers = listOf(sampleSbsVoucher(memo = badPhone)),
                    masterSnapshot = sampleSbsMaster(),
                    nowUtc = fixedNow,
                )
            }
            assertEquals("ERR_RAW_PII_IN_VOUCHER_MEMO", fwErr.code, "SBS firewall must block '$badPhone'")
        }

        // 6. RFC-4180 Minor #2: escaped quote `""` at EOF preserved; trailing garbage after closing quote rejected.
        val eofQuoteCsv = "전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요\n2026-11-10,V-1,50100,상품매입,V-100,1000,0,\"매입 \"\"끝\"\"\"\n2026-11-10,V-1,25100,외상매입금,V-100,0,1000,\"\"\"\""
        val eofArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("eof_quote.csv", eofQuoteCsv.toByteArray()), localSalt, entityA)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(eofArt)
        val eofNorm = Sw00ErpNormalizer.normalizeScrubbedArtifact(eofArt)
        assertEquals("매입 \"끝\"", eofNorm.lines[0].memo)
        assertEquals("\"", eofNorm.lines[1].memo)

        val badTrailingCsv = "전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요\n2026-11-10,V-1,50100,상품매입,V-100,1000,0,\"abc\"trailing\n"
        assertEquals(
            "ERR_SW00_MALFORMED_CSV_TRAILING_CHARS",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("bad_trailing.csv", badTrailingCsv.toByteArray()), localSalt, entityA)
            }.code,
        )

        // 7. Room-1 air-lock enforces 50 MB raw-byte cap BEFORE decode/parse (`CG4 Major #6`).
        val oversized = cleanArt.copy(scrubbedBytes = ByteArray(Sw00IntakeFirewall.MAX_INPUT_BYTES.toInt() + 1))
        assertEquals(
            "ERR_SW00_INPUT_SIZE_EXCEEDED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(oversized)
            }.code,
        )
    }

    @Test
    fun test05Cg4B06RedAndAbstainSuppressAllWorkingCapitalCashAndTier1To3FindingAmountsInMemoryAndDb() {
        // RED ledger: large trial-balance drift + unjoinable rows + real cash/AR/AP/Tier1(card)/Tier2(AR overdue)/Tier3(missing evidence).
        val redCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요,증빙구분,만기일자,카드결제시각,가맹점업종
            2026-11-01,V-R1,10300,보통예금,B-01,50000000,0,입금,BANK,,,
            2026-11-01,V-R1,10800,외상매출금,C-01,30000000,0,연체 매출채권,TAX_INVOICE,2026-08-01,,
            2026-11-01,V-R2,81100,접대비,,1200000,0,주말 골프 접대,법인카드,,23:45,골프장
            2026-11-01,V-R3,81300,소모품비,,900000,0,증빙미비 지출,NONE,,,
            2026-11-01,V-R4,25100,외상매입금,,0,10000000,월합계 일괄기표,NONE,,,
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val redArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("red_books.csv", redCsv), localSalt, entityA)
        val nonShadowSvc = Sw00FreeScanService(
            writerPool = writerPool,
            shadowScope = null,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
        )
        val redResult = nonShadowSvc.executeAndPersistScan(
            artifact = redArt,
            actor = cfoActorA,
            asOfDate = LocalDate.of(2026, 12, 5),
            nowUtc = fixedNow,
        )

        assertEquals(BouncerTier.RED, redResult.bouncer.tier)
        // Every monetary headline & bridge subtotal must be zeroed on RED!
        assertEquals(0L, redResult.financialBridge.revenueKrw)
        assertEquals(0L, redResult.financialBridge.cogsKrw)
        assertEquals(0L, redResult.financialBridge.sgaKrw)
        assertEquals(0L, redResult.financialBridge.ebitKrw)
        assertEquals(0L, redResult.financialBridge.arNetKrw)
        assertEquals(0L, redResult.financialBridge.inventoryNetKrw)
        assertEquals(0L, redResult.financialBridge.apNetKrw)
        assertEquals(0L, redResult.financialBridge.cashNetKrw)
        assertEquals(0L, redResult.financialBridge.workingCapitalNetKrw)
        assertEquals(0L, redResult.tier1SettledHardWonKrw)
        assertEquals(0L, redResult.tier2WorkingCapitalKrw)
        assertEquals(0L, redResult.tier3ControlExposureKrw)
        assertTrue(redResult.tier4StatementBridgeKrw > 0L, "Tier 4 recon drift must remain visible on RED")

        // Every Tier 1-3 finding row must have amountKrw == 0L AND zero monetary keys in detail!
        val tier1To3 = redResult.findings.filter { it.reportingTier != ReportingTier.TIER4_STATEMENT_BRIDGE }
        assertTrue(tier1To3.isNotEmpty(), "Diagnostic finding count stays visible on RED with suppressed amounts")
        for (f in tier1To3) {
            assertEquals(0L, f.amountKrw, "CG4-OB-B06: Tier 1-3 finding ${f.workflowCode} must have amountKrw=0 on RED")
            assertFalse(f.detail.keys.any { it.contains("krw", ignoreCase = true) || it.contains("amount", ignoreCase = true) })
        }

        // Verify persisted PostgreSQL rows match!
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            conn.prepareStatement(
                "SELECT bouncer_tier, ebit_krw, working_capital_net_krw, tier1_settled_hard_won_krw, tier2_working_capital_krw, tier3_control_exposure_krw FROM onboarding.sw00_scan_run WHERE scan_id = ?",
            ).use { ps ->
                ps.setObject(1, redResult.scanId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("RED", rs.getString("bouncer_tier"))
                    assertEquals(0L, rs.getLong("ebit_krw"))
                    assertEquals(0L, rs.getLong("working_capital_net_krw"))
                    assertEquals(0L, rs.getLong("tier1_settled_hard_won_krw"))
                    assertEquals(0L, rs.getLong("tier2_working_capital_krw"))
                    assertEquals(0L, rs.getLong("tier3_control_exposure_krw"))
                }
            }
            conn.prepareStatement(
                """
                SELECT COUNT(*) FROM onboarding.sw00_diagnostic_finding
                WHERE scan_id = ?
                  AND reporting_tier IN ('TIER1_SETTLED_HARD_WON','TIER2_WORKING_CAPITAL_SPEED','TIER3_STATUTORY_CONTROL_FLOOR')
                  AND amount_krw <> 0
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, redResult.scanId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(0, rs.getInt(1), "Zero persisted Tier 1-3 findings may carry nonzero amount_krw on RED")
                }
            }
            conn.rollback()
        }

        // Direct PostgreSQL 18.7 V005 DB-level enforcement tests (bypassing Kotlin):
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)

            // (a) V005 trg_sw00_finding_zero_on_red blocks inserting nonzero Tier 1-3 finding onto a RED scan (SQLSTATE 23514).
            val sp1 = conn.setSavepoint("sp_red_finding")
            val trigErr = assertFailsWith<PSQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sw00_diagnostic_finding
                        (finding_id, scan_id, entity_id, workflow_row_no, workflow_code, reporting_tier,
                         source_doc_id, amount_krw, is_misconduct_or_statutory, collapsed_by_brake_b, detail_json, created_at_utc)
                    VALUES (?, ?, ?, 32, 'WF32_TEST', 'TIER1_SETTLED_HARD_WON', 'DOC-1', 50000, true, false, '{}'::jsonb, now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setObject(2, redResult.scanId)
                    ps.setString(3, entityA.value)
                    ps.executeUpdate()
                }
            }
            assertEquals("23514", trigErr.sqlState)
            conn.rollback(sp1)

            // (b) V005 chk_sw00_red_zeroes_working_capital blocks inserting RED scan with working_capital_net_krw <> 0 (SQLSTATE 23514).
            val sp2 = conn.setSavepoint("sp_red_wc")
            val dummyScanId = UUID.randomUUID()
            val dummyCertId = UUID.randomUUID()
            conn.prepareStatement(
                """
                INSERT INTO onboarding.sw00_zero_pii_certificate
                    (cert_id, entity_id, scan_id, input_format, erp_profile, input_sha256, scrubbed_output_sha256,
                     redaction_counts_json, total_redactions, residual_leak_count, pipa_basis, certificate_sha256, created_at_utc)
                VALUES (?, ?, ?, 'CSV', 'DOUZONE', 'sha256:a', 'sha256:b', '{}'::jsonb, 0, 0, 'PIPA_58_2_LOCAL_ZERO_PII', 'sha256:c', now())
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, dummyCertId)
                ps.setString(2, entityA.value)
                ps.setObject(3, dummyScanId)
                ps.executeUpdate()
            }
            val wcErr = assertFailsWith<PSQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sw00_scan_run
                        (scan_id, entity_id, erp_profile, zero_pii_cert_id, audience_roles,
                         bouncer_tier, abstained_for_lumped_books, joinable_rate_bps,
                         lumped_summary_rate_bps, unexplained_residual_rate_bps,
                         total_voucher_count, total_line_count, total_debit_krw, total_credit_krw,
                         trial_balance_drift_krw, tier1_settled_hard_won_krw, tier2_working_capital_krw,
                         tier3_control_exposure_krw, tier4_statement_bridge_krw, ebit_krw,
                         working_capital_net_krw, workflows_executed_count, scorecard_sha256, created_at_utc)
                    VALUES (?, ?, 'DOUZONE', ?, ARRAY['CFO']::TEXT[],
                            'RED', false, 2000, 0, 8000,
                            1, 1, 100, 0,
                            100, 0, 0,
                            0, 100, 0,
                            999999, 12, 'sha256:r', now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, dummyScanId)
                    ps.setString(2, entityA.value)
                    ps.setObject(3, dummyCertId)
                    ps.executeUpdate()
                }
            }
            assertEquals("23514", wcErr.sqlState)
            conn.rollback(sp2)

            // (c) V005 fk_sw00_scan_cert_same_scan (CG4 Major #4) blocks binding scan_run to ANOTHER scan's certificate (SQLSTATE 23503).
            val sp3 = conn.setSavepoint("sp_wrong_cert")
            val fkErr = assertFailsWith<PSQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sw00_scan_run
                        (scan_id, entity_id, erp_profile, zero_pii_cert_id, audience_roles,
                         bouncer_tier, abstained_for_lumped_books, joinable_rate_bps,
                         lumped_summary_rate_bps, unexplained_residual_rate_bps,
                         total_voucher_count, total_line_count, total_debit_krw, total_credit_krw,
                         trial_balance_drift_krw, tier1_settled_hard_won_krw, tier2_working_capital_krw,
                         tier3_control_exposure_krw, tier4_statement_bridge_krw, ebit_krw,
                         working_capital_net_krw, workflows_executed_count, scorecard_sha256, created_at_utc)
                    VALUES (?, ?, 'DOUZONE', ?, ARRAY['CFO']::TEXT[],
                            'GREEN', false, 10000, 0, 0,
                            1, 2, 100, 100,
                            0, 0, 0,
                            0, 0, 0,
                            0, 12, 'sha256:r2', now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()) // DIFFERENT scan_id from redResult.zeroPiiCertificate.scanId!
                    ps.setString(2, entityA.value)
                    ps.setObject(3, redResult.zeroPiiCertificate.certId)
                    ps.executeUpdate()
                }
            }
            assertEquals("23503", fkErr.sqlState)
            conn.rollback(sp3)
            conn.rollback()
        }
    }

    @Test
    fun test06Cg4B07SbsReconcileRequiresPersistedBatchExactManifestShaAndExactOutboxBinding() {
        val sbsSvc = SbsErpTransferService(writerPool, writeGate = writeGate)
        val master = sampleSbsMaster()
        val bizDate = LocalDate.of(2026, 11, 15)

        // 1. Unpersisted batch MUST fail with ERR_SBS_BATCH_NOT_PERSISTED.
        val unpersisted = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-CG4-UNPERSISTED",
            entityId = entityA,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(sampleSbsVoucher()),
            masterSnapshot = master,
            nowUtc = fixedNow,
        )
        val tagUnp = unpersisted.manifest.vouchers.single().shortRefTag
        val cleanLogUnp = listOf(
            ErpPostingLogRow("ERP-UNP-1", bizDate, ErpVoucherStatus.POSTED, 1_000_000L, 1_000_000L, 2, tagUnp, tagUnp),
        )
        assertEquals(
            "ERR_SBS_BATCH_NOT_PERSISTED",
            assertFailsWith<OnboardingError> {
                sbsSvc.reconcileAndStampWatermark(unpersisted.manifest, cleanLogUnp, nowUtc = fixedNow)
            }.code,
        )

        // 2. Persisted batch WITHOUT outbox_id (outbox_id IS NULL):
        //    (a) Forged manifestSha256 mismatch -> ERR_BATCH_TAMPER_DETECTED.
        //    (b) Passing an unrelated live outboxClaim -> ERR_OUTBOX_LEASE_FENCE_LOST & unrelated outbox NOT finalized!
        val unboundBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-CG4-UNBOUND",
            entityId = entityA,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(sampleSbsVoucher()),
            masterSnapshot = master,
            nowUtc = fixedNow,
        )
        sbsSvc.persistExportBundle(unboundBundle, outboxId = null)

        val forgedSameBatchId = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-CG4-UNBOUND",
            entityId = entityA,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(sampleSbsVoucher(debitKrw = 2_000_000L)),
            masterSnapshot = master,
            nowUtc = fixedNow,
        )
        val tagUnb = unboundBundle.manifest.vouchers.single().shortRefTag
        val tagForged = forgedSameBatchId.manifest.vouchers.single().shortRefTag
        assertEquals(
            "ERR_BATCH_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                sbsSvc.reconcileAndStampWatermark(
                    originalManifest = forgedSameBatchId.manifest,
                    erpPostingLog = listOf(
                        ErpPostingLogRow("ERP-F1", bizDate, ErpVoucherStatus.POSTED, 2_000_000L, 2_000_000L, 2, tagForged, tagForged),
                    ),
                    nowUtc = fixedNow,
                )
            }.code,
        )

        // Enqueue and claim an UNRELATED outbox lease for entityA
        val unrelatedBase = "SBS-CG4-UNREL-${UUID.randomUUID().toString().take(8)}"
        val unrelatedSubmit = writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = cfoActorA,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.cg4_unrelated",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf(
                    "batch_id" to unrelatedBase,
                    "manifest_sha256" to "u1",
                ),
                queueOutboxExportKey = "$unrelatedBase-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        val unrelatedClaim = assertNotNull(writeGate.outboxClaim(entityA, "w-cg4"))
        assertEquals(unrelatedSubmit.outboxId, unrelatedClaim.outboxId)
        val cleanLogUnb = listOf(
            ErpPostingLogRow("ERP-UNB-1", bizDate, ErpVoucherStatus.POSTED, 1_000_000L, 1_000_000L, 2, tagUnb, tagUnb),
        )
        val tbUnb = unboundBundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) }
        assertEquals(
            "ERR_OUTBOX_LEASE_FENCE_LOST",
            assertFailsWith<OnboardingError> {
                sbsSvc.reconcileAndStampWatermark(
                    originalManifest = unboundBundle.manifest,
                    erpPostingLog = cleanLogUnb,
                    erpTrialBalance = tbUnb,
                    outboxClaim = unrelatedClaim,
                    nowUtc = fixedNow,
                )
            }.code,
        )
        // Confirm unrelated outbox is STILL 'DISPATCHING' (never hijacked!)
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.prepareStatement("SELECT status FROM public.outbound_dispatch_outbox WHERE outbox_id = ?").use { ps ->
                ps.setObject(1, unrelatedClaim.outboxId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("DISPATCHING", rs.getString("status"))
                }
            }
        }

        // 3. V005 DB-level tenant binding & 1:1 unique index on sbs_export_batch.outbox_id (`CG4-OB-B11` / `CG4-OB-B07`).
        val entityBSubmit = writeGate.submit(
            SubmitBundle(
                entityId = entityB,
                actor = cfoActorB,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.cg4_entb",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf("batch_id" to "B"),
                queueOutboxExportKey = "SBS-CG4-ENTB-${UUID.randomUUID()}",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        val entityBOutboxId = assertNotNull(entityBSubmit.outboxId)
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            val spCross = conn.setSavepoint("sp_cross_outbox")
            val crossErr = assertFailsWith<PSQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sbs_export_batch
                        (batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                         voucher_count, line_count, total_debit_krw, total_credit_krw,
                         payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc)
                    VALUES ('SBS-CG4-XT', ?, DATE '2026-11-15', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                            1, 2, 1000000, 1000000, 'sha256:px', 'sha256:x', '{}'::jsonb, ?, now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityA.value)
                    ps.setObject(2, entityBOutboxId)
                    ps.executeUpdate()
                }
            }
            assertEquals("23503", crossErr.sqlState, "V005 trigger must block cross-tenant outbox_id binding")
            conn.rollback(spCross)

            // Bind unrelatedClaim.outboxId (entityA, export_batch_key='$unrelatedBase-KEY') once with batch_id='$unrelatedBase' -> succeeds;
            // second batch with batch_id='$unrelatedBase-KEY' (also canonically matching export_batch_key) -> SQLSTATE 23505 (B-tree 1:1 unique index)!
            conn.prepareStatement(
                """
                INSERT INTO onboarding.sbs_export_batch
                    (batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                     voucher_count, line_count, total_debit_krw, total_credit_krw,
                     payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc)
                VALUES (?, ?, DATE '2026-11-15', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                        1, 2, 1000000, 1000000, 'sha256:pu1', 'sha256:u1', '{}'::jsonb, ?, now())
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, unrelatedBase)
                ps.setString(2, entityA.value)
                ps.setObject(3, unrelatedClaim.outboxId)
                ps.executeUpdate()
            }
            val spDup = conn.setSavepoint("sp_dup_outbox")
            val dupErr = assertFailsWith<PSQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sbs_export_batch
                        (batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                         voucher_count, line_count, total_debit_krw, total_credit_krw,
                         payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc)
                    VALUES (?, ?, DATE '2026-11-15', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                            1, 2, 1000000, 1000000, 'sha256:pu2', 'sha256:u1', '{}'::jsonb, ?, now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, "$unrelatedBase-KEY")
                    ps.setString(2, entityA.value)
                    ps.setObject(3, unrelatedClaim.outboxId)
                    ps.executeUpdate()
                }
            }
            assertEquals("23505", dupErr.sqlState, "V005 B-tree unique index must enforce 1:1 outbox binding")
            conn.rollback(spDup)
            conn.rollback()
        }

        // 4. CG4 Major #11: Exported ERP file writes 20-byte CP949-safe truncated memos preserving [F...] tag!
        val longMemoBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-CG4-CP949-20B",
            entityId = entityA,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.CP949_STRICT,
            vouchers = listOf(sampleSbsVoucher(lineMemo = "초장문한글적요가이십바이트를훨씬초과하는테스트문구")),
            masterSnapshot = master,
            nowUtc = fixedNow,
        )
        val csvText = String(longMemoBundle.files.single().bytes, Sw00LocalPiiScrubber.CP949)
        val dataLines = csvText.lines().drop(1).filter { it.isNotBlank() }
        val tag20 = longMemoBundle.manifest.vouchers.single().shortRefTag
        for (dl in dataLines) {
            val cols = dl.split(",")
            val memoCol = cols.last().removeSurrounding("\"")
            assertTrue(memoCol.contains(tag20), "Exported memo must preserve shortRefTag '$tag20': '$memoCol'")
            assertTrue(memoCol.toByteArray(Sw00LocalPiiScrubber.CP949).size <= 20, "CG4 Major #11: exported CP949 memo must be <= 20 bytes: '$memoCol'")
            assertFalse(memoCol.contains('\uFFFD'), "Must never split multibyte CP949 Hangul")
        }

        // 5. CG4 Major #12: Repeated identical erpVoucherNo deduplicates cleanly; conflicting same-erpVoucherNo flags mismatch;
        //    generateContraReversalBatch rejects non-distinct/blank excessErpVoucherNos.
        val dupIdenticalLog = listOf(
            ErpPostingLogRow("ERP-SAME-1", bizDate, ErpVoucherStatus.POSTED, 1_000_000L, 1_000_000L, 2, tagUnb, tagUnb),
            ErpPostingLogRow("ERP-SAME-1", bizDate, ErpVoucherStatus.POSTED, 1_000_000L, 1_000_000L, 2, tagUnb, tagUnb),
        )
        val dedupReport = SbsTransferProtocol.reconcilePostingLog(
            originalManifest = unboundBundle.manifest,
            erpPostingLog = dupIdenticalLog,
            erpTrialBalance = tbUnb,
            nowUtc = fixedNow,
        )
        assertEquals(SbsReconcileStatus.RECONCILED_CLEAN, dedupReport.status)
        assertTrue(dedupReport.unresolvedDuplicateTags.isEmpty())

        val conflictingSameErpNo = listOf(
            ErpPostingLogRow("ERP-SAME-1", bizDate, ErpVoucherStatus.POSTED, 1_000_000L, 1_000_000L, 2, tagUnb, tagUnb),
            ErpPostingLogRow("ERP-SAME-1", bizDate, ErpVoucherStatus.POSTED, 1_500_000L, 1_500_000L, 2, tagUnb, tagUnb),
        )
        val conflictReport = SbsTransferProtocol.reconcilePostingLog(unboundBundle.manifest, conflictingSameErpNo, nowUtc = fixedNow)
        assertNotEquals(SbsReconcileStatus.RECONCILED_CLEAN, conflictReport.status)
        assertTrue(conflictReport.fieldMismatches.any { it.reason == "CONFLICTING_DUPLICATE_ERP_VOUCHER_NO" })

        assertEquals(
            "ERR_SBS_INVALID_DUPLICATE_DETAIL",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.generateContraReversalBatch(
                    reversalBatchId = "SBS-REV-BAD",
                    originalBundle = unboundBundle,
                    duplicateDetails = listOf(
                        SbsDuplicateDetail(
                            shortRefTag = tagUnb,
                            postedCount = 3,
                            excessCount = 2,
                            resolvedReversalCount = 0,
                            unresolvedExcessCount = 2,
                            excessErpVoucherNos = listOf("ERP-1", "ERP-1"), // NOT distinct!
                            excessOverpostKrw = 2_000_000L,
                        ),
                    ),
                    masterSnapshot = master,
                    nowUtc = fixedNow,
                )
            }.code,
        )
    }

    @Test
    fun test07Cg4B08B09B10AndMnPr2701PlantFirewallOpenPeriodOverflowOpcUaAndReplay() {
        // 1. MN-PR27-01: Interleaved full-width & Hangul-filler percent-encoded path traversal payloads caught!
        val minimalPlantCsv = "work_order_no,occurred_on,item_id,lot_id,qty_minor,material_cost_krw\nWO-1,2026-11-10,I1,L1,10,1000".toByteArray()
        for (evilUri in listOf("csv://drop/%ef%bc%852e%ef%bc%852e/etc/passwd", "csv://drop/%%e3%85%a42e%%e3%85%a42e/secret")) {
            val travErr = assertFailsWith<OnboardingError> {
                PlantExH04WriteControlFirewall.enforceReadOnlyEnvelope(
                    PlantIngestRequest(
                        entityId = entityA,
                        batchId = "PLT-MN27",
                        inputFormat = PlantInputFormat.CSV,
                        transportVerb = "READ_ONLY_FILE",
                        sourceUri = evilUri,
                        payloadBytes = minimalPlantCsv,
                        ingestedAtUtc = fixedNow,
                    ),
                )
            }
            assertEquals("ERR_PLANT_UNSAFE_SOURCE_URI", travErr.code, "MN-PR27-01 must block '$evilUri'")
        }

        // 2. CG4-OB-B08: DELETE / WRITEBACK / POST / PUT / PATCH in bare write verb scan + original-case CSV headers!
        for (verb in listOf("DELETE", "WRITEBACK", "POST", "PUT", "PATCH")) {
            val vErr = assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(
                    PlantIngestRequest(
                        entityId = entityA,
                        batchId = "PLT-B08-$verb",
                        inputFormat = PlantInputFormat.REST_JSON,
                        transportVerb = "GET",
                        sourceUri = "https://mes.local/api/lots",
                        payloadBytes = """{"records":[{"work_order_no":"WO-1","occurred_on":"2026-11-10","item_id":"I1","lot_id":"L1","qty_minor":10,"material_cost_krw":100,"note":"$verb target"}]}""".toByteArray(),
                        ingestedAtUtc = fixedNow,
                    ),
                )
            }
            assertEquals("ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN", vErr.code, "CG4-OB-B08 must reject bare verb '$verb'")
        }
        val upperCsvHeader = """
            work_order_no,occurred_on,item_id,lot_id,qty_minor,material_cost_krw,DELETE_TARGET
            WO-1,2026-11-10,I1,L1,10,1000,ok
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(
                    PlantIngestRequest(
                        entityId = entityA,
                        batchId = "PLT-B08-HDR",
                        inputFormat = PlantInputFormat.CSV,
                        transportVerb = "READ_ONLY_FILE",
                        sourceUri = "csv://drop/plant.csv",
                        payloadBytes = upperCsvHeader,
                        ingestedAtUtc = fixedNow,
                    ),
                )
            }.code,
        )

        // 3. CG4-OB-B09: Default PlantIngestService fails closed when entity has NO OPEN row in public.period!
        val defaultPlantSvc = PlantIngestService(writerPool, writeGate = writeGate)
        val validCsv = """
            work_order_no,plant_code,line_code,occurred_on,attributed_period,item_id,lot_id,movement_kind,qty_minor,unit_code,unit_scale,material_cost_krw,labor_cost_krw,overhead_cost_krw
            WO-1,P1,L1,2026-11-10,2026-11,ITEM-1,LOT-1,FINISHED_GOODS_RECEIPT,100,EA,0,500000,100000,50000
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val noPeriodErr = assertFailsWith<OnboardingError> {
            defaultPlantSvc.ingestReadOnlyBatch(
                PlantIngestRequest(
                    entityId = entityNoPeriod,
                    batchId = "PLT-NOPERIOD-1",
                    inputFormat = PlantInputFormat.CSV,
                    transportVerb = "READ_ONLY_FILE",
                    sourceUri = "csv://drop/plant.csv",
                    payloadBytes = validCsv,
                    ingestedAtUtc = fixedNow,
                ),
            )
        }
        assertEquals("ERR_WR01_PERIOD_NOT_OPEN", noPeriodErr.code)

        // 4. CG4 Major #13(a): Initial ingest + idempotent replay returns EXACT same persisted staging_id UUIDs,
        //    and rejects same batchId with different inputFormat (`ERR_PLANT_BATCH_CONFLICT`).
        val initial = defaultPlantSvc.ingestReadOnlyBatch(
            PlantIngestRequest(entityA, "PLT-REPLAY-1", PlantInputFormat.CSV, "READ_ONLY_FILE", "csv://drop/plant.csv", validCsv, ingestedAtUtc = fixedNow),
        )
        assertEquals(PlantIngestStatus.STAGED, initial.status)
        val replay = defaultPlantSvc.ingestReadOnlyBatch(
            PlantIngestRequest(entityA, "PLT-REPLAY-1", PlantInputFormat.CSV, "READ_ONLY_FILE", "csv://drop/plant.csv", validCsv, ingestedAtUtc = fixedNow),
        )
        assertEquals(PlantIngestStatus.IDEMPOTENT_REPLAY, replay.status)
        assertEquals(initial.rows.map { it.stagingId }, replay.rows.map { it.stagingId }, "Replay must return persisted staging_id UUIDs")

        assertEquals(
            "ERR_PLANT_BATCH_CONFLICT",
            assertFailsWith<OnboardingError> {
                defaultPlantSvc.ingestReadOnlyBatch(
                    PlantIngestRequest(entityA, "PLT-REPLAY-1", PlantInputFormat.SFTP_BATCH, "SFTP_GET", "sftp://mes/drop/plant.csv", validCsv, ingestedAtUtc = fixedNow),
                )
            }.code,
        )

        // 5. CG4-OB-B10 & DEF-03: Double-sign KRW, Long.MIN_VALUE, BigInt JSON truncation, and Int64 overflow!
        for (badAmt in listOf("(-100)", "(+100)", "△-100", "▲-50", "1,2,3", "1원2")) {
            assertEquals(
                "ERR_INVALID_INTEGER_AMOUNT",
                assertFailsWith<OnboardingError> { Sw00ErpNormalizer.parseStrictIntegerKrw(badAmt, "test") }.code,
                "Must reject malformed KRW '$badAmt'",
            )
        }
        assertEquals(
            "ERR_AMOUNT_OVERFLOW",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.parseStrictIntegerKrw("-9223372036854775808", "minLong") }.code,
        )
        assertEquals(
            "ERR_AMOUNT_OVERFLOW",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(
                    PlantIngestRequest(
                        entityId = entityA,
                        batchId = "PLT-BIGINT",
                        inputFormat = PlantInputFormat.REST_JSON,
                        transportVerb = "GET",
                        sourceUri = "https://mes.local/api/lots",
                        payloadBytes = """{"records":[{"work_order_no":"WO-1","occurred_on":"2026-11-10","item_id":"I1","lot_id":"L1","qty_minor":10,"material_cost_krw":99999999999999999999999}]}""".toByteArray(),
                        ingestedAtUtc = fixedNow,
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_AMOUNT_OVERFLOW",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(
                    PlantIngestRequest(
                        entityId = entityA,
                        batchId = "PLT-OVF-SUM",
                        inputFormat = PlantInputFormat.REST_JSON,
                        transportVerb = "GET",
                        sourceUri = "https://mes.local/api/lots",
                        payloadBytes = """{"records":[{"work_order_no":"WO-1","occurred_on":"2026-11-10","item_id":"I1","lot_id":"L1","qty_minor":10,"material_cost_krw":${Long.MAX_VALUE - 5},"labor_cost_krw":100}]}""".toByteArray(),
                        ingestedAtUtc = fixedNow,
                    ),
                )
            }.code,
        )
        // DEF-03: SBS Int64 sum overflow throws ERR_AMOUNT_OVERFLOW cleanly.
        assertEquals(
            "ERR_AMOUNT_OVERFLOW",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.exportDailyBatch(
                    batchId = "SBS-DEF03-OVF",
                    entityId = entityA,
                    businessDate = LocalDate.of(2026, 11, 15),
                    erpProfile = SbsErpProfile.DOUZONE,
                    encoding = SbsFileEncoding.UTF8_BOM,
                    vouchers = listOf(
                        sampleSbsVoucher(debitKrw = Long.MAX_VALUE - 10L),
                        sampleSbsVoucher(debitKrw = 100L),
                    ),
                    masterSnapshot = sampleSbsMaster(),
                    nowUtc = fixedNow,
                )
            }.code,
        )

        // 6. CG4 Major #13(b): OPC-UA NodeId collision & unit_scale vs qty.scale conflict!
        val opcCollision = """
            {"messageType":"ReadResponse","messages":[{"payload":{
              "ns=2;s=work_order_no":"WO-1",
              "ns=3;s=work_order_no":"WO-2",
              "ns=2;s=occurred_on":"2026-11-10",
              "ns=2;s=item_id":"I1",
              "ns=2;s=lot_id":"L1",
              "ns=2;s=qty_minor":10,
              "ns=2;s=material_cost_krw":1000
            }}]}
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_PLANT_OPCUA_NODE_COLLISION",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(
                    PlantIngestRequest(entityA, "PLT-OPC-COL", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes-gateway.local/read", opcCollision, ingestedAtUtc = fixedNow),
                )
            }.code,
        )

        val opcScaleConflict = """
            {"messageType":"ReadResponse","messages":[{"payload":{
              "ns=2;s=work_order_no":"WO-1",
              "ns=2;s=occurred_on":"2026-11-10",
              "ns=2;s=item_id":"I1",
              "ns=2;s=lot_id":"L1",
              "ns=2;s=unit_scale":2,
              "ns=2;s=qty_minor":{"v":100,"scale":3},
              "ns=2;s=material_cost_krw":1000
            }}]}
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_PLANT_OPCUA_SCALE_CONFLICT",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(
                    PlantIngestRequest(entityA, "PLT-OPC-SC", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes-gateway.local/read", opcScaleConflict, ingestedAtUtc = fixedNow),
                )
            }.code,
        )
    }

    @Test
    fun test08Cg4B11VerifiedHumanFinanceSeatAuthAndMajors3To10AndMinor1() {
        // 1. CG4-OB-B11: Verified tenant-bound human finance seat required across RuleReplyBatchService,
        //    ConventionClusterService, and Sw00FreeScanService!
        val ruleSvc = RuleReplyBatchService(writerPool, writeGate = writeGate)
        val convSvc = ConventionClusterService(writerPool, writeGate = writeGate)
        val scanSvc = Sw00FreeScanService(
            writerPool = writerPool,
            shadowScope = null,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
            writeGate = writeGate,
        )

        val sampleLines = listOf(
            NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-1", LocalDate.of(2026, 11, 10), "81300", "소모품비", "V-100", 100_000L, 0L, "사무용품"),
            NormalizedJournalLine(3, Sw00ErpProfile.DOUZONE, "V-1", LocalDate.of(2026, 11, 10), "25100", "외상매입금", "V-100", 0L, 100_000L, "사무용품"),
        )
        val replyForCfoA = listOf(
            RatifiedRuleReply(
                ruleId = "RR-CG4-1",
                predicate = RuleReplyPredicate(accountCodeEquals = "81300"),
                actionKind = RuleReplyActionKind.ASSIGN_COST_CENTER,
                targetCostCenter = "CC-ADMIN",
                ratifiedBySeatId = cfoActorA.seatId!!,
                ratifiedAtUtc = fixedNow,
                managerReplyNoteKo = "관리부서 귀속",
            ),
        )
        // AI agent rejected
        assertFailsWith<OnboardingError> {
            ruleSvc.compileApplyAndPersistAtomically(entityA, "RUN-AI", replyForCfoA, sampleLines, actor = agentActorA, nowUtc = fixedNow)
        }
        // Non-finance SALES seat rejected
        assertEquals(
            "ERR_UNAUTHORIZED_SEAT_ROLE",
            assertFailsWith<OnboardingError> {
                ruleSvc.compileApplyAndPersistAtomically(entityA, "RUN-SALES", replyForCfoA, sampleLines, actor = salesActorA, nowUtc = fixedNow)
            }.code,
        )
        // Cross-tenant CFO B rejected on entity A
        assertFailsWith<OnboardingError> {
            ruleSvc.compileApplyAndPersistAtomically(entityA, "RUN-XT", replyForCfoA, sampleLines, actor = cfoActorB, nowUtc = fixedNow)
        }
        // Claimed seat mismatch rejected
        val replyWrongSeat = listOf(replyForCfoA.single().copy(ratifiedBySeatId = "SEAT_OTHER"))
        assertEquals(
            "ERR_ACTOR_SEAT_MISMATCH",
            assertFailsWith<OnboardingError> {
                ruleSvc.compileApplyAndPersistAtomically(entityA, "RUN-MISMATCH", replyWrongSeat, sampleLines, actor = cfoActorA, nowUtc = fixedNow)
            }.code,
        )
        // Valid CFO A succeeds!
        val ruleOk = ruleSvc.compileApplyAndPersistAtomically(entityA, "RUN-OK", replyForCfoA, sampleLines, actor = cfoActorA, nowUtc = fixedNow)
        assertEquals(1, ruleOk.transformedVoucherCount)

        // ConventionClusterService auth + Major #10 conflict semantics:
        val resA = RatifiedClusterResolution(
            entityId = entityA,
            clusterKey = "CONV_MISSING_COST_CENTER:cg4_test",
            category = ConventionCategory.CONV_MISSING_COST_CENTER,
            disposition = ClusterResolutionDisposition.ACCEPT_FIRM_CONVENTION,
            resolvedBySeatId = cfoActorA.seatId!!,
            collapsedRowCount = 5,
            sampleDocIds = listOf("V-1"),
            resolvedAtUtc = fixedNow,
        )
        assertEquals(
            "ERR_UNAUTHORIZED_SEAT_ROLE",
            assertFailsWith<OnboardingError> { convSvc.persistClusterResolution(resA, actor = salesActorA) }.code,
        )
        val firstSha = convSvc.persistClusterResolution(resA, actor = cfoActorA)
        // Compatible replay returns winning rule_sha256!
        val replaySha = convSvc.persistClusterResolution(resA.copy(clusterRuleId = UUID.randomUUID()), actor = cfoActorA)
        assertEquals(firstSha, replaySha)
        // Conflicting disposition on same cluster_key throws ERR_CONV_CLUSTER_CONFLICT!
        assertEquals(
            "ERR_CONV_CLUSTER_CONFLICT",
            assertFailsWith<OnboardingError> {
                convSvc.persistClusterResolution(
                    resA.copy(clusterRuleId = UUID.randomUUID(), disposition = ClusterResolutionDisposition.PROMOTE_TO_RULE_REPLY),
                    actor = cfoActorA,
                )
            }.code,
        )

        // Sw00FreeScanService rejects non-finance seat & cross-tenant seat!
        val simpleCsv = "전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요\n2026-11-10,V-1,50100,상품매입,V-100,100000,0,매입\n2026-11-10,V-1,25100,외상매입금,V-100,0,100000,매입".toByteArray()
        val simpleArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("auth.csv", simpleCsv), localSalt, entityA)
        assertEquals(
            "ERR_UNAUTHORIZED_SEAT_ROLE",
            assertFailsWith<OnboardingError> { scanSvc.executeAndPersistScan(simpleArt, actor = salesActorA) }.code,
        )
        assertFailsWith<OnboardingError> { scanSvc.executeAndPersistScan(simpleArt, actor = cfoActorB) }

        // 2. CG4 Major #3: SqlMigrationSpec prefix match + missing applied history check.
        assertEquals(
            "ERR_MIGRATION_INVALID_ID",
            assertFailsWith<OnboardingError> {
                SqlMigrationSpec(version = 2, migrationId = "V003__wrong_prefix", description = "bad", resourcePath = "/sql/x.sql")
            }.code,
        )
        assertEquals(
            "ERR_MIGRATION_MISSING_APPLIED_HISTORY",
            assertFailsWith<OnboardingError> {
                SqlMigrationBootstrap.applyForwardMigrations(
                    cfg = cfg,
                    schemaName = OnboardingDatabaseBootstrap.SCHEMA_NAME,
                    migrations = OnboardingDatabaseBootstrap.FORWARD_MIGRATIONS.drop(1), // omits V001!
                    resourceLoader = OnboardingDatabaseBootstrap::class.java,
                    postApplyGrants = { _, _ -> },
                )
            }.code,
        )

        // 3. CG4 Major #5: BT-17 rejects blank voucher_no / account_code!
        val missingVnoCsv = "결표일;문서키;과목코드;과목명;상대처;차금액;대금액;비고란\n2026-11-10;;50100;상품매입;V-1;100;0;매입\n2026-11-10;K-1;25100;외상매입금;V-1;0;100;매입".toByteArray()
        val missingVnoArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("no_vno.csv", missingVnoCsv), localSalt, entityA)
        val hygVno = Bt17UnseenSchemaMapper.extractHygienicTabularData(missingVnoArt)
        val mapVno = mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7)
        val profM5 = ErpProfileId("BT17_M5_TEST")
        val frozenVno = FrozenDeterministicErpMapper(
            mapperId = UUID.randomUUID(),
            entityId = entityA,
            discoveredProfileId = profM5,
            inputFormat = Sw00InputFormat.CSV,
            headerFingerprintSha256 = hygVno.headerFingerprintSha256,
            discoveryProviderId = "test",
            canonicalToColumnIndex = mapVno,
            mapperSha256 = Bt17UnseenSchemaMapper.computeMapperSha256(
                entityA, profM5, Sw00InputFormat.CSV, hygVno.headerFingerprintSha256, "test", mapVno,
            ),
            frozenAtUtc = fixedNow,
        )
        assertEquals(
            "ERR_BT17_MISSING_VOUCHER_NO",
            assertFailsWith<OnboardingError> { Bt17UnseenSchemaMapper.applyFrozenMapper(missingVnoArt, frozenVno) }.code,
        )
        val missingAcctCsv = "결표일;문서키;과목코드;과목명;상대처;차금액;대금액;비고란\n2026-11-10;K-1;;상품매입;V-1;100;0;매입\n2026-11-10;K-1;25100;외상매입금;V-1;0;100;매입".toByteArray()
        val missingAcctArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("no_acct.csv", missingAcctCsv), localSalt, entityA)
        assertEquals(
            "ERR_BT17_EMPTY_ACCOUNT_CODE",
            assertFailsWith<OnboardingError> { Bt17UnseenSchemaMapper.applyFrozenMapper(missingAcctArt, frozenVno) }.code,
        )

        // 4. CG4 Major #7: <FakeTaxInvoice> != HOMETAX_KEC, budget CSV != DOUZONE, Hometax 월합계 lumped, XFD1 XLSX bounds!
        val fakeXml = """<?xml version="1.0" encoding="UTF-8"?><FakeTaxInvoice><A>1</A></FakeTaxInvoice>""".toByteArray()
        assertNull(Sw00ErpNormalizer.detectProfileFromScrubbedOrNull(fakeXml, Sw00InputFormat.XML))
        val budgetCsv = "예산코드,예산금액,부서명,비고\nB-01,1000000,경영,상반기".toByteArray()
        assertNull(Sw00ErpNormalizer.detectProfileFromScrubbedOrNull(budgetCsv, Sw00InputFormat.CSV))
        val lumpedHtx = """
            <?xml version="1.0" encoding="UTF-8"?>
            <TaxInvoice>
              <IssueID>20261130-41000001-00000099</IssueID>
              <IssueDate>2026-11-30</IssueDate>
              <SupplyDate>2026-11-30</SupplyDate>
              <InvoicerParty><ID>214-86-12345</ID></InvoicerParty>
              <ChargeTotalAmount>5000000</ChargeTotalAmount>
              <TaxTotalAmount>500000</TaxTotalAmount>
              <DescriptionText>11월 월합계 전자세금계산서</DescriptionText>
            </TaxInvoice>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val lumpedHtxArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("lumped_htx.xml", lumpedHtx), localSalt, entityA)
        val lumpedHtxNorm = Sw00ErpNormalizer.normalizeScrubbedArtifact(lumpedHtxArt)
        assertTrue(lumpedHtxNorm.lines.all { it.isLumpedSummary }, "Hometax 월합계 DescriptionText must mark isLumpedSummary=true")

        val sparseXfdXlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="XFD1"><v>1</v></c></row></sheetData></worksheet>""".toByteArray(),
            ),
        )
        assertEquals(
            "ERR_SW00_XLSX_BOUNDS_EXCEEDED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("xfd1.xlsx", sparseXfdXlsx), localSalt, entityA)
            }.code,
        )

        // 5. CG4 Major #8(a,b,c,d):
        //    (b) isBankDepositAccount: custom `1020 외상매입금` -> false; `11100 정기예금` -> true.
        val customAp1020 = NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-B1", LocalDate.of(2026, 11, 10), "1020", "외상매입금", "V-1", 0L, 100L, "AP")
        val termDep11100 = NormalizedJournalLine(3, Sw00ErpProfile.DOUZONE, "V-B2", LocalDate.of(2026, 11, 10), "11100", "정기예금", "B-1", 100L, 0L, "DEP")
        assertFalse(KoreanAccountClassifier.isBankDepositAccount(customAp1020))
        assertTrue(KoreanAccountClassifier.isBankDepositAccount(termDep11100))

        //    (a,c,d) Composite (postingDate, voucherNo) grouping + multi-item overdue AR + WF36 deemed VAT TIER3!
        val m8Csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요,만기일자,의제매입
            2026-11-01,V-DUP,10800,외상매출금,C-1,1000000,0,채권1,2026-08-01,N
            2026-11-01,V-DUP,10800,외상매출금,C-2,2000000,0,채권2,2026-08-01,N
            2026-11-01,V-DUP,40100,상품매출,C-1,0,3000000,매출,,N
            2026-11-02,V-DUP,50100,상품매입,V-AGRI,10400000,0,농산물 매입,,Y
            2026-11-02,V-DUP,25100,외상매입금,V-AGRI,0,10400000,농산물 매입,,Y
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val m8Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("major8.csv", m8Csv), localSalt, entityA)
        val m8Scan = Sw00FreeScanAnalyzer.analyze(m8Art, asOfDate = LocalDate.of(2026, 12, 5), nowUtc = fixedNow)
        assertEquals(0L, m8Scan.financialBridge.trialBalanceDriftKrw)
        val wf14Findings = m8Scan.findings.filter { it.workflowRowNo == 14 }
        assertEquals(2, wf14Findings.size, "CG4 Major #8(c): 2 overdue AR lines in same voucher must emit 2 distinct findings")
        val wf36 = m8Scan.findings.filter { it.workflowRowNo == 36 }
        assertEquals(1, wf36.size)
        assertEquals(ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR, wf36.single().reportingTier, "CG4 Major #8(d): WF36 must be TIER3")

        // 6. CG4 Major #9: RuleReplyCompiler digest binds targetAccountName & vatAccountName!
        val rBase = RatifiedRuleReply(
            ruleId = "R-DIGEST",
            predicate = RuleReplyPredicate(accountCodeEquals = "50100"),
            actionKind = RuleReplyActionKind.RECLASSIFY_ACCOUNT,
            targetAccountCode = "50200",
            targetAccountName = "원재료매입",
            ratifiedBySeatId = cfoActorA.seatId!!,
            ratifiedAtUtc = fixedNow,
            managerReplyNoteKo = "기준",
        )
        val p1 = RuleReplyCompiler.compile(entityA, listOf(rBase))
        val p2 = RuleReplyCompiler.compile(entityA, listOf(rBase.copy(targetAccountName = "부재료매입")))
        assertNotEquals(p1.programSha256, p2.programSha256, "CG4 Major #9: targetAccountName must affect programSha256")

        // 7. CG4 Major #10: Category-scoped explicit brakeBClusterKey.
        val fCost = Sw00DiagnosticFinding(
            workflowRowNo = 37,
            workflowCode = "WF37_ROUTINE_COST_CENTER_CONVENTION",
            reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
            sourceDocId = "D1",
            amountKrw = 0L,
            isMisconductOrStatutory = false,
            brakeBClusterKey = "SHARED",
        )
        val fMemo = Sw00DiagnosticFinding(
            workflowRowNo = 37,
            workflowCode = "WF37_MEMO_FORMAT_CONVENTION",
            reportingTier = ReportingTier.TIER3_STATUTORY_CONTROL_FLOOR,
            sourceDocId = "D2",
            amountKrw = 0L,
            isMisconductOrStatutory = false,
            brakeBClusterKey = "SHARED",
        )
        assertNotEquals(
            ConventionClusterDeduplicator.buildClusterKey(ConventionCategory.CONV_MISSING_COST_CENTER, fCost),
            ConventionClusterDeduplicator.buildClusterKey(ConventionCategory.CONV_MEMO_FORMAT_CONVENTION, fMemo),
        )

        // 8. CG4 Minor #1: Drill projection schema enables + forces RLS on monthly_rollup!
        val drillSchema = "cg4_h2_proj_drill"
        OnboardingDatabaseBootstrap.executeTestEphemeralProjectionRebuildDrill(cfg, entityA, drillSchema)
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.prepareStatement(
                """
                SELECT c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = ? AND c.relname = 'monthly_rollup'
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, drillSchema)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertTrue(rs.getBoolean(1), "CG4 Minor #1: monthly_rollup must have ENABLE ROW LEVEL SECURITY")
                    assertTrue(rs.getBoolean(2), "CG4 Minor #1: monthly_rollup must have FORCE ROW LEVEL SECURITY")
                }
            }
        }
    }

    @Test
    fun test10BlindQa1BlockersB01ToB07LivePg18UpgradeOoxmlXmlBankRefLatinPersonRoleAndOutboxChannel() {
        val at = "\u0040"

        // =========================================================================
        // B-01: Live PG 18.7 V004 -> V005 upgrade on realistic immutable V004 legacy rows
        // (RED row with nonzero working_capital_net_krw + duplicate-profile BT-17 rows + duplicate outbox_id)
        // succeeds cleanly AND enforces all forward invariants on subsequent NEW inserts!
        // =========================================================================
        val upgradeDb = "os_cg4_b01_v004_to_v005_test"
        val upgCfg = baseCfg.copy(database = upgradeDb)
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $upgradeDb WITH (FORCE)")
                st.execute("CREATE DATABASE $upgradeDb")
            }
        }
        try {
            DatabasePool.bootstrapSchemaAndRoles(upgCfg, resetSchemas = false)
            DatabasePool.preProvisionPeriods(upgCfg, listOf(PeriodId("2026-11")))
            // Apply ONLY V001..V004 first (simulating live V004 production state).
            val v1To4Report = OnboardingDatabaseBootstrap.applyForwardMigrations(upgCfg, targetMaxVersion = 4)
            assertEquals(4, v1To4Report.currentVersion)

            val legacyEntity = "ENT_V004_LEGACY"
            val legacyCertId = UUID.randomUUID()
            val legacyScanId = UUID.randomUUID()
            val sharedFp = "sha256:legacy_dup_header_fp_v004"

            val upgPool = DatabasePool.createPool(upgCfg, upgCfg.writerRole, upgCfg.writerPassword, "b01-upg-w", maxPoolSize = 4)
            val legacyOutboxId = try {
                val (legActor, _) = seedEntityAndSeats(EntityId(legacyEntity), seedOpenPeriod = true, targetPool = upgPool)
                val legSubmit = WriteGate(upgPool).submit(
                    SubmitBundle(
                        entityId = EntityId(legacyEntity),
                        actor = legActor,
                        packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                        moduleId = "SBS_TRANSFER",
                        recordType = "sbs.legacy_v004",
                        occurredOn = LocalDate.of(2026, 11, 10),
                        attributedPeriod = PeriodId("2026-11"),
                        compartmentId = "FINANCE",
                        payload = mapOf("batch_id" to "SBS-LEG-1", "manifest_sha256" to "m"),
                        queueOutboxExportKey = "SBS-LEG-1-KEY",
                        queueOutboxChannel = "SBS_ERP_FILE",
                    ),
                )
                assertNotNull(legSubmit.outboxId)
            } finally {
                upgPool.close()
            }

            DriverManager.getConnection(upgCfg.jdbcUrl(), upgCfg.writerRole, upgCfg.writerPassword).use { conn ->
                conn.autoCommit = false
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, legacyEntity)
                // Seed immutable V004 RED sw00_scan_run with nonzero working_capital_net_krw = 2_500_000 (allowed in V004).
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sw00_zero_pii_certificate (
                        cert_id, entity_id, scan_id, input_format, erp_profile, input_sha256,
                        scrubbed_output_sha256, redaction_counts_json, total_redactions,
                        residual_leak_count, pipa_basis, certificate_sha256, created_at_utc
                    ) VALUES (?, ?, ?, 'CSV', 'DOUZONE', 'sha256:in', 'sha256:out', '{}'::jsonb, 0, 0, 'PIPA_58_2_LOCAL_ZERO_PII', 'sha256:cert', now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, legacyCertId)
                    ps.setString(2, legacyEntity)
                    ps.setObject(3, legacyScanId)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sw00_scan_run (
                        scan_id, entity_id, erp_profile, zero_pii_cert_id, audience_roles,
                        public_privacy_policy_edit_required, bouncer_tier, abstained_for_lumped_books,
                        joinable_rate_bps, lumped_summary_rate_bps, unexplained_residual_rate_bps,
                        total_voucher_count, total_line_count, total_debit_krw, total_credit_krw,
                        trial_balance_drift_krw, tier1_settled_hard_won_krw, tier2_working_capital_krw,
                        tier3_control_exposure_krw, tier4_statement_bridge_krw, ebit_krw,
                        working_capital_net_krw, workflows_executed_count, scorecard_sha256, created_at_utc
                    ) VALUES (?, ?, 'DOUZONE', ?, ARRAY['CFO'], FALSE, 'RED', FALSE,
                              5000, 0, 0, 2, 4, 2500000, 2000000, 500000, 0, 0, 0, 500000, 0,
                              2500000, 12, 'sha256:sc_legacy', now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, legacyScanId)
                    ps.setString(2, legacyEntity)
                    ps.setObject(3, legacyCertId)
                    ps.executeUpdate()
                }
                // Seed TWO V004 bt17_discovered_mapper rows sharing (entity_id, header_fingerprint_sha256) under 2 profiles.
                for (prof in listOf("BT17_LEGACY_A", "BT17_LEGACY_B")) {
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.bt17_discovered_mapper (
                            mapper_id, entity_id, erp_profile, input_format, header_fingerprint_sha256,
                            discovery_provider_id, column_map_json, mapper_sha256, frozen_at_utc
                        ) VALUES (?, ?, ?, 'CSV', ?, 'LEGACY_V004', '{"date":0}'::jsonb, ?, now())
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, legacyEntity)
                        ps.setString(3, prof)
                        ps.setString(4, sharedFp)
                        ps.setString(5, "sha256:$prof")
                        ps.executeUpdate()
                    }
                }
                // Seed TWO V004 sbs_export_batch rows sharing legacyOutboxId (canonical matching owner 'SBS-LEG-1' + duplicate 'SBS-LEG-2').
                for (bid in listOf("SBS-LEG-1", "SBS-LEG-2")) {
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.sbs_export_batch (
                            batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                            voucher_count, line_count, total_debit_krw, total_credit_krw,
                            payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc
                        ) VALUES (?, ?, DATE '2026-11-10', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                                  1, 2, 1000, 1000, 'sha256:p', 'sha256:m', '{}'::jsonb, ?, now())
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, bid)
                        ps.setString(2, legacyEntity)
                        ps.setObject(3, legacyOutboxId)
                        ps.executeUpdate()
                    }
                }
                conn.commit()
            }

            // Upgrade V004 -> V005 MUST succeed with ZERO crash on immutable V004 legacy data!
            val upgReceipt = OnboardingDatabaseBootstrap.applyForwardMigrations(upgCfg)
            assertTrue(upgReceipt.newlyApplied.any { it.migrationId == "V005__onboarding_cg3_cg4_hardening" })
            assertEquals(5, upgReceipt.currentVersion)

            // Prove V005 strictly enforces ALL constraints on subsequent NEW inserts!
            DriverManager.getConnection(upgCfg.jdbcUrl(), upgCfg.writerRole, upgCfg.writerPassword).use { conn ->
                conn.autoCommit = false
                OnboardingDatabaseBootstrap.setLocalEntityContext(conn, legacyEntity)

                // 1) New RED scan_run with nonzero working_capital_net_krw -> 23514!
                val newCertId = UUID.randomUUID()
                val newScanId = UUID.randomUUID()
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sw00_zero_pii_certificate (
                        cert_id, entity_id, scan_id, input_format, erp_profile, input_sha256,
                        scrubbed_output_sha256, redaction_counts_json, total_redactions,
                        residual_leak_count, pipa_basis, certificate_sha256, created_at_utc
                    ) VALUES (?, ?, ?, 'CSV', 'DOUZONE', 'sha256:in2', 'sha256:out2', '{}'::jsonb, 0, 0, 'PIPA_58_2_LOCAL_ZERO_PII', 'sha256:cert2', now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, newCertId)
                    ps.setString(2, legacyEntity)
                    ps.setObject(3, newScanId)
                    ps.executeUpdate()
                }
                val spRed = conn.setSavepoint("sp_b01_red")
                val redErr = assertFailsWith<PSQLException> {
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.sw00_scan_run (
                            scan_id, entity_id, erp_profile, zero_pii_cert_id, audience_roles,
                            public_privacy_policy_edit_required, bouncer_tier, abstained_for_lumped_books,
                            joinable_rate_bps, lumped_summary_rate_bps, unexplained_residual_rate_bps,
                            total_voucher_count, total_line_count, total_debit_krw, total_credit_krw,
                            trial_balance_drift_krw, tier1_settled_hard_won_krw, tier2_working_capital_krw,
                            tier3_control_exposure_krw, tier4_statement_bridge_krw, ebit_krw,
                            working_capital_net_krw, workflows_executed_count, scorecard_sha256, created_at_utc
                        ) VALUES (?, ?, 'DOUZONE', ?, ARRAY['CFO'], FALSE, 'RED', FALSE,
                                  5000, 0, 0, 2, 4, 2500000, 2000000, 500000, 0, 0, 0, 500000, 0,
                                  999, 12, 'sha256:sc_new', now())
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, newScanId)
                        ps.setString(2, legacyEntity)
                        ps.setObject(3, newCertId)
                        ps.executeUpdate()
                    }
                }
                assertEquals("23514", redErr.sqlState, "B-01: NOT VALID CHECK must block new RED nonzero working_capital_net_krw")
                conn.rollback(spRed)

                // 2) New scan_run referencing cert from DIFFERENT scan_id -> 23503!
                val spFk = conn.setSavepoint("sp_b01_fk")
                val fkErr = assertFailsWith<PSQLException> {
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.sw00_scan_run (
                            scan_id, entity_id, erp_profile, zero_pii_cert_id, audience_roles,
                            public_privacy_policy_edit_required, bouncer_tier, abstained_for_lumped_books,
                            joinable_rate_bps, lumped_summary_rate_bps, unexplained_residual_rate_bps,
                            total_voucher_count, total_line_count, total_debit_krw, total_credit_krw,
                            trial_balance_drift_krw, tier1_settled_hard_won_krw, tier2_working_capital_krw,
                            tier3_control_exposure_krw, tier4_statement_bridge_krw, ebit_krw,
                            working_capital_net_krw, workflows_executed_count, scorecard_sha256, created_at_utc
                        ) VALUES (?, ?, 'DOUZONE', ?, ARRAY['CFO'], FALSE, 'GREEN', FALSE,
                                  10000, 0, 0, 1, 2, 1000, 1000, 0, 0, 0, 0, 0, 0,
                                  0, 12, 'sha256:sc_fk', now())
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, legacyEntity)
                        ps.setObject(3, newCertId)
                        ps.executeUpdate()
                    }
                }
                assertEquals("23503", fkErr.sqlState, "B-01: NOT VALID FK must block new scan_id != cert.scan_id")
                conn.rollback(spFk)

                // 3) New bt17_discovered_mapper duplicating (entity_id, header_fingerprint_sha256) -> 23505!
                val spBt17 = conn.setSavepoint("sp_b01_bt17")
                val bt17DupErr = assertFailsWith<PSQLException> {
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.bt17_discovered_mapper (
                            mapper_id, entity_id, erp_profile, input_format, header_fingerprint_sha256,
                            discovery_provider_id, column_map_json, mapper_sha256, frozen_at_utc
                        ) VALUES (?, ?, 'BT17_LEGACY_C', 'CSV', ?, 'V005_NEW', '{"date":0}'::jsonb, 'sha256:c', now())
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, legacyEntity)
                        ps.setString(3, sharedFp)
                        ps.executeUpdate()
                    }
                }
                assertEquals("23505", bt17DupErr.sqlState, "B-01: Forward-only BT-17 uniqueness B-tree index must reject new duplicate fingerprint")
                conn.rollback(spBt17)

                // 4) New sbs_export_batch reusing legacyOutboxId after V004->V005 upgrade -> 23505 (even with v005_unique_enforced=FALSE)!
                val spSbsDup = conn.setSavepoint("sp_b01_sbs_dup")
                val sbsDupErr = assertFailsWith<PSQLException> {
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.sbs_export_batch (
                            batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                            voucher_count, line_count, total_debit_krw, total_credit_krw,
                            payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc, v005_unique_enforced
                        ) VALUES ('SBS-LEG-1-KEY', ?, DATE '2026-11-11', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                                  1, 2, 1000, 1000, 'sha256:p3', 'sha256:m', '{}'::jsonb, ?, now(), FALSE)
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, legacyEntity)
                        ps.setObject(2, legacyOutboxId)
                        ps.executeUpdate()
                    }
                }
                assertEquals("23505", sbsDupErr.sqlState, "G2-M07: Forward-only B-tree partial unique index must block new sbs_export_batch reusing legacy outbox_id")
                conn.rollback(spSbsDup)
                conn.rollback()
            }
        } finally {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st -> st.execute("DROP DATABASE IF EXISTS $upgradeDb WITH (FORCE)") }
                }
            }
        }

        // =========================================================================
        // B-02: XLSX structural attributes, <extLst>, invalid t="s" <v>, and _x000D_ escaped phone
        // =========================================================================
        val hostileB02Xlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/sharedStrings.xml" to """<?xml version="1.0" encoding="UTF-8"?>
                    <sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1" leak_attr="010-7777-8888">
                      <si><t>상품매입</t></si>
                      <extLst><ext uri="{1234}"><note>ext_leak${at}firm.co.kr</note></ext></extLst>
                    </sst>""".trimIndent().toByteArray(StandardCharsets.UTF_8),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?>
                    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" custom_leak="ceo_ws${at}firm.co.kr">
                      <sheetData leak_sd="850412-1234561">
                        <row r="1" leak_row="010-1234-5678">
                          <c r="A1" t="inlineStr"><is><t>전표일자</t></is></c>
                          <c r="B1" t="inlineStr"><is><t>전표번호</t></is></c>
                          <c r="C1" t="inlineStr"><is><t>계정코드</t></is></c>
                          <c r="D1" t="inlineStr"><is><t>계정과목</t></is></c>
                          <c r="E1" t="inlineStr"><is><t>거래처코드</t></is></c>
                          <c r="F1" t="inlineStr"><is><t>차변</t></is></c>
                          <c r="G1" t="inlineStr"><is><t>대변</t></is></c>
                          <c r="H1" t="inlineStr"><is><t>적요</t></is></c>
                        </row>
                        <row r="2">
                          <c r="A2" t="inlineStr"><is><t>2026-11-15</t></is></c>
                          <c r="B2" t="inlineStr"><is><t>V-B02</t></is></c>
                          <c r="C2" t="inlineStr"><is><t>50100</t></is></c>
                          <c r="D2" t="s"><v>0</v></c>
                          <c r="E2" t="inlineStr" leak_c="010-3333-4444"><is><t>V-01</t></is></c>
                          <c r="F2"><v>100000</v></c>
                          <c r="G2"><v>0</v></c>
                          <c r="H2" t="inlineStr"><is><t>연락처 010_x000D_1234-5678</t></is></c>
                        </row>
                        <row r="3">
                          <c r="A3" t="inlineStr"><is><t>2026-11-15</t></is></c>
                          <c r="B3" t="inlineStr"><is><t>V-B02</t></is></c>
                          <c r="C3" t="inlineStr"><is><t>25100</t></is></c>
                          <c r="D3" t="inlineStr"><is><t>외상매입금</t></is></c>
                          <c r="E3" t="inlineStr"><is><t>V-01</t></is></c>
                          <c r="F3"><v>0</v></c>
                          <c r="G3"><v>100000</v></c>
                          <c r="H3" t="s"><v>850412-1234561</v></c>
                        </row>
                      </sheetData>
                      <extLst><ext uri="{9999}"><x>850412-1234561</x></ext></extLst>
                    </worksheet>""".trimIndent().toByteArray(StandardCharsets.UTF_8),
            ),
        )
        val b02Scrubbed = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("b02_hostile.xlsx", hostileB02Xlsx), localSalt, entityA)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(b02Scrubbed)
        // Verify zero raw PII, zero <extLst>, and zero custom leak attributes remain in scrubbed XLSX zip parts.
        ZipInputStream(b02Scrubbed.scrubbedBytes.inputStream()).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                val body = String(zis.readBytes(), StandardCharsets.UTF_8)
                assertFalse(body.contains("extLst"), "B-02: <extLst> must be stripped from ${e.name}")
                assertFalse(body.contains("850412-1234561"), "B-02: invalid t='s' <v> RRN must be scrubbed in ${e.name}")
                assertFalse(body.contains("010_x000D_1234-5678"), "B-02: _x000D_ phone must be scrubbed in ${e.name}")
                assertFalse(body.contains("010-7777-8888") || body.contains("010-3333-4444") || body.contains("ceo_ws"), "B-02: attribute PII must be stripped in ${e.name}")
                zis.closeEntry()
            }
        }
        // Prove Room-1 air-lock rejects raw smuggled B-02 vectors even with valid MAC seal!
        val sealedRawB02 = Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
            b02Scrubbed.copy(scrubbedBytes = hostileB02Xlsx),
        )
        assertEquals(
            "ERR_SW00_UNSAFE_OOXML_PART",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    sealedRawB02,
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }.code,
        )
        // Also prove invalid t="s" <v>850412-1234561</v> & _x000D_ phone alone (without extLst/bad attrs) are rejected by air-lock!
        val invalidSvAndEscapeXlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>850412-1234561</v></c><c r="B1" t="inlineStr"><is><t>010_x000D_1234-5678</t></is></c></row></sheetData></worksheet>""".toByteArray(),
            ),
        )
        val sealedSvLeak = Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
            b02Scrubbed.copy(scrubbedBytes = invalidSvAndEscapeXlsx),
        )
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    sealedSvLeak,
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }.code,
        )

        // =========================================================================
        // B-03: XML attribute NAME PII (`private_010-1234-5678="1"`) & nested `<em>` inside scalar XML fields
        // =========================================================================
        val hostileB03Xml = """<?xml version="1.0" encoding="UTF-8"?>
            <ErpExport erp="DOUZONE">
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-B03</VoucherNo>
                <AccountCode>50100</AccountCode>
                <AccountName>상품매입</AccountName>
                <CounterpartyCode>V-01</CounterpartyCode>
                <DebitKrw>100000</DebitKrw>
                <CreditKrw>0</CreditKrw>
                <Memo private_010-1234-5678="1">ceo_leak<em>${at}firm</em>.co.kr 850412<em>-1234561</em></Memo>
              </Line>
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-B03</VoucherNo>
                <AccountCode>25100</AccountCode>
                <AccountName>외상매입금</AccountName>
                <CounterpartyCode>V-01</CounterpartyCode>
                <DebitKrw>0</DebitKrw>
                <CreditKrw>100000</CreditKrw>
                <Memo>외상</Memo>
              </Line>
            </ErpExport>""".trimIndent().toByteArray(StandardCharsets.UTF_8)
        val b03Scrubbed = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("b03.xml", hostileB03Xml), localSalt, entityA)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(b03Scrubbed)
        val b03Out = String(b03Scrubbed.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(b03Out.contains("private_010-1234-5678"), "B-03: PII XML attribute name must be stripped")
        assertFalse(b03Out.contains("ceo_leak") || b03Out.contains("850412") || b03Out.contains("<em>"), "B-03: nested <em> split email/RRN must be flattened & scrubbed")
        val b03Norm = Sw00ErpNormalizer.normalizeScrubbedArtifact(b03Scrubbed)
        assertTrue(b03Norm.lines[0].memo.contains("TOK_EMAIL_") && b03Norm.lines[0].memo.contains("TOK_RRN_"))
        // Air-lock rejects smuggled raw XML with attribute-name PII or nested <em> split PII!
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(b03Scrubbed.copy(scrubbedBytes = hostileB03Xml)),
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }.code,
        )
        // Normalizer itself refuses nested child elements inside scalar ERP XML fields even with non-PII text!
        val nestedBenignXml = """<?xml version="1.0" encoding="UTF-8"?><ErpExport erp="DOUZONE"><Line><PostingDate>2026-11-15</PostingDate><VoucherNo>V-1</VoucherNo><AccountCode>50100</AccountCode><DebitKrw>100</DebitKrw><CreditKrw>0</CreditKrw><Memo>safe<em>nested</em></Memo></Line></ErpExport>""".toByteArray()
        assertEquals(
            "ERR_SW00_XML_NESTED_ELEMENT_IN_SCALAR",
            assertFailsWith<OnboardingError> {
                Sw00ErpNormalizer.normalizeScrubbedArtifact(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(b03Scrubbed.copy(scrubbedBytes = nestedBenignXml)),
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }.code,
        )

        // =========================================================================
        // B-04: Sw00BankStatementRow(bankTxRef = "123456789012") rejected by air-lock!
        // =========================================================================
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertZeroRawPiiInBankStatements(
                    listOf(Sw00BankStatementRow("123456789012", LocalDate.of(2026, 11, 15), "V-01", 0L, 500_000L, "출금")),
                )
            }.code,
        )

        // =========================================================================
        // B-05: Latin names (`Avery Johnson`, `Alex Example`) in declared `담당자` column tokenized & blocked if unredacted!
        // =========================================================================
        val latinPersonCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,담당자,적요
            2026-11-15,V-LAT1,50100,상품매입,V-01,100000,0,Avery Johnson,Approved by Avery Johnson
            2026-11-15,V-LAT1,25100,외상매입금,V-01,0,100000,Alex Example,Settled by Alex Example
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val latArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("latin_person.csv", latinPersonCsv), localSalt, entityA)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(latArt)
        val latText = String(latArt.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(latText.contains("Avery Johnson") || latText.contains("Alex Example"), "B-05: Latin names in 담당자 and cross-cell memo must be tokenized")
        assertTrue(latText.contains("TOK_PERSON_"))
        // Smuggling unredacted Latin name in 담당자 directly to Room-1 air-lock fails closed!
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(latArt.copy(scrubbedBytes = latinPersonCsv)),
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }.code,
        )

        // =========================================================================
        // B-06: Active `CONTROLLER` human seat in FINANCE compartment rejected by Sw00FreeScanService!
        // =========================================================================
        val controllerActorA = seedEntityControllerSeat(entityA)
        val nonShadowScanSvc = Sw00FreeScanService(
            writerPool = writerPool,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
            writeGate = writeGate,
        )
        assertEquals(
            "ERR_UNAUTHORIZED_SEAT_ROLE",
            assertFailsWith<OnboardingError> {
                nonShadowScanSvc.executeAndPersistScan(
                    artifact = latArt,
                    actor = controllerActorA,
                    audienceRoles = setOf(Sw00AudienceRole.CFO, Sw00AudienceRole.ACCOUNTING_MANAGER),
                )
            }.code,
        )

        // =========================================================================
        // B-07: Same-tenant HOMETAX_FILING outbox & mismatched export_batch_key rejected in service + V005 trigger!
        // =========================================================================
        val bizDate = LocalDate.of(2026, 11, 15)
        val b07BatchId = "SBS-B07-CHAN"
        val b07Bundle = SbsTransferProtocol.exportDailyBatch(
            batchId = b07BatchId,
            entityId = entityA,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(sampleSbsVoucher()),
            masterSnapshot = sampleSbsMaster(),
            nowUtc = fixedNow,
        )
        val hometaxSubmit = writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = cfoActorA,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.hometax_probe",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf("batch_ref" to b07BatchId),
                queueOutboxExportKey = "$b07BatchId-HOMETAX-KEY",
                queueOutboxChannel = "HOMETAX_FILING",
            ),
        )
        val hometaxOutboxId = assertNotNull(hometaxSubmit.outboxId)
        val sbsSvc = SbsErpTransferService(writerPool, writeGate)
        assertEquals(
            "ERR_OUTBOX_CHANNEL_MISMATCH",
            assertFailsWith<OnboardingError> {
                sbsSvc.persistExportBundle(b07Bundle, outboxId = hometaxOutboxId)
            }.code,
        )
        // Direct SQL binding to HOMETAX_FILING outbox is ALSO rejected by V005 trigger (SQLSTATE 23514)!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            val spCh = conn.setSavepoint("sp_b07_ch")
            val chErr = assertFailsWith<PSQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sbs_export_batch (
                        batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                        voucher_count, line_count, total_debit_krw, total_credit_krw,
                        payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc
                    ) VALUES (?, ?, DATE '2026-11-16', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                              1, 2, 1000000, 1000000, 'sha256:p', 'sha256:m', '{}'::jsonb, ?, now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, b07BatchId)
                    ps.setString(2, entityA.value)
                    ps.setObject(3, hometaxOutboxId)
                    ps.executeUpdate()
                }
            }
            assertEquals("23514", chErr.sqlState, "B-07: V005 trigger must block HOMETAX_FILING outbox channel")
            conn.rollback(spCh)
            conn.rollback()
        }
        // Mismatched export_batch_key on SBS_ERP_FILE channel rejected with ERR_OUTBOX_BATCH_KEY_MISMATCH!
        val mismatchKeySubmit = writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = cfoActorA,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.mismatch_key_probe",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf("batch_ref" to "OTHER-BATCH"),
                queueOutboxExportKey = "OTHER-BATCH-KEY-${UUID.randomUUID()}",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        assertEquals(
            "ERR_OUTBOX_BATCH_KEY_MISMATCH",
            assertFailsWith<OnboardingError> {
                sbsSvc.persistExportBundle(b07Bundle, outboxId = assertNotNull(mismatchKeySubmit.outboxId))
            }.code,
        )
    }

    @Test
    fun test11BlindQa1MajorsM01ToM11AndMinorsM01ToM04Regressions() {
        // =========================================================================
        // M-01: Custom external verifierKey threaded end-to-end through Normalizer, SW00 Service, and BT-17 Service!
        // =========================================================================
        val customKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val customCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요
            2026-11-18,V-M01,50100,상품매입,V-01,200000,0,외부키 검증
            2026-11-18,V-M01,25100,외상매입금,V-01,0,200000,외부키 검증
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val customArt = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("m01_custom_key.csv", customCsv),
            localSalt = localSalt,
            entityId = entityA,
            verifierKey = customKey,
        )
        // Without customKey -> fails closed!
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.normalizeScrubbedArtifact(customArt) }.code,
        )
        // With customKey -> passes end-to-end across Normalizer + Sw00FreeScanService + Bt17UnseenSchemaService!
        assertEquals(2, Sw00ErpNormalizer.normalizeScrubbedArtifact(customArt, verifierKey = customKey).lines.size)
        val customSw00Svc = Sw00FreeScanService(
            writerPool = writerPool,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
            writeGate = writeGate,
            verifierKey = customKey,
        )
        val customScan = customSw00Svc.executeAndPersistScan(customArt, actor = cfoActorA, nowUtc = fixedNow)
        assertEquals(BouncerTier.GREEN, customScan.bouncer.tier)
        val unseenM01Csv = "결표일;문서키;과목코드;과목명;상대처;차금액;대금액;비고란\n2026-11-18;K-M01;50100;상품매입;V-01;300000;0;외부키BT17\n2026-11-18;K-M01;25100;외상매입금;V-01;0;300000;외부키BT17".toByteArray()
        val unseenM01Art = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("m01_bt17.csv", unseenM01Csv),
            localSalt = localSalt,
            entityId = entityA,
            verifierKey = customKey,
        )
        val m01Hyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(unseenM01Art, verifierKey = customKey)
        val customBt17Svc = Bt17UnseenSchemaService(writerPool, verifierKey = customKey)
        val m01Bt17Res = customBt17Svc.discoverFreezeAndMap(
            entityId = entityA,
            artifact = unseenM01Art,
            discoveryProvider = RecordedFixtureSchemaDiscoveryProvider(
                fixturesByHeaderFingerprint = mapOf(
                    m01Hyg.headerFingerprintSha256 to Bt17SchemaDiscoveryProposal(
                        providerId = "M01_CUSTOM_KEY_PROVIDER",
                        discoveredProfileId = ErpProfileId("BT17_M01_CUSTOM_KEY"),
                        canonicalToColumnIndex = mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7),
                    ),
                ),
            ),
            nowUtc = fixedNow,
        )
        assertEquals(300_000L, m01Bt17Res.totalDebitKrw)

        // =========================================================================
        // M-02: 12-digit KRW `821012345678` in money column preserved (not turned into TOK_PHONE_),
        // while `01012345678` or `82-10-1234-5678` is STILL scrubbed!
        // =========================================================================
        val m02Csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요
            2026-11-18,V-M02,50100,상품매입,V-01,821012345678,0,초대형 매입 82-10-1234-5678
            2026-11-18,V-M02,25100,외상매입금,V-01,0,821012345678,초대형 외상
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val m02Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("m02_big_krw.csv", m02Csv), localSalt, entityA)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(m02Art)
        val m02Norm = Sw00ErpNormalizer.normalizeScrubbedArtifact(m02Art)
        assertEquals(821_012_345_678L, m02Norm.lines[0].debitKrw, "M-02: 12-digit KRW 821012345678 in money column must survive untouched")
        assertFalse(m02Norm.lines[0].memo.contains("82-10-1234-5678"), "M-02: Hyphenated +82 phone in memo must still be scrubbed")

        // =========================================================================
        // M-03: RuleReplyCompiler SPLIT_GROSS_TO_NET_AND_VAT_10PCT propagates prior ASSIGN_COST_CENTER to VAT leg & sets supplyAmountKrw=null
        // =========================================================================
        val m03Program = RuleReplyCompiler.compile(
            entityId = entityA,
            replies = listOf(
                RatifiedRuleReply(
                    ruleId = "R-M03-1-CC",
                    predicate = RuleReplyPredicate(accountCodeEquals = "50100"),
                    actionKind = RuleReplyActionKind.ASSIGN_COST_CENTER,
                    targetCostCenter = "CC-PLANT-01",
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "원가부서 배부",
                ),
                RatifiedRuleReply(
                    ruleId = "R-M03-2-VAT",
                    predicate = RuleReplyPredicate(accountCodeEquals = "50100"),
                    actionKind = RuleReplyActionKind.SPLIT_GROSS_TO_NET_AND_VAT_10PCT,
                    vatAccountCode = "13500",
                    vatAccountName = "부가세대급금",
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "부가세 10% 분리",
                ),
            ),
        )
        val m03Input = listOf(
            NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-M03", LocalDate.of(2026, 11, 18), "50100", "상품매입", "V-01", 1_100_000L, 0L, "부가세 포함 매입"),
            NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-M03", LocalDate.of(2026, 11, 18), "25100", "외상매입금", "V-01", 0L, 1_100_000L, "외상"),
        )
        val m03Applied = RuleReplyCompiler.applyBatchDeterministic(m03Program, "RUN-M03-VAT", m03Input)
        val vatLeg = m03Applied.allOutputLines.single { it.accountCode == "13500" }
        assertEquals("CC-PLANT-01", vatLeg.costCenter, "M-03: Prior ASSIGN_COST_CENTER must propagate to emitted VAT leg")
        assertNull(vatLeg.supplyAmountKrw, "M-03: VAT-only leg must not duplicate full supplyAmountKrw")
        assertEquals(100_000L, vatLeg.debitKrw)

        // =========================================================================
        // M-04: alreadyFinalizedSameBatch stale replay does NOT advance mirror_sync_watermark to newer nowUtc!
        // =========================================================================
        val m04Date = LocalDate.of(2026, 11, 15)
        val m04BatchId = "SBS-M04-IDEM"
        val m04Bundle = SbsTransferProtocol.exportDailyBatch(
            batchId = m04BatchId,
            entityId = entityA,
            businessDate = m04Date,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(sampleSbsVoucher()),
            masterSnapshot = sampleSbsMaster(),
            nowUtc = fixedNow,
        )
        val m04Submit = writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = cfoActorA,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.m04_idem",
                occurredOn = m04Date,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf(
                    "batch_ref" to m04BatchId,
                    "manifest_sha256" to m04Bundle.manifest.manifestSha256.removePrefix("sha256:"),
                ),
                queueOutboxExportKey = "$m04BatchId-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        val m04OutboxId = assertNotNull(m04Submit.outboxId)
        val sbsSvc = SbsErpTransferService(writerPool, writeGate)
        sbsSvc.persistExportBundle(m04Bundle, outboxId = m04OutboxId)
        val m04Claim = assertNotNull(
            generateSequence { writeGate.outboxClaim(entityA, "m04-worker") }
                .take(20)
                .firstOrNull { it.outboxId == m04OutboxId },
        )
        val m04Log = m04Bundle.manifest.vouchers.mapIndexed { i, v ->
            ErpPostingLogRow("ERP-M04-$i", v.postingDate, ErpVoucherStatus.POSTED, v.debitKrw, v.creditKrw, v.lineCount, v.taggedMemo20ByteSafe)
        }
        val m04Tb = m04Bundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) }
        val tFirst = Instant.parse("2026-12-08T10:00:00Z")
        val tLaterReplay = Instant.parse("2026-12-09T23:59:59Z")
        val firstRec = sbsSvc.reconcileAndStampWatermark(
            originalManifest = m04Bundle.manifest,
            erpPostingLog = m04Log,
            erpTrialBalance = m04Tb,
            outboxClaim = m04Claim,
            nowUtc = tFirst,
        )
        assertEquals(SbsReconcileStatus.RECONCILED_CLEAN, firstRec.status)
        assertEquals(tFirst, firstRec.watermarkStampedUtc)
        val replayRec = sbsSvc.reconcileAndStampWatermark(
            originalManifest = m04Bundle.manifest,
            erpPostingLog = m04Log,
            erpTrialBalance = m04Tb,
            outboxClaim = m04Claim,
            nowUtc = tLaterReplay,
        )
        assertEquals(firstRec.reconcileId, replayRec.reconcileId, "M-04: Stale replay must return persisted reconcileId")
        assertEquals(tFirst, replayRec.watermarkStampedUtc, "M-04: Stale replay must NOT advance watermark to newer nowUtc")

        // =========================================================================
        // M-05: Typed Pair<LocalDate, String> voucher grouping prevents `:` delimiter collisions!
        // =========================================================================
        val m05Csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요
            2026-11-01,2026-11-02:V1,50100,상품매입,V-01,100000,0,콜론포함
            2026-11-01,2026-11-02:V1,25100,외상매입금,V-01,0,100000,콜론포함
            2026-11-02,V1,50100,상품매입,V-01,200000,0,둘째날
            2026-11-02,V1,25100,외상매입금,V-01,0,200000,둘째날
            2026-11-03,V1,50100,상품매입,V-01,300000,0,셋째날
            2026-11-03,V1,25100,외상매입금,V-01,0,300000,셋째날
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val m05Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("m05_colon.csv", m05Csv), localSalt, entityA)
        val m05Scan = Sw00FreeScanAnalyzer.analyze(m05Art, nowUtc = fixedNow)
        assertEquals(3, m05Scan.bouncer.totalVouchers, "M-05: 3 distinct (postingDate, voucherNo) pairs must NEVER collide on ':'")

        // =========================================================================
        // M-06: BouncerTier.RED clears financialBridge.accountNetBalancesKrw!
        // =========================================================================
        val redM06Csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요
            2026-11-10,V-RED,50100,상품매입,V-01,500000,0,불균형
            2026-11-10,V-RED,25100,외상매입금,V-01,0,400000,불균형
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val redM06Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("m06_red.csv", redM06Csv), localSalt, entityA)
        val redM06Scan = Sw00FreeScanAnalyzer.analyze(redM06Art, nowUtc = fixedNow)
        assertEquals(BouncerTier.RED, redM06Scan.bouncer.tier)
        assertTrue(redM06Scan.financialBridge.accountNetBalancesKrw.isEmpty(), "M-06: RED must clear accountNetBalancesKrw")

        // =========================================================================
        // M-07: Multi-space RRN ("850412  1234561") blocked in SBS voucher memo!
        // =========================================================================
        assertEquals(
            "ERR_RAW_PII_IN_VOUCHER_MEMO",
            assertFailsWith<OnboardingError> {
                SbsSecurityFirewall.assertZeroRawPiiInMemo("지급 850412  1234561 정산", "memo_test")
            }.code,
        )

        // =========================================================================
        // M-08: PlantIngestService has NO requireExplicitOpenPeriodRow boolean constructor parameter!
        // =========================================================================
        assertTrue(
            PlantIngestService::class.java.constructors.none { ctor ->
                ctor.parameterTypes.any { it == Boolean::class.javaPrimitiveType || it == Boolean::class.javaObjectType }
            },
            "M-08: PlantIngestService must not expose any Boolean requireExplicitOpenPeriodRow bypass parameter",
        )

        // =========================================================================
        // M-09: discoveredProfileId PII rejected; bare personal name `김철수` in CSV header scrubbed while unseen accounting headers stay intact!
        // =========================================================================
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.scrubOffline(
                    descriptor = Sw00IntakeDescriptor("m09.csv", customCsv),
                    localSalt = localSalt,
                    entityId = entityA,
                    discoveredProfileId = "BT17_01012345678",
                )
            }.code,
        )
        val headerNameCsv = """
            결표일;문서키;과목코드;과목명;상대처;차금액;대금액;김철수
            2026-11-18;K-1;50100;상품매입;V-01;100000;0;메모1
            2026-11-18;K-1;25100;외상매입금;V-01;0;100000;메모2
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val hdrNameArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("m09_hdr.csv", headerNameCsv), localSalt, entityA)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(hdrNameArt)
        val hdrNameOut = String(hdrNameArt.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(hdrNameOut.contains("김철수"), "M-09: Bare personal name 김철수 in CSV header must be scrubbed")
        for (okHdr in listOf("결표일", "문서키", "과목코드", "과목명", "상대처", "차금액", "대금액")) {
            assertTrue(hdrNameOut.contains(okHdr), "DEF-06 & M-09: Unseen accounting header '$okHdr' must remain protected")
        }
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Bt17UnseenSchemaMapper.buildZeroPiiStructuralProbe(
                    entityId = entityA,
                    inputFormat = Sw00InputFormat.CSV,
                    hygienic = Bt17UnseenSchemaMapper.HygienicTabularData(
                        headerLineNo = 1,
                        headerRowIdx = 0,
                        headers = listOf("결표일", "문서키", "과목코드", "김철수"),
                        dataRows = emptyList(),
                        headerFingerprintSha256 = "sha256:test",
                    ),
                )
            }.code,
        )

        // =========================================================================
        // M-10: MAC verified BEFORE ZIP/XML parsing in assertAirLockZeroPii!
        // =========================================================================
        val garbageNotAZip = "NOT_A_VALID_ZIP_HEADER_AT_ALL".toByteArray(StandardCharsets.UTF_8)
        val garbageSha = CanonicalJson.sha256Tagged(garbageNotAZip)
        val unauthXlsxArtifact = customArt.copy(
            fileName = "unauth_garbage.xlsx",
            inputFormat = Sw00InputFormat.XLSX,
            scrubbedBytes = garbageNotAZip,
            certificate = customArt.certificate.copy(
                inputFormat = Sw00InputFormat.XLSX,
                scrubbedOutputSha256 = garbageSha,
                sanitizedFileName = "unauth_garbage.xlsx",
                certificateSha256 = Sw00LocalPiiScrubber.computeCertificateSha256(
                    certId = customArt.certificate.certId,
                    entityId = entityA,
                    scanId = customArt.certificate.scanId,
                    inputFormat = Sw00InputFormat.XLSX,
                    erpProfile = customArt.certificate.erpProfile,
                    inputSha256 = customArt.certificate.inputSha256,
                    scrubbedOutputSha256 = garbageSha,
                    redactionCountsByKind = customArt.certificate.redactionCountsByKind,
                    totalRedactions = customArt.certificate.totalRedactions,
                    residualLeakCount = 0,
                    pipaBasis = customArt.certificate.pipaBasis,
                    issuedAtUtc = customArt.certificate.issuedAtUtc,
                    discoveredProfileId = customArt.certificate.discoveredProfileId,
                    leakFingerprintsSealSha256 = customArt.certificate.leakFingerprintsSealSha256,
                ),
            ),
        )
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> { Sw00LocalPiiScrubber.assertAirLockZeroPii(unauthXlsxArtifact) }.code,
            "M-10: Unauthenticated artifact must fail MAC check BEFORE attempting ZIP parsing",
        )

        // =========================================================================
        // M-11: PENDING excluded from missingShortRefTags, masterSnapshot.erpProfile mismatch rejected,
        //       dated row with "TOTAL" in col 1 preserved, and sw00_zero_pii_certificate.erp_profile matches cert!
        // =========================================================================
        val pendingLog = listOf(
            ErpPostingLogRow(
                erpVoucherNo = "ERP-PEND-1",
                postingDate = m04Bundle.manifest.vouchers[0].postingDate,
                status = ErpVoucherStatus.PENDING,
                debitKrw = m04Bundle.manifest.vouchers[0].debitKrw,
                creditKrw = m04Bundle.manifest.vouchers[0].creditKrw,
                lineCount = m04Bundle.manifest.vouchers[0].lineCount,
                memo = m04Bundle.manifest.vouchers[0].taggedMemo20ByteSafe,
            ),
        )
        val pendingReport = SbsTransferProtocol.reconcilePostingLog(m04Bundle.manifest, pendingLog)
        assertEquals(1, pendingReport.pendingUnapprovedTags.size)
        assertTrue(pendingReport.missingShortRefTags.isEmpty(), "M-11: PENDING tags must not be duplicated in missingShortRefTags")
        assertEquals(
            "ERR_MASTER_SNAPSHOT_PROFILE_MISMATCH",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.exportDailyBatch(
                    batchId = "SBS-M11-PROF",
                    entityId = entityA,
                    businessDate = m04Date,
                    erpProfile = SbsErpProfile.ECOUNT,
                    encoding = SbsFileEncoding.UTF8_BOM,
                    vouchers = listOf(sampleSbsVoucher()),
                    masterSnapshot = sampleSbsMaster(), // DOUZONE != ECOUNT
                )
            }.code,
        )
        val totalVoucherNoCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요
            2026-11-18,TOTAL,50100,상품매입,V-01,100000,0,정상 전표
            2026-11-18,TOTAL,25100,외상매입금,V-01,0,100000,정상 전표
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val totalArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("m11_total_vno.csv", totalVoucherNoCsv), localSalt, entityA)
        val totalNorm = Sw00ErpNormalizer.normalizeScrubbedArtifact(totalArt)
        assertEquals(2, totalNorm.lines.size, "M-11: Valid dated posting row with 'TOTAL' in col 1 must NOT be dropped as subtotal")
        // Verify sw00_zero_pii_certificate.erp_profile persists exact certificate profile even when profileOverride differs!
        val m11Svc = Sw00FreeScanService(
            writerPool = writerPool,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
            writeGate = writeGate,
        )
        val m11OverrideScan = m11Svc.executeAndPersistScan(
            artifact = totalArt,
            actor = cfoActorA,
            profileOverride = Sw00ErpProfile.ECOUNT,
            nowUtc = fixedNow,
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            conn.prepareStatement("SELECT erp_profile FROM onboarding.sw00_zero_pii_certificate WHERE cert_id = ?").use { ps ->
                ps.setObject(1, m11OverrideScan.zeroPiiCertificate.certId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(
                        m11OverrideScan.zeroPiiCertificate.effectiveProfileId(),
                        rs.getString(1),
                        "M-11: sw00_zero_pii_certificate.erp_profile must match certificate's own profile (not profileOverride)",
                    )
                }
            }
            conn.commit()
        }

        // =========================================================================
        // m-03 & m-04: detectedEncoding/nulBytesStripped MAC tamper caught; worksheet comment harvested;
        //              drill schema > 63 chars rejected!
        // =========================================================================
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(totalArt.copy(detectedEncoding = "TAMPERED-ENC"))
            }.code,
        )
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(totalArt.copy(nulBytesStripped = totalArt.nulBytesStripped + 1))
            }.code,
        )
        val sheetCommentXlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><!-- 담당자 이수 850412-1234561 --><c r="A1" t="inlineStr"><is><t>전표일자</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>이수</t></is></c></row></sheetData></worksheet>""".toByteArray(),
            ),
        )
        val wsCommentArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("m04_comment.xlsx", sheetCommentXlsx), localSalt, entityA)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(wsCommentArt)
        assertEquals(
            "ERR_G53_INVALID_DRILL_SCHEMA",
            assertFailsWith<OnboardingError> {
                OnboardingDatabaseBootstrap.executeTestEphemeralProjectionRebuildDrill(cfg, entityA, "a".repeat(64))
            }.code,
        )
    }

    @Test
    fun test12Round2BlockersG2B01ToG2B07LiveExploits() {
        val at = "\u0040"
        val testKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY

        // =========================================================================
        // G2-B01: Production Sw00LocalPiiScrubber bytecode exposes ZERO test signers / verifier key getters!
        // =========================================================================
        val scrubberClass = Sw00LocalPiiScrubber::class.java
        val forbiddenNames = listOf(
            "sealArtifactForAirLockTest",
            "DEFAULT_AIRLOCK_VERIFIER_KEY",
            "getDEFAULT_AIRLOCK_VERIFIER_KEY",
            "computeVerifierAuthMac",
            "computeLeakFingerprintsSeal",
        )
        for (m in scrubberClass.declaredMethods) {
            if (Modifier.isPublic(m.modifiers)) {
                assertFalse(
                    forbiddenNames.any { m.name.startsWith(it) },
                    "G2-B01: Production bytecode must NOT expose public method '${m.name}'",
                )
            }
        }
        for (f in scrubberClass.declaredFields) {
            if (Modifier.isPublic(f.modifiers)) {
                assertFalse(
                    forbiddenNames.any { f.name.startsWith(it) },
                    "G2-B01: Production bytecode must NOT expose public field '${f.name}'",
                )
            }
        }
        assertTrue(
            scrubberClass.declaredMethods.none { it.name.contains("sealArtifactForAirLockTest") },
            "G2-B01: sealArtifactForAirLockTest must be completely deleted from src/main",
        )

        // =========================================================================
        // G2-B02: Exact XML namespace allowlist + prefix regex blocks xmlns:김철수 & xmlns:p="http://www.w3.org/850412-..."!
        // =========================================================================
        val g2b02Xml = """<?xml version="1.0" encoding="UTF-8"?>
            <ErpExport erp="DOUZONE" xmlns:김철수="http://www.w3.org/" xmlns:p="http://www.w3.org/850412-1234561_010-9876-5432_ceo${at}evil.co.kr">
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-G2B02</VoucherNo>
                <AccountCode>50100</AccountCode>
                <AccountName>상품매입</AccountName>
                <CounterpartyCode>V-01</CounterpartyCode>
                <DebitKrw>100000</DebitKrw>
                <CreditKrw>0</CreditKrw>
                <Memo>일반 매입</Memo>
              </Line>
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-G2B02</VoucherNo>
                <AccountCode>25100</AccountCode>
                <AccountName>외상매입금</AccountName>
                <CounterpartyCode>V-01</CounterpartyCode>
                <DebitKrw>0</DebitKrw>
                <CreditKrw>100000</CreditKrw>
                <Memo>외상</Memo>
              </Line>
            </ErpExport>""".trimIndent().toByteArray(StandardCharsets.UTF_8)
        val g2b02Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2b02.xml", g2b02Xml), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g2b02Art, verifierKey = testKey)
        val g2b02Out = String(g2b02Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(g2b02Out.contains("김철수"), "G2-B02: Korean xmlns prefix must be scrubbed/removed")
        assertFalse(g2b02Out.contains("850412-1234561") || g2b02Out.contains("010-9876-5432") || g2b02Out.contains("evil.co.kr"), "G2-B02: xmlns URI PII must be scrubbed/removed")
        // Smuggling raw g2b02Xml directly into Room-1 air-lock fails closed!
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g2b02Art.copy(scrubbedBytes = g2b02Xml)),
                    verifierKey = testKey,
                )
            }.code,
        )
        // Same xmlns exploit inside XLSX worksheet is stripped by scrub AND rejected by validateScrubbedXlsxAllowlist!
        val g2b02Xlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:김철수="http://www.w3.org/" xmlns:p="http://www.w3.org/850412-1234561"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>전표일자</t></is></c></row></sheetData></worksheet>""".toByteArray(),
            ),
        )
        val g2b02XlsxArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2b02.xlsx", g2b02Xlsx), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g2b02XlsxArt, verifierKey = testKey)
        assertEquals(
            "ERR_SW00_UNSAFE_OOXML_PART",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g2b02XlsxArt.copy(scrubbedBytes = g2b02Xlsx)),
                    verifierKey = testKey,
                )
            }.code,
        )

        // =========================================================================
        // G2-B03: Direct text under <sheetData>, duplicate <v>, and <custom> under <c> scrubbed & blocked!
        // =========================================================================
        val g2b03Xlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?>
                    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                      <sheetData>900101-1234567
                        <row r="1">
                          <c r="A1" t="str"><v>전표일자</v></c>
                          <c r="B1" t="str"><v>적요</v></c>
                        </row>
                        <row r="2">
                          <c r="A2" t="str"><v>850412-1234561</v><v>2026-11-10</v></c>
                          <c r="B2" t="str"><custom>010-9876-5432</custom><v>clean</v></c>
                        </row>
                      </sheetData>
                    </worksheet>""".trimIndent().toByteArray(StandardCharsets.UTF_8),
            ),
        )
        val g2b03Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2b03.xlsx", g2b03Xlsx), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g2b03Art, verifierKey = testKey)
        assertTrue(g2b03Art.certificate.totalRedactions >= 3, "G2-B03: All 3 smuggled PII items must be accounted in totalRedactions")
        ZipInputStream(g2b03Art.scrubbedBytes.inputStream()).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                val body = String(zis.readBytes(), StandardCharsets.UTF_8)
                assertFalse(body.contains("900101-1234567") || body.contains("850412-1234561") || body.contains("010-9876-5432") || body.contains("<custom>"))
                zis.closeEntry()
            }
        }
        assertEquals(
            "ERR_SW00_UNSAFE_OOXML_PART",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g2b03Art.copy(scrubbedBytes = g2b03Xlsx)),
                    verifierKey = testKey,
                )
            }.code,
        )

        // =========================================================================
        // G2-B04: Direct text under <sst>/<si> and <rPh> phonetic runs in sharedStrings.xml scrubbed & blocked!
        // =========================================================================
        val g2b04Xlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/sharedStrings.xml" to """<?xml version="1.0" encoding="UTF-8"?>
                    <sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1">010-9876-5432<si>850412-1234561<t>상품매입</t><rPh><x>ceo${at}evil.co.kr</x></rPh></si></sst>""".trimIndent().toByteArray(StandardCharsets.UTF_8),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>""".toByteArray(),
            ),
        )
        val g2b04Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2b04.xlsx", g2b04Xlsx), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g2b04Art, verifierKey = testKey)
        assertTrue(g2b04Art.certificate.totalRedactions >= 3, "G2-B04: All 3 sharedStrings PII payloads must be scrubbed & counted")
        ZipInputStream(g2b04Art.scrubbedBytes.inputStream()).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                val body = String(zis.readBytes(), StandardCharsets.UTF_8)
                assertFalse(body.contains("010-9876-5432") || body.contains("850412-1234561") || body.contains("evil.co.kr") || body.contains("rPh"))
                zis.closeEntry()
            }
        }
        assertEquals(
            "ERR_SW00_UNSAFE_OOXML_PART",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g2b04Art.copy(scrubbedBytes = g2b04Xlsx)),
                    verifierKey = testKey,
                )
            }.code,
        )

        // =========================================================================
        // G2-B05: Nested child elements inside declared XML person tag (`<EmployeeName><span>John</span><span>Doe</span></EmployeeName>`)!
        // =========================================================================
        val g2b05Xml = """<?xml version="1.0" encoding="UTF-8"?>
            <ErpExport erp="DOUZONE">
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-G2B05</VoucherNo>
                <AccountCode>50100</AccountCode>
                <AccountName>상품매입</AccountName>
                <CounterpartyCode>V-01</CounterpartyCode>
                <DebitKrw>100000</DebitKrw>
                <CreditKrw>0</CreditKrw>
                <EmployeeName><span>John</span><span>Doe</span></EmployeeName>
                <Memo>일반 거래</Memo>
              </Line>
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-G2B05</VoucherNo>
                <AccountCode>25100</AccountCode>
                <AccountName>외상매입금</AccountName>
                <CounterpartyCode>V-01</CounterpartyCode>
                <DebitKrw>0</DebitKrw>
                <CreditKrw>100000</CreditKrw>
                <Memo>외상</Memo>
              </Line>
            </ErpExport>""".trimIndent().toByteArray(StandardCharsets.UTF_8)
        val g2b05Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2b05.xml", g2b05Xml), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g2b05Art, verifierKey = testKey)
        val g2b05Out = String(g2b05Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(g2b05Out.contains("John") || g2b05Out.contains("Doe") || g2b05Out.contains("<span>"), "G2-B05: Nested person tag must be flattened & tokenized")
        assertTrue(g2b05Out.contains("<EmployeeName>TOK_PERSON_"))
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g2b05Art.copy(scrubbedBytes = g2b05Xml)),
                    verifierKey = testKey,
                )
            }.code,
        )

        // =========================================================================
        // G2-B06 & G2-M04: 4-word & multi-space Latin name (`John  Michael  Van  Der`) scrubbed AND fingerprint-caught!
        // =========================================================================
        val g2b06Csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,담당자,적요
            2026-11-15,V-G2B06,50100,상품매입,V-01,100000,0,John Michael Van Der,Approved by John  Michael  Van  Der
            2026-11-15,V-G2B06,25100,외상매입금,V-01,0,100000,John Michael Van Der,Settled cleanly
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val g2b06Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2b06.csv", g2b06Csv), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g2b06Art, verifierKey = testKey)
        val g2b06Out = String(g2b06Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(g2b06Out.contains("John") || g2b06Out.contains("Michael") || g2b06Out.contains("Van") || g2b06Out.contains("Der"), "G2-B06: 4-word multi-space Latin name must be scrubbed across cells")
        // Smuggle 4-word multi-space Latin name back into memo (non-person column!) -> caught strictly by Room-1 HMAC fingerprint!
        val smuggled4Word = g2b06Out.replace("Settled cleanly", "Settled by John  Michael  Van  Der").toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g2b06Art.copy(scrubbedBytes = smuggled4Word)),
                    verifierKey = testKey,
                )
            }.code,
        )

        // =========================================================================
        // G2-B07: `bankTxRef = "KRW110123456789"` AND compact sole-prop BizNo `memo = "사업자 1200100015 정산"` rejected!
        // =========================================================================
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertZeroRawPiiInBankStatements(
                    listOf(Sw00BankStatementRow("KRW110123456789", LocalDate.of(2026, 11, 15), "V-01", 0L, 100_000L, "출금")),
                )
            }.code,
        )
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertZeroRawPiiInBankStatements(
                    listOf(Sw00BankStatementRow("BNK-G2B07", LocalDate.of(2026, 11, 15), "V-01", 0L, 100_000L, "사업자 1200100015 정산")),
                )
            }.code,
        )
    }

    @Test
    fun test13Round2MajorsG2M01ToG2M11AndMinorsG2m01ToG2m05LivePg18() {
        val testKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY

        // =========================================================================
        // G2-M01: Benign mixed-content XML `<Vouchers>note<Voucher><Memo>clean</Memo></Voucher></Vouchers>` preserves subtree!
        // =========================================================================
        val mixedXml = """<?xml version="1.0" encoding="UTF-8"?>
            <ErpExport erp="DOUZONE">
              <Vouchers>note<Voucher><Memo>clean</Memo></Voucher></Vouchers>
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-M01</VoucherNo>
                <AccountCode>50100</AccountCode>
                <AccountName>상품매입</AccountName>
                <CounterpartyCode>V-01</CounterpartyCode>
                <DebitKrw>100000</DebitKrw>
                <CreditKrw>0</CreditKrw>
                <Memo>clean</Memo>
              </Line>
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-M01</VoucherNo>
                <AccountCode>25100</AccountCode>
                <AccountName>외상매입금</AccountName>
                <CounterpartyCode>V-01</CounterpartyCode>
                <DebitKrw>0</DebitKrw>
                <CreditKrw>100000</CreditKrw>
                <Memo>clean</Memo>
              </Line>
            </ErpExport>""".trimIndent().toByteArray(StandardCharsets.UTF_8)
        val mixedArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2m01_mixed.xml", mixedXml), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(mixedArt, verifierKey = testKey)
        val mixedOut = String(mixedArt.scrubbedBytes, StandardCharsets.UTF_8)
        assertTrue(
            mixedOut.contains("<Voucher><Memo>clean</Memo></Voucher>"),
            "G2-M01: Benign mixed-content XML container must preserve child <Voucher><Memo>clean</Memo></Voucher> subtree",
        )

        // =========================================================================
        // G2-M02: Backslash & leading-slash ZIP paths rejected consistently across firewall & allowlist!
        // =========================================================================
        assertFalse(Sw00LocalPiiScrubber.isAllowedOoxmlPartPath("""xl\worksheets\sheet1.xml"""))
        assertFalse(Sw00LocalPiiScrubber.isAllowedOoxmlPartPath("/xl/worksheets/sheet1.xml"))
        val backslashZip = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>""".toByteArray(),
                """xl\worksheets\sheet1.xml""" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>""".toByteArray(),
            ),
        )
        assertEquals(
            "ERR_SW00_ZIP_PATH_TRAVERSAL",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2m02_backslash.xlsx", backslashZip), localSalt, entityA)
            }.code,
        )

        // =========================================================================
        // G2-M03: XML maxElementDepth=128 blocks 200-deep recursive nesting DoS cleanly!
        // =========================================================================
        val deepXml = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>" + "<a>".repeat(200) + "x" + "</a>".repeat(200)).toByteArray(StandardCharsets.UTF_8)
        assertFailsWith<org.xml.sax.SAXParseException> {
            Sw00LocalPiiScrubber.parseXmlHardened(deepXml)
        }

        // =========================================================================
        // G2-M05: Constructor-only defensively copied verifierKey (no method-level override on services)!
        // =========================================================================
        for (m in Sw00FreeScanService::class.java.declaredMethods.filter { it.name == "executeAndPersistScan" }) {
            assertTrue(
                m.parameterTypes.none { it == ByteArray::class.java },
                "G2-M05: Sw00FreeScanService.executeAndPersistScan must not accept method-level ByteArray verifierKey override",
            )
        }
        for (m in Bt17UnseenSchemaService::class.java.declaredMethods.filter { it.name == "discoverFreezeAndMap" }) {
            assertTrue(
                m.parameterTypes.none { it == ByteArray::class.java },
                "G2-M05: Bt17UnseenSchemaService.discoverFreezeAndMap must not accept method-level ByteArray verifierKey override",
            )
        }
        val mutableKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val keySnapshot = mutableKey.copyOf()
        val defCopySvc = Sw00FreeScanService(
            writerPool = writerPool,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
            writeGate = writeGate,
            verifierKey = mutableKey,
        )
        // Zero out caller's array after construction — service's defensive copy must remain intact!
        mutableKey.fill(0)
        val defCopyCsv = "전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요\n2026-11-18,V-DC1,50100,상품매입,V-01,100000,0,방어복사\n2026-11-18,V-DC1,25100,외상매입금,V-01,0,100000,방어복사".toByteArray()
        val defCopyArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2m05.csv", defCopyCsv), localSalt, entityA, verifierKey = keySnapshot)
        val defCopyScan = defCopySvc.executeAndPersistScan(defCopyArt, actor = cfoActorA, nowUtc = fixedNow)
        assertEquals(BouncerTier.GREEN, defCopyScan.bouncer.tier)

        // =========================================================================
        // G2-M06: Missing parent scan_id in fn_enforce_sw00_finding_zero_on_red raises SQLSTATE 23503!
        // =========================================================================
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            val spMissing = conn.setSavepoint("sp_g2m06")
            val err = assertFailsWith<PSQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sw00_diagnostic_finding (
                        finding_id, scan_id, entity_id, workflow_row_no, workflow_code, reporting_tier,
                        source_doc_id, amount_krw, detail_json, created_at_utc
                    ) VALUES (?, ?, ?, 4, 'WF04_DUP', 'TIER1_SETTLED_HARD_WON',
                              'DOC-MISSING', 500000, '{}'::jsonb, now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setObject(2, UUID.randomUUID()) // nonexistent scan_id
                    ps.setString(3, entityA.value)
                    ps.executeUpdate()
                }
            }
            assertEquals("23503", err.sqlState, "G2-M06: Missing parent scan_id must fail closed with SQLSTATE 23503")
            assertTrue(err.message?.contains("ERR_SW00_SCAN_NOT_FOUND") == true, "G2-M06: Trigger guard must raise ERR_SW00_SCAN_NOT_FOUND")
            conn.rollback(spMissing)
            conn.rollback()
        }

        // =========================================================================
        // G2-M07: Live PG 18.7 concurrent REPEATABLE READ B-tree uniqueness + v005_unique_enforced downgrade lock!
        // =========================================================================
        val raceFp = "sha256:g2m07-rr-${UUID.randomUUID()}"
        val exec = Executors.newFixedThreadPool(2)
        try {
            val bothStarted = CountDownLatch(2)
            val tx1Inserted = CountDownLatch(1)
            val tx1Commit = CountDownLatch(1)

            val f1 = exec.submit<String> {
                DriverManager.getConnection(cfg.jdbcUrl(), cfg.writerRole, cfg.writerPassword).use { conn ->
                    conn.autoCommit = false
                    conn.transactionIsolation = Connection.TRANSACTION_REPEATABLE_READ
                    OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
                    // Start REPEATABLE READ snapshot before either inserts!
                    conn.createStatement().use { it.executeQuery("SELECT 1").use { rs -> rs.next() } }
                    bothStarted.countDown()
                    assertTrue(bothStarted.await(10, TimeUnit.SECONDS))
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.bt17_discovered_mapper (
                            mapper_id, entity_id, erp_profile, input_format, header_fingerprint_sha256,
                            discovery_provider_id, column_map_json, mapper_sha256, frozen_at_utc, v005_unique_enforced
                        ) VALUES (?, ?, 'BT17_RR_A', 'CSV', ?, 'RR_P1', '{"date":0}'::jsonb, 'sha256:rra', now(), FALSE)
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, entityA.value)
                        ps.setString(3, raceFp)
                        ps.executeUpdate()
                    }
                    tx1Inserted.countDown()
                    assertTrue(tx1Commit.await(10, TimeUnit.SECONDS))
                    conn.commit()
                    "COMMITTED"
                }
            }
            val f2 = exec.submit<String> {
                DriverManager.getConnection(cfg.jdbcUrl(), cfg.writerRole, cfg.writerPassword).use { conn ->
                    conn.autoCommit = false
                    conn.transactionIsolation = Connection.TRANSACTION_REPEATABLE_READ
                    OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
                    // Take REPEATABLE READ snapshot BEFORE tx1 inserts so SELECT-based checks would be blind!
                    conn.createStatement().use { it.executeQuery("SELECT 1").use { rs -> rs.next() } }
                    bothStarted.countDown()
                    assertTrue(bothStarted.await(10, TimeUnit.SECONDS))
                    assertTrue(tx1Inserted.await(10, TimeUnit.SECONDS))
                    // Schedule tx1 commit shortly after tx2 blocks on B-tree unique index lock!
                    val commitTimer = Thread {
                        Thread.sleep(150)
                        tx1Commit.countDown()
                    }.apply { start() }
                    try {
                        conn.prepareStatement(
                            """
                            INSERT INTO onboarding.bt17_discovered_mapper (
                                mapper_id, entity_id, erp_profile, input_format, header_fingerprint_sha256,
                                discovery_provider_id, column_map_json, mapper_sha256, frozen_at_utc, v005_unique_enforced
                            ) VALUES (?, ?, 'BT17_RR_B', 'CSV', ?, 'RR_P2', '{"date":0}'::jsonb, 'sha256:rrb', now(), FALSE)
                            """.trimIndent(),
                        ).use { ps ->
                            ps.setObject(1, UUID.randomUUID())
                            ps.setString(2, entityA.value)
                            ps.setString(3, raceFp)
                            ps.executeUpdate()
                        }
                        conn.commit()
                        "UNEXPECTED_COMMIT"
                    } catch (e: PSQLException) {
                        runCatching { conn.rollback() }
                        e.sqlState ?: "NO_SQLSTATE"
                    } finally {
                        commitTimer.join(5000)
                    }
                }
            }
            assertEquals("COMMITTED", f1.get(15, TimeUnit.SECONDS))
            assertEquals("23505", f2.get(15, TimeUnit.SECONDS), "G2-M07: Concurrent REPEATABLE READ duplicate insert MUST fail with SQLSTATE 23505 via B-tree partial unique index (even if caller passes v005_unique_enforced=FALSE)")

            // Companion live REPEATABLE READ concurrent race on onboarding.sbs_export_batch.outbox_id (B-tree partial unique index)!
            val rrBatchBase = "SBS-G2M07-RR-${UUID.randomUUID().toString().take(8)}"
            val rrOutboxSubmit = writeGate.submit(
                SubmitBundle(
                    entityId = entityA,
                    actor = cfoActorA,
                    packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                    moduleId = "SBS_TRANSFER",
                    recordType = "sbs.g2m07_rr_outbox",
                    occurredOn = LocalDate.of(2026, 11, 15),
                    attributedPeriod = PeriodId("2026-11"),
                    compartmentId = "FINANCE",
                    payload = mapOf("batch_id" to rrBatchBase, "manifest_sha256" to "rr-manifest"),
                    queueOutboxExportKey = "$rrBatchBase-KEY",
                    queueOutboxChannel = "SBS_ERP_FILE",
                ),
            )
            val rrOutboxId = assertNotNull(rrOutboxSubmit.outboxId)
            val sbsBothStarted = CountDownLatch(2)
            val sbsTx1Inserted = CountDownLatch(1)
            val sbsTx1Commit = CountDownLatch(1)
            val sf1 = exec.submit<String> {
                DriverManager.getConnection(cfg.jdbcUrl(), cfg.writerRole, cfg.writerPassword).use { conn ->
                    conn.autoCommit = false
                    conn.transactionIsolation = Connection.TRANSACTION_REPEATABLE_READ
                    OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
                    conn.createStatement().use { it.executeQuery("SELECT 1").use { rs -> rs.next() } }
                    sbsBothStarted.countDown()
                    assertTrue(sbsBothStarted.await(10, TimeUnit.SECONDS))
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.sbs_export_batch (
                            batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                            voucher_count, line_count, total_debit_krw, total_credit_krw,
                            payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc, v005_unique_enforced
                        ) VALUES (?, ?, DATE '2026-11-15', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                                  1, 2, 1000000, 1000000, 'sha256:p1', 'sha256:rr-manifest', '{}'::jsonb, ?, now(), FALSE)
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, rrBatchBase)
                        ps.setString(2, entityA.value)
                        ps.setObject(3, rrOutboxId)
                        ps.executeUpdate()
                    }
                    sbsTx1Inserted.countDown()
                    assertTrue(sbsTx1Commit.await(10, TimeUnit.SECONDS))
                    conn.commit()
                    "COMMITTED"
                }
            }
            val sf2 = exec.submit<String> {
                DriverManager.getConnection(cfg.jdbcUrl(), cfg.writerRole, cfg.writerPassword).use { conn ->
                    conn.autoCommit = false
                    conn.transactionIsolation = Connection.TRANSACTION_REPEATABLE_READ
                    OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
                    conn.createStatement().use { it.executeQuery("SELECT 1").use { rs -> rs.next() } }
                    sbsBothStarted.countDown()
                    assertTrue(sbsBothStarted.await(10, TimeUnit.SECONDS))
                    assertTrue(sbsTx1Inserted.await(10, TimeUnit.SECONDS))
                    val commitTimer = Thread {
                        Thread.sleep(150)
                        sbsTx1Commit.countDown()
                    }.apply { start() }
                    try {
                        conn.prepareStatement(
                            """
                            INSERT INTO onboarding.sbs_export_batch (
                                batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                                voucher_count, line_count, total_debit_krw, total_credit_krw,
                                payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc, v005_unique_enforced
                            ) VALUES (?, ?, DATE '2026-11-15', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                                      1, 2, 1000000, 1000000, 'sha256:p2', 'sha256:rr-manifest', '{}'::jsonb, ?, now(), FALSE)
                            """.trimIndent(),
                        ).use { ps ->
                            ps.setString(1, "$rrBatchBase-KEY")
                            ps.setString(2, entityA.value)
                            ps.setObject(3, rrOutboxId)
                            ps.executeUpdate()
                        }
                        conn.commit()
                        "UNEXPECTED_COMMIT"
                    } catch (e: PSQLException) {
                        runCatching { conn.rollback() }
                        e.sqlState ?: "NO_SQLSTATE"
                    } finally {
                        commitTimer.join(5000)
                    }
                }
            }
            assertEquals("COMMITTED", sf1.get(15, TimeUnit.SECONDS))
            assertEquals("23505", sf2.get(15, TimeUnit.SECONDS), "G2-M07: Concurrent REPEATABLE READ duplicate sbs_export_batch.outbox_id MUST fail with SQLSTATE 23505")
        } finally {
            exec.shutdownNow()
        }

        // =========================================================================
        // G2-M08: Shorter sibling batch_id hijack & missing linked_event manifest_sha256 rejected!
        // =========================================================================
        val bizDate = LocalDate.of(2026, 11, 15)
        val sbsSvc = SbsErpTransferService(writerPool, writeGate)
        val shortBatch = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-20261206",
            entityId = entityA,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(sampleSbsVoucher()),
            masterSnapshot = sampleSbsMaster(),
            nowUtc = fixedNow,
        )
        val siblingSubmit = writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = cfoActorA,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.g2m08_sibling",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf(
                    "batch_id" to "SBS-20261206-INIT",
                    "manifest_sha256" to shortBatch.manifest.manifestSha256.removePrefix("sha256:"),
                ),
                queueOutboxExportKey = "SBS-20261206-INIT-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        assertEquals(
            "ERR_OUTBOX_BATCH_KEY_MISMATCH",
            assertFailsWith<OnboardingError> {
                sbsSvc.persistExportBundle(shortBatch, outboxId = assertNotNull(siblingSubmit.outboxId))
            }.code,
        )
        // Outbox whose linked event omits manifest_sha256 fails closed in BOTH service AND V005 trigger!
        val missingDigestSubmit = writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = cfoActorA,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.g2m08_nodigest",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf("batch_id" to "SBS-20261206"),
                queueOutboxExportKey = "SBS-20261206-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        assertEquals(
            "ERR_BATCH_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                sbsSvc.persistExportBundle(shortBatch, outboxId = assertNotNull(missingDigestSubmit.outboxId))
            }.code,
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            val spNoDig = conn.setSavepoint("sp_g2m08_nodig")
            val trigErr = assertFailsWith<PSQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sbs_export_batch (
                        batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                        voucher_count, line_count, total_debit_krw, total_credit_krw,
                        payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc
                    ) VALUES ('SBS-20261206', ?, DATE '2026-11-15', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                              1, 2, 1000000, 1000000, 'sha256:p', ?, '{}'::jsonb, ?, now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityA.value)
                    ps.setString(2, shortBatch.manifest.manifestSha256)
                    ps.setObject(3, missingDigestSubmit.outboxId)
                    ps.executeUpdate()
                }
            }
            assertEquals("23514", trigErr.sqlState, "G2-M08: V005 trigger must block linked event missing manifest_sha256")
            conn.rollback(spNoDig)
            conn.rollback()
        }

        // =========================================================================
        // G2-M09: Duplicate voucherIdempotencyKey inside same exportDailyBatch rejected!
        // =========================================================================
        val dupVoucher = sampleSbsVoucher()
        assertEquals(
            "ERR_SBS_DUPLICATE_VOUCHER_IN_BATCH",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.exportDailyBatch(
                    batchId = "SBS-G2M09-DUP",
                    entityId = entityA,
                    businessDate = bizDate,
                    erpProfile = SbsErpProfile.DOUZONE,
                    encoding = SbsFileEncoding.UTF8_BOM,
                    vouchers = listOf(dupVoucher, dupVoucher),
                    masterSnapshot = sampleSbsMaster(),
                )
            }.code,
        )

        // =========================================================================
        // G2-M10: RuleReplyCompiler sets vatAmountKrw=null on VAT leg AND propagates post-split ASSIGN_COST_CENTER!
        // =========================================================================
        val g2m10Program = RuleReplyCompiler.compile(
            entityId = entityA,
            replies = listOf(
                RatifiedRuleReply(
                    ruleId = "R-G2M10-1-SPLIT",
                    predicate = RuleReplyPredicate(accountCodeEquals = "50100"),
                    actionKind = RuleReplyActionKind.SPLIT_GROSS_TO_NET_AND_VAT_10PCT,
                    vatAccountCode = "13500",
                    vatAccountName = "부가세대급금",
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "선행 부가세 분리",
                ),
                RatifiedRuleReply(
                    ruleId = "R-G2M10-2-POST-CC",
                    predicate = RuleReplyPredicate(accountCodeEquals = "50100"),
                    actionKind = RuleReplyActionKind.ASSIGN_COST_CENTER,
                    targetCostCenter = "CC-POST-SPLIT",
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "후행 코스트센터 지정",
                ),
            ),
        )
        val g2m10Out = RuleReplyCompiler.applyBatchDeterministic(
            g2m10Program,
            "RUN-G2M10",
            listOf(
                NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-G2M10", bizDate, "50100", "상품매입", "V-01", 1_100_000L, 0L, "매입"),
                NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-G2M10", bizDate, "25100", "외상매입금", "V-01", 0L, 1_100_000L, "외상"),
            ),
        )
        val g2m10Vat = g2m10Out.allOutputLines.single { it.accountCode == "13500" }
        assertNull(g2m10Vat.supplyAmountKrw, "G2-M10: Emitted VAT leg must have supplyAmountKrw == null")
        assertNull(g2m10Vat.vatAmountKrw, "G2-M10: Emitted VAT leg must have vatAmountKrw == null to prevent double-counted metadata")
        assertEquals("CC-POST-SPLIT", g2m10Vat.costCenter, "G2-M10: Post-split ASSIGN_COST_CENTER must sync onto emitted VAT leg")

        // =========================================================================
        // G2-M11: Unparseable optional dates fail closed; default asOfDate derived from nowUtc in Asia/Seoul!
        // =========================================================================
        val badDueCsv = "전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,만기일,적요\n2026-11-15,V-BD,10800,외상매출금,C-01,500000,0,not-a-date,매출\n2026-11-15,V-BD,40100,상품매출,C-01,0,500000,,매출".toByteArray()
        val badDueArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2m11_bad_date.csv", badDueCsv), localSalt, entityA)
        assertEquals(
            "ERR_SW00_INVALID_DATE",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.normalizeScrubbedArtifact(badDueArt) }.code,
        )
        val overdueArCsv = "전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,만기일,적요\n2026-11-15,V-AR1,10800,외상매출금,C-01,500000,0,2026-12-10,외상매출\n2026-11-15,V-AR1,40100,상품매출,C-01,0,500000,,외상매출".toByteArray()
        val overdueArArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2m11_ar.csv", overdueArCsv), localSalt, entityA)
        // Before dueDate (2026-12-09 KST) -> NOT overdue!
        val beforeDueScan = Sw00FreeScanAnalyzer.analyze(overdueArArt, nowUtc = Instant.parse("2026-12-09T14:00:00Z"))
        assertTrue(beforeDueScan.findings.none { it.workflowRowNo == 14 }, "G2-M11: 2026-12-09 KST must not flag dueDate=2026-12-10 as overdue")
        // After dueDate (2026-12-20 KST) -> flagged overdue WF14 (previously missed if hardcoded 2026-12-05!)
        val afterDueScan = Sw00FreeScanAnalyzer.analyze(overdueArArt, nowUtc = Instant.parse("2026-12-20T00:00:00Z"))
        assertTrue(afterDueScan.findings.any { it.workflowRowNo == 14 }, "G2-M11: Default asOfDate from nowUtc (2026-12-20 KST) must flag dueDate=2026-12-10 as overdue")

        // =========================================================================
        // G2-m01..m05: Trimmed <v> 0 </v>, `.00` bank col scrubbing, UTF-8 BOM + invalid UTF-8 fail-closed,
        //              deterministic BT-17 mapper tie-breaker, and SqlMigrationBootstrap stream safety!
        // =========================================================================
        // G2-m01: <v> 0 </v> trims cleanly across scrubber + normalizer.
        val paddedVIdxXlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/sharedStrings.xml" to """<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2"><si><t>상품매입</t></si><si><t>외상매입금</t></si></sst>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="str"><v>전표일자</v></c><c r="B1" t="str"><v>전표번호</v></c><c r="C1" t="str"><v>계정코드</v></c><c r="D1" t="str"><v>계정과목</v></c><c r="E1" t="str"><v>거래처코드</v></c><c r="F1" t="str"><v>차변</v></c><c r="G1" t="str"><v>대변</v></c><c r="H1" t="str"><v>적요</v></c></row><row r="2"><c r="A2" t="str"><v>2026-11-15</v></c><c r="B2" t="str"><v>V-TRIM</v></c><c r="C2" t="str"><v>50100</v></c><c r="D2" t="s"><v> 0 </v></c><c r="E2" t="str"><v>V-01</v></c><c r="F2"><v>100000</v></c><c r="G2"><v>0</v></c><c r="H2" t="str"><v>정상</v></c></row><row r="3"><c r="A3" t="str"><v>2026-11-15</v></c><c r="B3" t="str"><v>V-TRIM</v></c><c r="C3" t="str"><v>25100</v></c><c r="D3" t="s"><v> 1 </v></c><c r="E3" t="str"><v>V-01</v></c><c r="F3"><v>0</v></c><c r="G3"><v>100000</v></c><c r="H3" t="str"><v>정상</v></c></row></sheetData></worksheet>""".toByteArray(),
            ),
        )
        val paddedVArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2m01_trim.xlsx", paddedVIdxXlsx), localSalt, entityA)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(paddedVArt)
        val paddedVNorm = Sw00ErpNormalizer.normalizeScrubbedArtifact(paddedVArt)
        assertEquals("상품매입", paddedVNorm.lines[0].accountName, "G2-m01: Padded <v> 0 </v> must resolve cleanly to sharedString[0]")

        // G2-m02: `.00` trailing zero fractional bank account in bank column scrubbed!
        val bankDecCsv = "전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,입금계좌,적요\n2026-11-15,V-BD2,50100,상품매입,V-01,100000,0,110123456789.00,계좌입금\n2026-11-15,V-BD2,25100,외상매입금,V-01,0,100000,,외상".toByteArray()
        val bankDecArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g2m02_bank00.csv", bankDecCsv), localSalt, entityA)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(bankDecArt)
        val bankDecOut = String(bankDecArt.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(bankDecOut.contains("110123456789"), "G2-m02: Bank column 110123456789.00 must be scrubbed")

        // G2-m03: UTF-8 BOM + invalid UTF-8 bytes fails closed with ERR_ENCODING_CORRUPT (no silent CP949 fallback)!
        val badBomUtf8 = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte(), 0xB0.toByte(), 0xA1.toByte())
        assertEquals(
            "ERR_ENCODING_CORRUPT",
            assertFailsWith<OnboardingError> { Sw00LocalPiiScrubber.decodeFlatTextStrict(badBomUtf8) }.code,
        )
    }

    private fun buildRawZipWithDuplicateEntries(entries: List<Pair<String, ByteArray>>): ByteArray {
        // Raw STORED ZIP builder preserving exact entry order including exact duplicate entry names
        // (Java's ZipOutputStream rejects duplicate names at creation time, whereas real attackers craft raw ZIPs).
        val baos = ByteArrayOutputStream()
        fun writeU16(out: ByteArrayOutputStream, v: Int) {
            out.write(v and 0xFF)
            out.write((v ushr 8) and 0xFF)
        }
        fun writeU32(out: ByteArrayOutputStream, v: Long) {
            out.write((v and 0xFF).toInt())
            out.write(((v ushr 8) and 0xFF).toInt())
            out.write(((v ushr 16) and 0xFF).toInt())
            out.write(((v ushr 24) and 0xFF).toInt())
        }
        val centralDir = ByteArrayOutputStream()
        for ((name, data) in entries) {
            val nameBytes = name.toByteArray(StandardCharsets.UTF_8)
            val crc = java.util.zip.CRC32().apply { update(data) }.value
            val offset = baos.size().toLong()
            // Local file header
            writeU32(baos, 0x04034B50L)
            writeU16(baos, 20) // version needed
            writeU16(baos, 0)  // flags
            writeU16(baos, 0)  // compression = STORED
            writeU16(baos, 0)  // mod time
            writeU16(baos, 0)  // mod date
            writeU32(baos, crc)
            writeU32(baos, data.size.toLong())
            writeU32(baos, data.size.toLong())
            writeU16(baos, nameBytes.size)
            writeU16(baos, 0)  // extra len
            baos.write(nameBytes)
            baos.write(data)
            // Central directory entry
            writeU32(centralDir, 0x02014B50L)
            writeU16(centralDir, 20)
            writeU16(centralDir, 20)
            writeU16(centralDir, 0)
            writeU16(centralDir, 0)
            writeU16(centralDir, 0)
            writeU16(centralDir, 0)
            writeU32(centralDir, crc)
            writeU32(centralDir, data.size.toLong())
            writeU32(centralDir, data.size.toLong())
            writeU16(centralDir, nameBytes.size)
            writeU16(centralDir, 0)
            writeU16(centralDir, 0)
            writeU16(centralDir, 0)
            writeU16(centralDir, 0)
            writeU32(centralDir, 0)
            writeU32(centralDir, offset)
            centralDir.write(nameBytes)
        }
        val cdOffset = baos.size().toLong()
        val cdBytes = centralDir.toByteArray()
        baos.write(cdBytes)
        // End of central directory
        writeU32(baos, 0x06054B50L)
        writeU16(baos, 0)
        writeU16(baos, 0)
        writeU16(baos, entries.size)
        writeU16(baos, entries.size)
        writeU32(baos, cdBytes.size.toLong())
        writeU32(baos, cdOffset)
        writeU16(baos, 0)
        return baos.toByteArray()
    }

    @Test
    fun test14Round3BlockersG3B01ToG3B08LiveExploits() {
        val at = "\u0040"
        val testKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY
        val bizDate = LocalDate.of(2026, 11, 15)

        // =========================================================================
        // G3-B01: Case-variant <SheetData>홍길동 850412-1234561</SheetData> scrubbed, stripped & air-lock rejected!
        // =========================================================================
        val g3b01Xlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?>
                    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                      <SheetData>홍길동 850412-1234561</SheetData>
                      <sheetData>
                        <row r="1"><c r="A1" t="str"><v>전표일자</v></c><c r="B1" t="str"><v>전표번호</v></c><c r="C1" t="str"><v>계정코드</v></c><c r="D1" t="str"><v>차변</v></c><c r="E1" t="str"><v>대변</v></c></row>
                        <row r="2"><c r="A2" t="str"><v>2026-11-15</v></c><c r="B2" t="str"><v>V-G3B01</v></c><c r="C2" t="str"><v>50100</v></c><c r="D2"><v>100000</v></c><c r="E2"><v>0</v></c></row>
                      </sheetData>
                    </worksheet>""".trimIndent().toByteArray(StandardCharsets.UTF_8),
            ),
        )
        val g3b01Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3b01.xlsx", g3b01Xlsx), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g3b01Art, verifierKey = testKey)
        assertTrue(g3b01Art.certificate.totalRedactions >= 2, "G3-B01: PII inside <SheetData> must be accounted & stripped")
        assertEquals(
            "ERR_SW00_UNSAFE_OOXML_PART",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g3b01Art.copy(scrubbedBytes = g3b01Xlsx)),
                    verifierKey = testKey,
                )
            }.code,
        )

        // =========================================================================
        // G3-B02: Supplementary invisible Unicode Mn/Cf (U+E0100, U+E0020) stripped via code-point loop!
        // =========================================================================
        val vsSupp = String(Character.toChars(0xE0100))
        val tagSpace = String(Character.toChars(0xE0020))
        val g3b02Csv = ("전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요\n" +
            "2026-11-15,V-G3B02,50100,상품매입,V-01,100000,0,식별 850412${vsSupp}-${tagSpace}1234561 연락 010${vsSupp}-9876-5432\n" +
            "2026-11-15,V-G3B02,25100,외상매입금,V-01,0,100000,외상").toByteArray(StandardCharsets.UTF_8)
        val g3b02Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3b02.csv", g3b02Csv), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g3b02Art, verifierKey = testKey)
        val g3b02Out = String(g3b02Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(g3b02Out.contains("850412") || g3b02Out.contains("1234561") || g3b02Out.contains("9876"), "G3-B02: Supplementary invisible chars must not bypass RRN/phone scrubbing")
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g3b02Art.copy(scrubbedBytes = g3b02Csv)),
                    verifierKey = testKey,
                )
            }.code,
        )

        // =========================================================================
        // G3-B03: Depth>=2 inline mixed-content XML scrubbed, flattened, and rejected by Room-1 air-lock!
        // =========================================================================
        val g3b03Xml = """<?xml version="1.0" encoding="UTF-8"?>
            <ErpExport erp="DOUZONE">
              <Contact>sample<em><b>&#64;example.invalid</b></em></Contact>
              <OtherTag>850412<span><b>-1234561</b></span></OtherTag>
              <SplitInline><span>850412</span><span><b>-1234561</b></span></SplitInline>
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-G3B03</VoucherNo>
                <AccountCode>50100</AccountCode>
                <AccountName>상품매입</AccountName>
                <CounterpartyCode>V-01</CounterpartyCode>
                <DebitKrw>100000</DebitKrw>
                <CreditKrw>0</CreditKrw>
                <Memo>정상 매입</Memo>
              </Line>
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-G3B03</VoucherNo>
                <AccountCode>25100</AccountCode>
                <AccountName>외상매입금</AccountName>
                <CounterpartyCode>V-01</CounterpartyCode>
                <DebitKrw>0</DebitKrw>
                <CreditKrw>100000</CreditKrw>
                <Memo>외상</Memo>
              </Line>
            </ErpExport>""".trimIndent().toByteArray(StandardCharsets.UTF_8)
        val g3b03Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3b03.xml", g3b03Xml), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g3b03Art, verifierKey = testKey)
        val g3b03Out = String(g3b03Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(g3b03Out.contains("example.invalid") || g3b03Out.contains("850412") || g3b03Out.contains("1234561"), "G3-B03: Depth>=2 inline mixed-content XML must be flattened & scrubbed")
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g3b03Art.copy(scrubbedBytes = g3b03Xml)),
                    verifierKey = testKey,
                )
            }.code,
        )

        // =========================================================================
        // G3-B04: Duplicate exact/case-colliding ZIP entries & 13-digit sheet filename smuggling rejected!
        // =========================================================================
        val cleanSheetXml = """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="str"><v>전표일자</v></c><c r="B1" t="str"><v>전표번호</v></c><c r="C1" t="str"><v>계정코드</v></c><c r="D1" t="str"><v>차변</v></c><c r="E1" t="str"><v>대변</v></c></row><row r="2"><c r="A2" t="str"><v>2026-11-15</v></c><c r="B2" t="str"><v>V-1</v></c><c r="C2" t="str"><v>50100</v></c><c r="D2"><v>100000</v></c><c r="E2"><v>0</v></c></row></sheetData></worksheet>""".toByteArray()
        val piiSheetXml = """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="str"><v>850412-1234561</v></c></row></sheetData></worksheet>""".toByteArray()
        val baseWbParts = listOf(
            "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
            "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
            "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
        )
        // (a) Exact duplicate xl/worksheets/sheet1.xml
        val dupExactXlsx = buildRawZipWithDuplicateEntries(
            baseWbParts + listOf("xl/worksheets/sheet1.xml" to piiSheetXml, "xl/worksheets/sheet1.xml" to cleanSheetXml),
        )
        assertEquals(
            "ERR_SW00_DUPLICATE_ZIP_ENTRY",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3b04_dup.xlsx", dupExactXlsx), localSalt, entityA, verifierKey = testKey)
            }.code,
        )
        assertEquals(
            "ERR_SW00_DUPLICATE_ZIP_ENTRY",
            assertFailsWith<OnboardingError> {
                Sw00ErpNormalizer.readXlsxAllRowsWithMetaInternal(dupExactXlsx)
            }.code,
        )
        // (b) Case-colliding xl/sharedStrings.xml vs xl/sharedstrings.xml
        val caseCollideXlsx = buildRawZipWithDuplicateEntries(
            baseWbParts + listOf(
                "xl/worksheets/sheet1.xml" to cleanSheetXml,
                "xl/sharedStrings.xml" to """<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>850412-1234561</t></si></sst>""".toByteArray(),
                "xl/sharedstrings.xml" to """<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>clean</t></si></sst>""".toByteArray(),
            ),
        )
        assertEquals(
            "ERR_SW00_DUPLICATE_ZIP_ENTRY",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3b04_case.xlsx", caseCollideXlsx), localSalt, entityA, verifierKey = testKey)
            }.code,
        )
        // (c) 13-digit RRN smuggled in ZIP entry name xl/worksheets/sheet8504121234561.xml
        val rrnNameXlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet8504121234561.xml"/></Relationships>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to cleanSheetXml,
                "xl/worksheets/sheet8504121234561.xml" to cleanSheetXml,
            ),
        )
        val rrnNameArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3b04_rrn_name.xlsx", rrnNameXlsx), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(rrnNameArt, verifierKey = testKey)
        assertFalse(String(rrnNameArt.scrubbedBytes, StandardCharsets.ISO_8859_1).contains("8504121234561"), "G3-B04(c): 13-digit sheet filename must be stripped from ZIP & .rels")
        assertEquals(
            "ERR_SW00_UNSAFE_OOXML_PART",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(rrnNameArt.copy(scrubbedBytes = rrnNameXlsx)),
                    verifierKey = testKey,
                )
            }.code,
        )

        // =========================================================================
        // G3-B05(a)-(e): <rPh> ruby text, accented+curly-apostrophe Latin, app.xml <Manager>,
        //                CSV 은행거래번호/bank_tx_ref compact bank/sole-prop, and 독고 민수 / 동방 민수!
        // =========================================================================
        // (a) & (c): <rPh><t>ジェーン</t></rPh> + docProps/core.xml + docProps/app.xml <Manager>
        val g3b05Xlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "docProps/core.xml" to """<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Jane Example</dc:creator></cp:coreProperties>""".toByteArray(),
                "docProps/app.xml" to """<?xml version="1.0" encoding="UTF-8"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Manager>Jane Example</Manager></Properties>""".toByteArray(),
                "xl/sharedStrings.xml" to """<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2"><si><t>Jane Example</t><rPh sb="0" eb="12"><t>ジェーン</t></rPh></si><si><t>Élodie Anne-Marie D’Costa Smith</t></si></sst>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?>
                    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
                      <row r="1"><c r="A1" t="str"><v>전표일자</v></c><c r="B1" t="str"><v>전표번호</v></c><c r="C1" t="str"><v>계정코드</v></c><c r="D1" t="str"><v>차변</v></c><c r="E1" t="str"><v>대변</v></c><c r="F1" t="str"><v>담당자</v></c><c r="G1" t="str"><v>적요</v></c></row>
                      <row r="2"><c r="A2" t="str"><v>2026-11-15</v></c><c r="B2" t="str"><v>V-RPH1</v></c><c r="C2" t="str"><v>50100</v></c><c r="D2"><v>100000</v></c><c r="E2"><v>0</v></c><c r="F2" t="s"><v>0</v></c><c r="G2" t="str"><v>승인 Jane Example</v></c></row>
                      <row r="3"><c r="A3" t="str"><v>2026-11-15</v></c><c r="B3" t="str"><v>V-RPH1</v></c><c r="C3" t="str"><v>25100</v></c><c r="D3"><v>0</v></c><c r="E3"><v>100000</v></c><c r="F3" t="s"><v>1</v></c><c r="G3" t="str"><v>정산 Élodie Anne-Marie D’Costa Smith</v></c></row>
                    </sheetData></worksheet>""".trimIndent().toByteArray(StandardCharsets.UTF_8),
            ),
        )
        val g3b05Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3b05_rph.xlsx", g3b05Xlsx), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g3b05Art, verifierKey = testKey)
        val g3b05Entries = linkedMapOf<String, String>()
        ZipInputStream(g3b05Art.scrubbedBytes.inputStream()).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                g3b05Entries[e.name] = String(zis.readBytes(), StandardCharsets.UTF_8)
                zis.closeEntry()
            }
        }
        for ((part, body) in g3b05Entries) {
            assertFalse(body.contains("Jane Example"), "G3-B05(a)(c): Jane Example must be scrubbed in $part")
            assertFalse(body.contains("Élodie") || body.contains("D'Costa") || body.contains("D’Costa"), "G3-B05(b): Accented/apostrophe Latin name must be scrubbed in $part")
            assertFalse(body.contains("ジェーン"), "G3-B05(a): <rPh> ruby text must be stripped in $part")
        }
        // (d) & (e): CSV 은행거래번호/bank_tx_ref compact bank/sole-prop + 독고 민수 / 동방 민수 / 독고민수
        val g3b05Csv = ("전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,은행거래번호,적요\n" +
            "2026-11-15,V-TX1,50100,상품매입,V-01,100000,0,110123456789.00,독고 민수 정산\n" +
            "2026-11-15,V-TX1,25100,외상매입금,V-01,0,100000,1200100015.00,동방 민수 및 독고민수 확인\n" +
            "2026-11-15,V-TX2,10300,보통예금,V-02,50000,0,KRW110123456789,입금\n" +
            "2026-11-15,V-TX2,40100,상품매출,V-02,0,50000,BTX-SAFE-01,매출").toByteArray(StandardCharsets.UTF_8)
        val g3b05CsvArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3b05_txref.csv", g3b05Csv), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g3b05CsvArt, verifierKey = testKey)
        val g3b05CsvOut = String(g3b05CsvArt.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(g3b05CsvOut.contains("110123456789"), "G3-B05(d): Compact bank digits in 은행거래번호 must be scrubbed")
        assertFalse(g3b05CsvOut.contains("1200100015"), "G3-B05(d): Compact sole-prop BizNo in 은행거래번호 must be scrubbed")
        assertFalse(g3b05CsvOut.contains("독고") || g3b05CsvOut.contains("동방"), "G3-B05(e): Double-surname names 독고 민수 / 동방 민수 must be scrubbed")
        assertTrue(g3b05CsvOut.contains("BTX-SAFE-01"), "Safe alphanumeric bank_tx_ref must be preserved")
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g3b05CsvArt.copy(scrubbedBytes = g3b05Csv)),
                    verifierKey = testKey,
                )
            }.code,
        )

        // =========================================================================
        // G3-B06: Partial DELTA_RETRY cannot advance watermark; HOLD_UNWIND reversal outbox rejected!
        // =========================================================================
        val sbsSvc = SbsErpTransferService(writerPool, writeGate)
        val b06BaseId = "SBS-G3B06-${UUID.randomUUID().toString().take(8)}"
        val v1 = sampleSbsVoucher(eventId = UUID.randomUUID())
        val v2 = sampleSbsVoucher(eventId = UUID.randomUUID())
        val initBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = b06BaseId,
            entityId = entityA,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(v1, v2),
            masterSnapshot = sampleSbsMaster(),
            nowUtc = fixedNow,
        )
        val initSubmit = writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = cfoActorA,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.g3b06_init",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf("batch_id" to b06BaseId, "manifest_sha256" to initBundle.manifest.manifestSha256.removePrefix("sha256:")),
                queueOutboxExportKey = "$b06BaseId-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        sbsSvc.persistExportBundle(initBundle, outboxId = assertNotNull(initSubmit.outboxId))
        // Generate a partial DELTA_RETRY for v2 only, persist it unbound, and verify reconcileAndStampWatermark rejects non-INITIAL!
        val tag1 = initBundle.manifest.vouchers[0].shortRefTag
        val tag2 = initBundle.manifest.vouchers[1].shortRefTag
        val deltaBundle = SbsTransferProtocol.generateDeltaRetryBatch(
            retryBatchId = "$b06BaseId-DELTA",
            originalBundle = initBundle,
            missingShortRefTags = listOf(tag2),
            masterSnapshot = sampleSbsMaster(),
            nowUtc = fixedNow,
        )
        sbsSvc.persistExportBundle(deltaBundle, outboxId = null)
        assertEquals(
            "ERR_SBS_INITIAL_BATCH_REQUIRED",
            assertFailsWith<OnboardingError> {
                sbsSvc.reconcileAndStampWatermark(
                    originalManifest = deltaBundle.manifest,
                    erpPostingLog = listOf(
                        ErpPostingLogRow("ERP-G3B06-2", bizDate, ErpVoucherStatus.POSTED, 1_000_000L, 1_000_000L, 2, deltaBundle.manifest.vouchers[0].taggedMemo20ByteSafe, tag2),
                    ),
                    erpTrialBalance = listOf(
                        ErpTrialBalanceEntry("50100", 1_000_000L),
                        ErpTrialBalanceEntry("25100", -1_000_000L),
                    ),
                    nowUtc = fixedNow.plusSeconds(60),
                )
            }.code,
        )
        // (b) Frozen CONTRA_REVERSAL outbox (HOLD_UNWIND) MUST be rejected with ERR_OUTBOX_HOLD_UNWIND_FROZEN!
        val dupLog = listOf(
            ErpPostingLogRow("ERP-DUP-1A", bizDate, ErpVoucherStatus.POSTED, 1_000_000L, 1_000_000L, 2, initBundle.manifest.vouchers[0].taggedMemo20ByteSafe, tag1),
            ErpPostingLogRow("ERP-DUP-1B", bizDate, ErpVoucherStatus.POSTED, 1_000_000L, 1_000_000L, 2, initBundle.manifest.vouchers[0].taggedMemo20ByteSafe, tag1),
            ErpPostingLogRow("ERP-DUP-2", bizDate, ErpVoucherStatus.POSTED, 1_000_000L, 1_000_000L, 2, initBundle.manifest.vouchers[1].taggedMemo20ByteSafe, tag2),
        )
        val dupReport = SbsTransferProtocol.reconcilePostingLog(
            initBundle.manifest,
            dupLog,
            erpTrialBalance = listOf(
                ErpTrialBalanceEntry("50100", 3_000_000L),
                ErpTrialBalanceEntry("25100", -3_000_000L),
            ),
            nowUtc = fixedNow,
        )
        val revBundle = SbsTransferProtocol.generateContraReversalBatch(
            reversalBatchId = "$b06BaseId-REV",
            originalBundle = initBundle,
            duplicateDetails = dupReport.duplicateDetails,
            masterSnapshot = sampleSbsMaster(),
            nowUtc = fixedNow,
        )
        val revSubmit = writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = cfoActorA,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.g3b06_rev",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf("batch_id" to revBundle.manifest.batchId, "manifest_sha256" to revBundle.manifest.manifestSha256.removePrefix("sha256:")),
                queueOutboxExportKey = "${revBundle.manifest.batchId}-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        val revOutboxId = assertNotNull(revSubmit.outboxId)
        sbsSvc.persistExportBundle(revBundle, outboxId = revOutboxId)
        // Freeze the reversal outbox into HOLD_UNWIND directly via superuser.
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.prepareStatement("UPDATE public.outbound_dispatch_outbox SET status = 'HOLD_UNWIND' WHERE outbox_id = ?").use { ps ->
                ps.setObject(1, revOutboxId)
                assertEquals(1, ps.executeUpdate())
            }
        }
        val revTag = revBundle.manifest.vouchers[0].shortRefTag
        val revLog = dupLog + listOf(
            ErpPostingLogRow("ERP-REV-1", bizDate, ErpVoucherStatus.POSTED, 1_000_000L, 1_000_000L, 2, revBundle.manifest.vouchers[0].taggedMemo20ByteSafe, revTag),
        )
        assertEquals(
            "ERR_OUTBOX_HOLD_UNWIND_FROZEN",
            assertFailsWith<OnboardingError> {
                sbsSvc.reconcileAndStampWatermark(
                    originalManifest = initBundle.manifest,
                    erpPostingLog = revLog,
                    erpTrialBalance = listOf(
                        ErpTrialBalanceEntry("50100", 2_000_000L),
                        ErpTrialBalanceEntry("25100", -2_000_000L),
                    ),
                    reversalManifests = listOf(revBundle.manifest),
                    nowUtc = fixedNow.plusSeconds(120),
                )
            }.code,
        )

        // =========================================================================
        // G3-B07: BT-17 mapping debit/credit to two zero columns on imbalanced ledger MUST quarantine!
        // =========================================================================
        val zeroColCsv = ("일자,문서키,계정키,적요란,Lhs,Rhs,ZeroX,ZeroY\n" +
            "2026-11-15,D-1,50100,매입,100,0,0,0\n" +
            "2026-11-15,D-1,25100,외상,0,80,0,0").toByteArray(StandardCharsets.UTF_8)
        val zeroColArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3b07_zero.csv", zeroColCsv), localSalt, entityA, verifierKey = testKey)
        val bt17Svc = Bt17UnseenSchemaService(writerPool, verifierKey = testKey)
        val bogusZeroProvider = object : UnseenSchemaDiscoveryProvider {
            override val providerId: String = "G3_B07_BOGUS_ZERO"
            override fun discoverSchema(probe: Bt17SchemaProbe): Bt17SchemaDiscoveryProposal = Bt17SchemaDiscoveryProposal(
                providerId = providerId,
                discoveredProfileId = ErpProfileId("BT17_BOGUS_ZERO"),
                canonicalToColumnIndex = mapOf(
                    "date" to 0,
                    "voucher_no" to 1,
                    "account_code" to 2,
                    "memo" to 3,
                    "debit" to 6, // ZeroX = 0
                    "credit" to 7, // ZeroY = 0
                ),
            )
        }
        assertEquals(
            "ERR_BT17_ZERO_LEDGER_OR_UNMAPPED_AMOUNT_QUARANTINED",
            assertFailsWith<OnboardingError> {
                bt17Svc.discoverFreezeAndMap(
                    entityId = entityA,
                    artifact = zeroColArt,
                    discoveryProvider = bogusZeroProvider,
                    nowUtc = fixedNow,
                )
            }.code,
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            conn.prepareStatement(
                "SELECT count(*) FROM onboarding.bt17_quarantine_log WHERE entity_id = ? AND reason_code = 'ERR_BT17_ZERO_LEDGER_OR_UNMAPPED_AMOUNT_QUARANTINED'",
            ).use { ps ->
                ps.setString(1, entityA.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next() && rs.getInt(1) >= 1, "G3-B07: Zero-sum BT-17 spoof must write a quarantine row")
                }
            }
            conn.commit()
        }

        // =========================================================================
        // G3-B08: ActorRef(..., principalKeyId = null) rejected by all onboarding services!
        // =========================================================================
        val nullPrincipalActor = cfoActorA.copy(principalKeyId = null)
        val cleanScanCsv = ("전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요\n" +
            "2026-11-15,V-B08,50100,상품매입,V-01,100000,0,정상\n" +
            "2026-11-15,V-B08,25100,외상매입금,V-01,0,100000,외상").toByteArray(StandardCharsets.UTF_8)
        val cleanScanArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3b08.csv", cleanScanCsv), localSalt, entityA, verifierKey = testKey)
        val sw00Svc = Sw00FreeScanService(
            writerPool = writerPool,
            shadowScope = null,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
            writeGate = writeGate,
            verifierKey = testKey,
        )
        assertEquals(
            "ERR_ACTOR_NOT_SEATED_OR_EXPIRED",
            assertFailsWith<OnboardingError> {
                sw00Svc.executeAndPersistScan(
                    artifact = cleanScanArt,
                    actor = nullPrincipalActor,
                    nowUtc = fixedNow,
                )
            }.code,
        )
        val ruleSvc = RuleReplyBatchService(writerPool, writeGate = writeGate)
        assertEquals(
            "ERR_ACTOR_NOT_SEATED_OR_EXPIRED",
            assertFailsWith<OnboardingError> {
                ruleSvc.compileApplyAndPersistAtomically(
                    entityId = entityA,
                    runKey = "RUN-G3B08-NULLP",
                    replies = listOf(
                        RatifiedRuleReply(
                            ruleId = "R-G3B08",
                            predicate = RuleReplyPredicate(accountCodeEquals = "50100"),
                            actionKind = RuleReplyActionKind.ASSIGN_COST_CENTER,
                            targetCostCenter = "CC-01",
                            ratifiedBySeatId = cfoActorA.seatId!!,
                            ratifiedAtUtc = fixedNow,
                            managerReplyNoteKo = "null principal test",
                        ),
                    ),
                    inputLines = listOf(
                        NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-B08", bizDate, "50100", "상품매입", "V-01", 100_000L, 0L, "매입"),
                        NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-B08", bizDate, "25100", "외상매입금", "V-01", 0L, 100_000L, "외상"),
                    ),
                    actor = nullPrincipalActor,
                    nowUtc = fixedNow,
                )
            }.code,
        )
        val clusterSvc = ConventionClusterService(writerPool, writeGate = writeGate)
        assertEquals(
            "ERR_ACTOR_NOT_SEATED_OR_EXPIRED",
            assertFailsWith<OnboardingError> {
                clusterSvc.persistClusterResolution(
                    resolution = RatifiedClusterResolution(
                        entityId = entityA,
                        clusterKey = "CONV_MISSING_COST_CENTER:g3b08",
                        category = ConventionCategory.CONV_MISSING_COST_CENTER,
                        disposition = ClusterResolutionDisposition.ACCEPT_FIRM_CONVENTION,
                        resolvedBySeatId = cfoActorA.seatId!!,
                        collapsedRowCount = 2,
                        sampleDocIds = listOf("V-1"),
                        resolvedAtUtc = fixedNow,
                    ),
                    actor = nullPrincipalActor,
                )
            }.code,
        )
    }

    @Test
    fun test15Round3MajorsG3M01ToG3M08AndMinorsG3m01ToG3m05LivePg18() {
        val at = "\u0040"
        val testKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY
        val bizDate = LocalDate.of(2026, 11, 15)

        // =========================================================================
        // G3-M01(a)(b): PAN, Korean landline, Unicode email, post-2020 compact RRN, .rels xmlns, <rPr><rFont>,
        //               ALPHA/2025/BETA non-collision, and sole-prop DebitKrw=1000000000.00 preservation!
        // =========================================================================
        val g3m01Csv = ("전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,담당자,적요\n" +
            "2026-11-15,V-M01,50100,상품매입,V-01,100000,0,Alpha Beta,카드 4111-1111-1111-1111 유선 02-1234-5678 메일 사용자${at}example.test 신규 2105153987654\n" +
            "2026-11-15,V-M01,25100,외상매입금,V-01,0,100000,,코드 ALPHA/2025/BETA 정산").toByteArray(StandardCharsets.UTF_8)
        val g3m01Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m01.csv", g3m01Csv), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g3m01Art, verifierKey = testKey)
        val g3m01Out = String(g3m01Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(g3m01Out.contains("4111-1111-1111-1111"), "G3-M01(a): 16-digit PAN must be scrubbed")
        assertFalse(g3m01Out.contains("02-1234-5678"), "G3-M01(a): Korean landline must be scrubbed")
        assertFalse(g3m01Out.contains("example.test"), "G3-M01(a): Unicode email must be scrubbed")
        assertFalse(g3m01Out.contains("2105153987654"), "G3-M01(a): Post-2020 compact RRN must be scrubbed")
        assertTrue(g3m01Out.contains("ALPHA/2025/BETA"), "G3-M01(b): ALPHA/2025/BETA must NOT false-match Alpha Beta")
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g3m01Art.copy(scrubbedBytes = g3m01Csv)),
                    verifierKey = testKey,
                )
            }.code,
        )
        // <rPr><rFont val="850412-1234561"/></rPr> + .rels bad xmlns scrubbed cleanly & rejected if forged!
        val g3m01Xlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships" xmlns:p="http://evil.invalid/850412-1234561"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/sharedStrings.xml" to """<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1"><si><r><rPr><rFont val="850412-1234561"/></rPr><t>상품매입</t></r></si></sst>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="str"><v>전표일자</v></c><c r="B1" t="str"><v>전표번호</v></c><c r="C1" t="str"><v>계정코드</v></c><c r="D1" t="str"><v>계정과목</v></c><c r="E1" t="str"><v>차변</v></c><c r="F1" t="str"><v>대변</v></c></row><row r="2"><c r="A2" t="str"><v>2026-11-15</v></c><c r="B2" t="str"><v>V-RPR</v></c><c r="C2" t="str"><v>50100</v></c><c r="D2" t="s"><v>0</v></c><c r="E2"><v>100000</v></c><c r="F2"><v>0</v></c></row></sheetData></worksheet>""".toByteArray(),
            ),
        )
        val g3m01XlsxArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m01_rpr.xlsx", g3m01Xlsx), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g3m01XlsxArt, verifierKey = testKey)
        assertFalse(String(g3m01XlsxArt.scrubbedBytes, StandardCharsets.ISO_8859_1).contains("850412-1234561"))
        assertEquals(
            "ERR_SW00_UNSAFE_OOXML_PART",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(g3m01XlsxArt.copy(scrubbedBytes = g3m01Xlsx)),
                    verifierKey = testKey,
                )
            }.code,
        )
        // XML <VendorType>개인사업자</VendorType><DebitKrw>1000000000</DebitKrw> must NOT overwrite ₩1B debit!
        val g3m01SoleXml = """<?xml version="1.0" encoding="UTF-8"?>
            <ErpExport erp="DOUZONE">
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-1B</VoucherNo>
                <AccountCode>50100</AccountCode>
                <AccountName>상품매입</AccountName>
                <CounterpartyCode>SP-01</CounterpartyCode>
                <VendorType>개인사업자</VendorType>
                <DebitKrw>1000000000</DebitKrw>
                <CreditKrw>0</CreditKrw>
                <Memo>대규모 매입</Memo>
              </Line>
              <Line>
                <PostingDate>2026-11-15</PostingDate>
                <VoucherNo>V-1B</VoucherNo>
                <AccountCode>25100</AccountCode>
                <AccountName>외상매입금</AccountName>
                <CounterpartyCode>SP-01</CounterpartyCode>
                <DebitKrw>0</DebitKrw>
                <CreditKrw>1000000000</CreditKrw>
                <Memo>외상</Memo>
              </Line>
            </ErpExport>""".trimIndent().toByteArray(StandardCharsets.UTF_8)
        val g3m01SoleArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m01_1b.xml", g3m01SoleXml), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g3m01SoleArt, verifierKey = testKey)
        val g3m01SoleNorm = Sw00ErpNormalizer.normalizeScrubbedArtifact(g3m01SoleArt, verifierKey = testKey)
        assertEquals(1_000_000_000L, g3m01SoleNorm.lines[0].debitKrw, "G3-M01(b): ₩1B debit in sole-prop XML line must NOT be corrupted into TOK_SOLEPROP")
        // Also verify scrubber preserves `1000000000.00` decimal representation in DebitKrw without overwriting to TOK_SOLEPROP!
        val g3m01SoleDecXml = String(g3m01SoleXml, StandardCharsets.UTF_8).replace(">1000000000<", ">1000000000.00<").toByteArray(StandardCharsets.UTF_8)
        val g3m01SoleDecArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m01_1b_dec.xml", g3m01SoleDecXml), localSalt, entityA, verifierKey = testKey)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g3m01SoleDecArt, verifierKey = testKey)
        assertTrue(String(g3m01SoleDecArt.scrubbedBytes, StandardCharsets.UTF_8).contains("<DebitKrw>1000000000.00</DebitKrw>"))

        // =========================================================================
        // G3-M02: Account 89990 / 급여 refused by Bt05ShadowScopeGate!
        // =========================================================================
        val g3m02Line = NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-PAY", bizDate, "89990", "급여", "E-01", 3_000_000L, 0L, "월급여")
        assertEquals(
            "ERR_BT05_HR03_PAYROLL_DISABLED_VERIFIED",
            assertFailsWith<OnboardingError> {
                Bt05ShadowScopeGate.assertJournalLinesWithinShadowScope(Firm1ShadowScopeConfig(entityA), listOf(g3m02Line))
            }.code,
        )

        // =========================================================================
        // G3-M03(a)-(g): SW00 FreeScan accounting correctness + DB-authoritative resolvedClusterKeys + negative reversal!
        // =========================================================================
        // (a) 의제매입 skipped by WF05 (only WF36 Tier-3)
        val deemedCsv = ("전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,증빙구분,적요\n" +
            "2026-11-15,V-DEEM,50100,원재료,FARM-1,1000000,0,의제매입,농산물 의제매입\n" +
            "2026-11-15,V-DEEM,10300,보통예금,FARM-1,0,1000000,의제매입,지급").toByteArray(StandardCharsets.UTF_8)
        val deemedArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m03_deem.csv", deemedCsv), localSalt, entityA, verifierKey = testKey)
        val deemedScan = Sw00FreeScanAnalyzer.analyze(deemedArt, verifierKey = testKey, nowUtc = fixedNow)
        assertTrue(deemedScan.findings.none { it.workflowRowNo == 5 }, "G3-M03(a): Deemed-VAT voucher must NOT emit WF05 Tier-1 10% finding")
        assertTrue(deemedScan.findings.any { it.workflowRowNo == 36 }, "G3-M03(a): Deemed-VAT voucher must emit WF36 Tier-3 finding")

        // (b) & (d): Same-day duplicate AP card payouts (WF04+WF32 no ₩900k double-count on ₩600k spend) + rolling 3rd AP payout (Nov 1/7/13)
        val wf04Wf32Csv = ("전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,증빙구분,적요\n" +
            "2026-11-04,V-D1,25100,외상매입금,REST-A,300000,0,법인카드,카드결제\n" +
            "2026-11-04,V-D1,10300,보통예금,REST-A,0,300000,법인카드,출금\n" +
            "2026-11-04,V-D2,25100,외상매입금,REST-A,300000,0,법인카드,카드결제\n" +
            "2026-11-04,V-D2,10300,보통예금,REST-A,0,300000,법인카드,출금\n" +
            "2026-11-07,V-D3,25100,외상매입금,SUP-ROLL,200000,0,세금계산서,정기공급\n" +
            "2026-11-07,V-D3,10300,보통예금,SUP-ROLL,0,200000,세금계산서,이체\n" +
            "2026-11-13,V-D4,25100,외상매입금,SUP-ROLL,200000,0,세금계산서,정기공급\n" +
            "2026-11-13,V-D4,10300,보통예금,SUP-ROLL,0,200000,세금계산서,이체\n" +
            "2026-11-01,V-D0,25100,외상매입금,SUP-ROLL,200000,0,세금계산서,정기공급\n" +
            "2026-11-01,V-D0,10300,보통예금,SUP-ROLL,0,200000,세금계산서,이체").toByteArray(StandardCharsets.UTF_8)
        val wf04Wf32Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m03_dup.csv", wf04Wf32Csv), localSalt, entityA, verifierKey = testKey)
        val wf04Wf32Scan = Sw00FreeScanAnalyzer.analyze(wf04Wf32Art, verifierKey = testKey, nowUtc = fixedNow)
        assertTrue(wf04Wf32Scan.findings.any { it.workflowRowNo == 4 && it.sourceDocId == "V-D2" }, "G3-M03(b): WF04 must flag duplicate V-D2")
        assertTrue(wf04Wf32Scan.findings.any { it.workflowRowNo == 32 && it.sourceDocId.contains("REST-A") }, "G3-M03(b): WF32 must flag same-day split billing")
        val restATier1 = wf04Wf32Scan.findings.filter {
            it.reportingTier == ReportingTier.TIER1_SETTLED_HARD_WON &&
                (it.sourceDocId in setOf("V-D1", "V-D2") || it.sourceDocId.contains("REST-A"))
        }.sumOf { it.amountKrw }
        assertEquals(600_000L, restATier1, "G3-M03(b): WF04+WF32 combined Tier-1 ($restATier1) must equal actual ₩600k spend (no ₩900k double-count!)")
        val rollWf04 = wf04Wf32Scan.findings.filter { it.workflowRowNo == 4 && it.sourceDocId in setOf("V-D3", "V-D4") }
        assertEquals(2, rollWf04.size, "G3-M03(d): WF04 rolling 7-day chain (Nov 1 / Nov 7 / Nov 13) must flag BOTH Nov 7 and Nov 13")

        // (c) WF29 & WF36 multi-line voucher: compliant line 1 does not suppress non-compliant line 2 on same voucher!
        val wf29MultiCsv = ("전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,증빙구분,하도급여부,수령일,지급일,부가세액,적요\n" +
            "2026-11-15,V-29M,50100,외주가공비,SUB-01,100000,0,세금계산서,Y,2026-10-15,2026-11-15,,정상 하도급\n" +
            "2026-11-15,V-29M,50100,외주가공비,SUB-01,200000,0,세금계산서,Y,2026-08-01,2026-11-15,,지연 하도급 106일\n" +
            "2026-11-15,V-29M,10300,보통예금,SUB-01,0,300000,세금계산서,,,,,이체\n" +
            "2026-11-15,V-36M,50100,원재료,FARM-02,104000,0,의제매입,,,,4000,농산물 의제매입 정상\n" +
            "2026-11-15,V-36M,50100,원재료,FARM-02,208000,0,의제매입,,,,0,농산물 의제매입 누락\n" +
            "2026-11-15,V-36M,10300,보통예금,FARM-02,0,312000,의제매입,,,,,이체").toByteArray(StandardCharsets.UTF_8)
        val wf29Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m03_wf29.csv", wf29MultiCsv), localSalt, entityA, verifierKey = testKey)
        val wf29Scan = Sw00FreeScanAnalyzer.analyze(wf29Art, verifierKey = testKey, nowUtc = fixedNow)
        assertTrue(wf29Scan.findings.any { it.workflowRowNo == 29 && it.sourceDocId == "V-29M" }, "G3-M03(c): Compliant line 1 must not suppress WF29 >60d violation on line 2")
        assertTrue(wf29Scan.findings.any { it.workflowRowNo == 36 && it.sourceDocId == "V-36M" }, "G3-M03(c): Compliant line 1 must not suppress WF36 deemed-VAT violation on line 2")

        // (e) WF16 blank bankTxRef rows reconciled individually (no +100k / -100k zero-netting!)
        val wf16BlankCsv = ("전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요\n" +
            "2026-11-15,V-B16,50100,상품매입,V-01,50000,0,정상\n" +
            "2026-11-15,V-B16,25100,외상매입금,V-01,0,50000,외상").toByteArray(StandardCharsets.UTF_8)
        val wf16Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m03_wf16.csv", wf16BlankCsv), localSalt, entityA, verifierKey = testKey)
        val wf16Scan = Sw00FreeScanAnalyzer.analyze(
            artifact = wf16Art,
            bankStatements = listOf(
                Sw00BankStatementRow("", bizDate, "CP-1", 100_000L, 0L, "입금"),
                Sw00BankStatementRow("", bizDate, "CP-2", 0L, 100_000L, "출금"),
            ),
            verifierKey = testKey,
            nowUtc = fixedNow,
        )
        val wf16Variance = wf16Scan.findings.filter { it.workflowRowNo == 16 }.sumOf { it.amountKrw }
        assertEquals(200_000L, wf16Variance, "G3-M03(e): Blank bankTxRef rows +100k and -100k must NOT net to ₩0")

        // (f) & (g): Caller-supplied fake resolvedClusterKeys ignored in Sw00FreeScanService; negative reversal-only ledger persists cleanly!
        val wf37Entity = EntityId("KR-G3M03-WF37")
        val wf37Cfo = seedEntityAndSeats(wf37Entity, seedOpenPeriod = true).first
        val wf37Csv = ("전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요\n" +
            (1..5).joinToString("\n") { idx ->
                "2026-11-${10 + idx},V-C$idx,83100,잡비,V-37,100000,0,공장 소모품 $idx\n" +
                    "2026-11-${10 + idx},V-C$idx,10300,보통예금,V-37,0,100000,이체"
            }).toByteArray(StandardCharsets.UTF_8)
        val wf37Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m03_wf37.csv", wf37Csv), localSalt, wf37Entity, verifierKey = testKey)
        val sw00Svc = Sw00FreeScanService(
            writerPool = writerPool,
            shadowScope = null,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
            writeGate = writeGate,
            verifierKey = testKey,
        )
        val baselineWf37 = Sw00FreeScanAnalyzer.analyze(wf37Art, verifierKey = testKey, nowUtc = fixedNow)
        val wf37ClusterKey = assertNotNull(baselineWf37.brakeBClusters.firstOrNull()?.clusterKey)
        assertTrue(baselineWf37.findings.any { it.workflowRowNo == 37 }, "Baseline WF37 routine cluster finding must exist")
        val persistedWf37 = sw00Svc.executeAndPersistScan(
            artifact = wf37Art,
            actor = wf37Cfo,
            resolvedClusterKeys = setOf(wf37ClusterKey), // untrusted caller-supplied suppression key NOT in DB!
            nowUtc = fixedNow,
        )
        assertTrue(persistedWf37.findings.any { it.workflowRowNo == 37 }, "G3-M03(f): Unratified caller-supplied resolvedClusterKeys must NOT suppress WF37")
        val negRevCsv = ("전표일자,전표번호,계정코드,계정과목,거래처코드,차변,대변,적요\n" +
            "2026-11-15,V-NEG,50100,상품매입,V-01,-1000,0,역분개\n" +
            "2026-11-15,V-NEG,25100,외상매입금,V-01,0,-1000,역분개").toByteArray(StandardCharsets.UTF_8)
        val negRevArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m03_neg.csv", negRevCsv), localSalt, wf37Entity, verifierKey = testKey)
        val negRevPersisted = sw00Svc.executeAndPersistScan(
            artifact = negRevArt,
            actor = wf37Cfo,
            nowUtc = fixedNow,
        )
        assertEquals(1_000L, negRevPersisted.financialBridge.totalDebitKrw, "G3-M03(g): Balanced negative reversal totalDebitKrw must be non-negative")
        assertEquals(0L, negRevPersisted.financialBridge.trialBalanceDriftKrw)

        // =========================================================================
        // G3-M04(a)(b)(c) & G3-m03: OPC-UA wrapped unit_scale conflict, KST ISO date, backdate & closed occurred_on period,
        //                           post-close byte-identical replay, and strict UTF-8 JSON decode!
        // =========================================================================
        val plantSvc = PlantIngestService(writerPool, writeGate = writeGate)
        // (a) Wrapped unit_scale: {"v":0,"scale":0} vs qty_minor: {"v":125,"scale":2}
        val wrappedScaleOpcua = """{"messageType":"ReadResponse","nodes":[{"work_order_no":"WO-1","item_id":"IT-1","lot_id":"LOT-1","timestamp":"2026-11-15T10:00:00+09:00","qty_minor":{"v":125,"scale":2},"unit_scale":{"v":0,"scale":0}}]}""".toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_PLANT_OPCUA_SCALE_CONFLICT",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(
                    PlantIngestRequest(
                        entityId = entityA,
                        batchId = "PLT-G3M04-SCALE",
                        inputFormat = PlantInputFormat.OPC_UA_JSON,
                        transportVerb = "OPCUA_READ_ONLY",
                        sourceUri = "opc.tcp://plant.local:4840/opcua",
                        payloadBytes = wrappedScaleOpcua,
                        ingestedAtUtc = fixedNow,
                    ),
                )
            }.code,
        )
        // (b) 2026-11-30T15:30:00Z -> Asia/Seoul 2026-12-01 (matches 2026-12-01T00:30:00+09:00)
        val kstCsv = "work_order_no,occurred_on,attributed_period,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\nW1,2026-11-30T15:30:00Z,2026-12,I1,L1,FINISHED_GOODS_RECEIPT,100,1000\nW2,2026-12-01T00:30:00+09:00,2026-12,I1,L2,FINISHED_GOODS_RECEIPT,100,1000".toByteArray(StandardCharsets.UTF_8)
        val kstParsed = PlantPayloadNormalizer.normalize(
            PlantIngestRequest(
                entityId = entityA,
                batchId = "PLT-G3M04-KST",
                inputFormat = PlantInputFormat.CSV,
                transportVerb = "READ_ONLY_FILE",
                sourceUri = "csv://drop/g3m04.csv",
                payloadBytes = kstCsv,
                ingestedAtUtc = fixedNow,
            ),
        )
        assertEquals(LocalDate.of(2026, 12, 1), kstParsed.second[0].occurredOn, "G3-M04(b): 2026-11-30T15:30:00Z must resolve to KST 2026-12-01")
        assertEquals(kstParsed.second[0].occurredOn, kstParsed.second[1].occurredOn)
        // (c) attributed_period < occurred_on month rejected with ERR_PLANT_PERIOD_BACKDATE_FORBIDDEN!
        val backdateCsv = "work_order_no,occurred_on,attributed_period,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\nW1,2026-12-01,2026-11,I1,L1,FINISHED_GOODS_RECEIPT,100,1000".toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_PLANT_PERIOD_BACKDATE_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                plantSvc.ingestReadOnlyBatch(
                    PlantIngestRequest(
                        entityId = entityA,
                        batchId = "PLT-G3M04-BD",
                        inputFormat = PlantInputFormat.CSV,
                        transportVerb = "READ_ONLY_FILE",
                        sourceUri = "csv://drop/bd.csv",
                        payloadBytes = backdateCsv,
                        ingestedAtUtc = fixedNow,
                    ),
                )
            }.code,
        )
        // (c) Unprovisioned occurred_on period (2026-10) with open attributed_period (2026-11) rejected with ERR_WR01_PERIOD_NOT_PROVISIONED,
        //     AND explicitly CLOSED occurred_on period (2026-10) rejected with ERR_WR01_PERIOD_NOT_OPEN!
        val octCsv = "work_order_no,occurred_on,attributed_period,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\nW10,2026-10-15,2026-11,I10,L10,FINISHED_GOODS_RECEIPT,100,1000".toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_WR01_PERIOD_NOT_PROVISIONED",
            assertFailsWith<OnboardingError> {
                plantSvc.ingestReadOnlyBatch(
                    PlantIngestRequest(
                        entityId = entityA,
                        batchId = "PLT-G3M04-OCT-UNPROV",
                        inputFormat = PlantInputFormat.CSV,
                        transportVerb = "READ_ONLY_FILE",
                        sourceUri = "csv://drop/oct.csv",
                        payloadBytes = octCsv,
                        ingestedAtUtc = fixedNow,
                    ),
                )
            }.code,
        )
        DatabasePool.preProvisionPeriods(cfg, listOf(PeriodId("2026-10")))
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                """
                INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq)
                VALUES (?, ?, 'STATUTORY', '2026-10', DATE '2026-10-01', DATE '2026-10-31', 'FILED_LOCKED', 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityA.value)
                ps.executeUpdate()
            }
        }
        assertEquals(
            "ERR_WR01_PERIOD_NOT_OPEN",
            assertFailsWith<OnboardingError> {
                plantSvc.ingestReadOnlyBatch(
                    PlantIngestRequest(
                        entityId = entityA,
                        batchId = "PLT-G3M04-OCT-CLOSED",
                        inputFormat = PlantInputFormat.CSV,
                        transportVerb = "READ_ONLY_FILE",
                        sourceUri = "csv://drop/oct.csv",
                        payloadBytes = octCsv,
                        ingestedAtUtc = fixedNow,
                    ),
                )
            }.code,
        )
        // G3-m03(a): Strict UTF-8 JSON decode rejects invalid byte 0xFF with ERR_ENCODING_CORRUPT!
        assertEquals(
            "ERR_ENCODING_CORRUPT",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(
                    PlantIngestRequest(
                        entityId = entityA,
                        batchId = "PLT-G3M03-BADUTF8",
                        inputFormat = PlantInputFormat.REST_JSON,
                        transportVerb = "GET",
                        sourceUri = "https://plant.local/api",
                        payloadBytes = byteArrayOf('{'.code.toByte(), 0xFF.toByte(), '}'.code.toByte()),
                        ingestedAtUtc = fixedNow,
                    ),
                )
            }.code,
        )
        // G3-m03(b): Byte-identical IDEMPOTENT_REPLAY succeeds even after attributed_period is FILED_LOCKED!
        val replayEntity = EntityId("KR-G3M03-REPLAY")
        seedEntityAndSeats(replayEntity, seedOpenPeriod = true)
        val replayCsv = "work_order_no,occurred_on,attributed_period,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\nWR1,2026-11-15,2026-11,IR1,LR1,FINISHED_GOODS_RECEIPT,100,1000".toByteArray(StandardCharsets.UTF_8)
        val replayReq = PlantIngestRequest(
            entityId = replayEntity,
            batchId = "PLT-G3M03-REPLAY",
            inputFormat = PlantInputFormat.CSV,
            transportVerb = "READ_ONLY_FILE",
            sourceUri = "csv://drop/rep.csv",
            payloadBytes = replayCsv,
            ingestedAtUtc = fixedNow,
        )
        val firstRes = plantSvc.ingestReadOnlyBatch(replayReq)
        assertEquals(PlantIngestStatus.STAGED, firstRes.status)
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                """
                UPDATE public.period SET valid_to_seq = 1 WHERE entity_id = ? AND book_id = 'STATUTORY' AND period_id = '2026-11' AND valid_to_seq IS NULL
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, replayEntity.value)
                assertEquals(1, ps.executeUpdate())
            }
            conn.prepareStatement(
                """
                INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq)
                VALUES (?, ?, 'STATUTORY', '2026-11', DATE '2026-11-01', DATE '2026-11-30', 'FILED_LOCKED', 1)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, replayEntity.value)
                ps.executeUpdate()
            }
        }
        val secondRes = plantSvc.ingestReadOnlyBatch(replayReq.copy(ingestedAtUtc = fixedNow.plusSeconds(30)))
        assertEquals(PlantIngestStatus.IDEMPOTENT_REPLAY, secondRes.status, "G3-m03: Byte-identical replay must succeed after period close")

        // =========================================================================
        // G3-M05: RuleReplyCompiler refuses SPLIT when VAT leg/vatAmountKrw exists & NFC-normalizes predicates!
        // =========================================================================
        val splitProg = RuleReplyCompiler.compile(
            entityId = entityA,
            replies = listOf(
                RatifiedRuleReply(
                    ruleId = "R-G3M05-SPLIT",
                    predicate = RuleReplyPredicate(accountCodeEquals = "50100"),
                    actionKind = RuleReplyActionKind.SPLIT_GROSS_TO_NET_AND_VAT_10PCT,
                    vatAccountCode = "13500",
                    vatAccountName = "부가세대급금",
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "중복 부가세 분리 방지",
                ),
            ),
        )
        assertEquals(
            "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
            assertFailsWith<OnboardingError> {
                RuleReplyCompiler.applyBatchDeterministic(
                    splitProg,
                    "RUN-G3M05-EXISTING-VAT",
                    listOf(
                        NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-HASVAT", bizDate, "50100", "상품매입", "V-01", 100_000L, 0L, "매입"),
                        NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-HASVAT", bizDate, "13500", "부가세대급금", "V-01", 10_000L, 0L, "부가세"),
                        NormalizedJournalLine(3, Sw00ErpProfile.DOUZONE, "V-HASVAT", bizDate, "25100", "외상매입금", "V-01", 0L, 110_000L, "외상"),
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
            assertFailsWith<OnboardingError> {
                RuleReplyCompiler.applyBatchDeterministic(
                    splitProg,
                    "RUN-G3M05-VATAMT",
                    listOf(
                        NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-VATAMT", bizDate, "50100", "상품매입", "V-01", 110_000L, 0L, "매입", vatAmountKrw = 10_000L),
                        NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-VATAMT", bizDate, "25100", "외상매입금", "V-01", 0L, 110_000L, "외상"),
                    ),
                )
            }.code,
        )
        val nfdMemo = java.text.Normalizer.normalize("한빛정밀", java.text.Normalizer.Form.NFD)
        val nfcMemo = java.text.Normalizer.normalize("한빛정밀", java.text.Normalizer.Form.NFC)
        assertNotEquals(nfdMemo, nfcMemo)
        val nfdProg = RuleReplyCompiler.compile(
            entityId = entityA,
            replies = listOf(
                RatifiedRuleReply(
                    ruleId = "R-G3M05-NFD",
                    predicate = RuleReplyPredicate(memoContains = nfdMemo),
                    actionKind = RuleReplyActionKind.ASSIGN_COST_CENTER,
                    targetCostCenter = "CC-NFC",
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "NFC 정규화",
                ),
            ),
        )
        val nfcProg = RuleReplyCompiler.compile(
            entityId = entityA,
            replies = listOf(
                RatifiedRuleReply(
                    ruleId = "R-G3M05-NFD",
                    predicate = RuleReplyPredicate(memoContains = nfcMemo),
                    actionKind = RuleReplyActionKind.ASSIGN_COST_CENTER,
                    targetCostCenter = "CC-NFC",
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "NFC 정규화",
                ),
            ),
        )
        assertEquals(nfcProg.programSha256, nfdProg.programSha256, "G3-M05: NFD & NFC predicates must compile to identical programSha256")
        val nfdApply = RuleReplyCompiler.applyBatchDeterministic(
            nfdProg,
            "RUN-G3M05-NFC",
            listOf(
                NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-NFC", bizDate, "50100", "상품매입", "V-01", 100_000L, 0L, nfcMemo),
                NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-NFC", bizDate, "25100", "외상매입금", "V-01", 0L, 100_000L, "외상"),
            ),
        )
        assertEquals("CC-NFC", nfdApply.allOutputLines[0].costCenter, "G3-M05: NFD-authored predicate must match NFC line")

        // =========================================================================
        // G3-M06: Crash recovery after outboxFinalize reuses receipt reconcile_id in sbs_reconciliation_run!
        // =========================================================================
        val sbsSvc = SbsErpTransferService(writerPool, writeGate)
        val recBatchId = "SBS-G3M06-${UUID.randomUUID().toString().take(8)}"
        val recBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = recBatchId,
            entityId = entityA,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(sampleSbsVoucher(eventId = UUID.randomUUID())),
            masterSnapshot = sampleSbsMaster(),
            nowUtc = fixedNow,
        )
        val recSubmit = writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = cfoActorA,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.g3m06",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf("batch_id" to recBatchId, "manifest_sha256" to recBundle.manifest.manifestSha256.removePrefix("sha256:")),
                queueOutboxExportKey = "$recBatchId-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        val recOutboxId = assertNotNull(recSubmit.outboxId)
        sbsSvc.persistExportBundle(recBundle, outboxId = recOutboxId)
        // Simulate crash AFTER outboxFinalize(DISPATCHED) with a persisted receipt reconcile_id, BEFORE sbs_reconciliation_run insert!
        val expectedReceiptReconcileId = UUID.randomUUID()
        val recClaim = assertNotNull(
            generateSequence { writeGate.outboxClaim(entityA, "sbs-g3m06-worker") }
                .take(30)
                .firstOrNull { it.outboxId == recOutboxId },
        )
        writeGate.outboxFinalize(
            outboxId = recClaim.outboxId,
            workerId = recClaim.claimedBy,
            dispatchAttempts = recClaim.dispatchAttempts,
            finalStatus = "DISPATCHED",
            vendorReceipt = linkedMapOf(
                "reconcile_id" to expectedReceiptReconcileId.toString(),
                "batch_id" to recBatchId,
                "status" to "RECONCILED_CLEAN",
                "watermark_utc" to fixedNow.toString(),
            ),
        )
        val recTag = recBundle.manifest.vouchers[0].shortRefTag
        val recoveredReport = sbsSvc.reconcileAndStampWatermark(
            originalManifest = recBundle.manifest,
            erpPostingLog = listOf(
                ErpPostingLogRow("ERP-G3M06", bizDate, ErpVoucherStatus.POSTED, 1_000_000L, 1_000_000L, 2, recBundle.manifest.vouchers[0].taggedMemo20ByteSafe, recTag),
            ),
            erpTrialBalance = listOf(
                ErpTrialBalanceEntry("50100", 1_000_000L),
                ErpTrialBalanceEntry("25100", -1_000_000L),
            ),
            outboxClaim = recClaim,
            nowUtc = fixedNow.plusSeconds(90),
        )
        assertEquals(expectedReceiptReconcileId, recoveredReport.reconcileId, "G3-M06: Crash recovery must reuse vendor_receipt_json.reconcile_id")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            conn.prepareStatement("SELECT reconcile_id FROM onboarding.sbs_reconciliation_run WHERE entity_id = ? AND batch_id = ?").use { ps ->
                ps.setString(1, entityA.value)
                ps.setString(2, recBatchId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(expectedReceiptReconcileId, rs.getObject(1, UUID::class.java), "G3-M06: Persisted sbs_reconciliation_run.reconcile_id must match receipt")
                }
            }
            conn.commit()
        }

        // =========================================================================
        // G3-M07(a)-(e): Duplicate XLSX cell coord r, strict timestamp suffix, date1904 epoch,
        //                dated PAGE 21 preservation, and currency-only KRW rejection!
        // =========================================================================
        val dupCellXlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="str"><v>전표일자</v></c><c r="A1" t="str"><v>중복</v></c></row></sheetData></worksheet>""".toByteArray(),
            ),
        )
        assertEquals(
            "ERR_SW00_DUPLICATE_XLSX_CELL",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.readXlsxAllRowsWithMetaInternal(dupCellXlsx) }.code,
        )
        assertNull(Sw00ErpNormalizer.parseFlexibleDate("2024-02-29Tgarbage"), "G3-M07(b): Garbage timestamp suffix must be rejected")
        assertNull(Sw00ErpNormalizer.parseFlexibleDate("2026-11-16 invalid"), "G3-M07(b): Invalid space suffix must be rejected")
        assertEquals(LocalDate.of(2026, 11, 16), Sw00ErpNormalizer.parseFlexibleDate("2026-11-16T09:30:00+09:00"))
        // (c) date1904="1" epoch (serial 44879 = 1904-01-01 + 44879 days = 2026-11-15)
        val epoch1904Xlsx = buildXlsxWithParts(
            linkedMapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""".toByteArray(),
                "xl/workbook.xml" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><workbookPr date1904="1"/><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>""".toByteArray(),
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray(),
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="str"><v>전표일자</v></c><c r="B1" t="str"><v>전표번호</v></c><c r="C1" t="str"><v>계정코드</v></c><c r="D1" t="str"><v>계정과목</v></c><c r="E1" t="str"><v>거래처코드</v></c><c r="F1" t="str"><v>차변</v></c><c r="G1" t="str"><v>대변</v></c><c r="H1" t="str"><v>적요</v></c></row><row r="2"><c r="A2"><v>44879</v></c><c r="B2" t="str"><v>V-1904</v></c><c r="C2" t="str"><v>50100</v></c><c r="D2" t="str"><v>상품매입</v></c><c r="E2" t="str"><v>V-01</v></c><c r="F2"><v>100000</v></c><c r="G2"><v>0</v></c><c r="H2" t="str"><v>Mac Excel</v></c></row><row r="3"><c r="A3"><v>44879</v></c><c r="B3" t="str"><v>V-1904</v></c><c r="C3" t="str"><v>25100</v></c><c r="D3" t="str"><v>외상매입금</v></c><c r="E3" t="str"><v>V-01</v></c><c r="F3"><v>0</v></c><c r="G3"><v>100000</v></c><c r="H3" t="str"><v>Mac Excel</v></c></row></sheetData></worksheet>""".toByteArray(),
            ),
        )
        val epoch1904Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m07_1904.xlsx", epoch1904Xlsx), localSalt, entityA, verifierKey = testKey)
        val epoch1904Norm = Sw00ErpNormalizer.normalizeScrubbedArtifact(epoch1904Art, verifierKey = testKey)
        assertEquals(LocalDate.of(2026, 11, 15), epoch1904Norm.lines[0].postingDate, "G3-M07(c): date1904=1 serial 44879 must resolve to 2026-11-15")
        // (d) Dated row with PAGE 21 in col 0/1 preserved!
        val page21Csv = ("전표번호,전표일자,계정코드,계정과목,거래처코드,차변,대변,적요\n" +
            "PAGE 21,2026-11-15,50100,상품매입,V-01,100000,0,정상\n" +
            "PAGE 21,2026-11-15,25100,외상매입금,V-01,0,100000,외상").toByteArray(StandardCharsets.UTF_8)
        val page21Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g3m07_page21.csv", page21Csv), localSalt, entityA, verifierKey = testKey)
        val page21Norm = Sw00ErpNormalizer.normalizeScrubbedArtifact(page21Art, verifierKey = testKey)
        assertEquals(2, page21Norm.lines.size, "G3-M07(d): Dated PAGE 21 posting rows must NOT be dropped as page breaks")
        // (e) Currency-only token with no digits fails closed!
        assertEquals(
            "ERR_INVALID_INTEGER_AMOUNT",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.parseStrictIntegerKrw("KRW", "debit") }.code,
        )

        // =========================================================================
        // G3-M08(a)(b)(c): V004->V005 upgrade: rogue legacy cross-tenant outbox gets FALSE (owner unblocked),
        //                  newest bt17_discovered_mapper gets TRUE, and RED finding detail_json nonzero KRW blocked!
        // =========================================================================
        val g3m08Db = "os_g3m08_v004_v005_test"
        val g3m08Cfg = baseCfg.copy(database = g3m08Db)
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $g3m08Db WITH (FORCE)")
                st.execute("CREATE DATABASE $g3m08Db")
            }
        }
        try {
            DatabasePool.bootstrapSchemaAndRoles(g3m08Cfg, resetSchemas = false)
            DatabasePool.preProvisionPeriods(g3m08Cfg, listOf(PeriodId("2026-11")))
            val v1To4 = OnboardingDatabaseBootstrap.applyForwardMigrations(g3m08Cfg, targetMaxVersion = 4)
            assertEquals(4, v1To4.currentVersion)

            val g3Pool = DatabasePool.createPool(g3m08Cfg, g3m08Cfg.writerRole, g3m08Cfg.writerPassword, "g3m08-w", maxPoolSize = 4)
            try {
                val ownerEnt = EntityId("KR-G3M08-OWNER")
                val rogueEnt = EntityId("KR-G3M08-ROGUE")
                val ownerOutboxId = UUID.randomUUID()
                val olderMapperId = UUID.randomUUID()
                val newerMapperId = UUID.randomUUID()
                val dupFp = "sha256:g3m08-dup-fp"
                DriverManager.getConnection(g3m08Cfg.jdbcUrl(), g3m08Cfg.superUser, g3m08Cfg.superPassword).use { conn ->
                    conn.autoCommit = false
                    // Seed an outbox owned by ownerEnt, and a ROGUE legacy V004 sbs_export_batch row owned by rogueEnt pointing to ownerOutboxId!
                    conn.prepareStatement(
                        """
                        INSERT INTO public.outbound_dispatch_outbox (
                            outbox_id, entity_id, export_batch_key, target_channel, payload_sha256, status
                        ) VALUES (?, ?, 'SBS-OWNER-EXACT', 'SBS_ERP_FILE', 'sha256:p', 'QUEUED')
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, ownerOutboxId); ps.setString(2, ownerEnt.value); ps.executeUpdate()
                    }
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.sbs_export_batch (
                            batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                            voucher_count, line_count, total_debit_krw, total_credit_krw,
                            payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc
                        ) VALUES ('SBS-ROGUE-LEGACY', ?, DATE '2026-11-15', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                                  1, 2, 100000, 100000, 'sha256:r', 'sha256:r', '{}'::jsonb, ?, TIMESTAMPTZ '2026-11-10T00:00:00Z')
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, rogueEnt.value); ps.setObject(2, ownerOutboxId); ps.executeUpdate()
                    }
                    // Seed 2 legacy bt17_discovered_mapper rows (older & newer) with same header fingerprint!
                    for ((mid, prof, ts) in listOf(
                        Triple(olderMapperId, "BT17_DUP_OLD", "2026-11-01T00:00:00Z"),
                        Triple(newerMapperId, "BT17_DUP_NEW", "2026-11-15T00:00:00Z"),
                    )) {
                        conn.prepareStatement(
                            """
                            INSERT INTO onboarding.bt17_discovered_mapper (
                                mapper_id, entity_id, erp_profile, input_format, header_fingerprint_sha256,
                                discovery_provider_id, column_map_json, mapper_sha256, frozen_at_utc
                            ) VALUES (?, ?, ?, 'CSV', ?, 'LEGACY_V004', '{"posting_date":0}'::jsonb, ?, ?::timestamptz)
                            """.trimIndent(),
                        ).use { ps ->
                            ps.setObject(1, mid); ps.setString(2, ownerEnt.value); ps.setString(3, prof)
                            ps.setString(4, dupFp); ps.setString(5, "sha256:$mid"); ps.setString(6, ts); ps.executeUpdate()
                        }
                    }
                    conn.commit()
                }
                // Apply V005 upgrade!
                OnboardingDatabaseBootstrap.applyForwardMigrations(g3m08Cfg)
                // (a) Verify rogue legacy cross-tenant row got v005_unique_enforced = FALSE, so rightful owner CAN bind ownerOutboxId!
                DriverManager.getConnection(g3m08Cfg.jdbcUrl(), g3m08Cfg.superUser, g3m08Cfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.prepareStatement("SELECT v005_unique_enforced FROM onboarding.sbs_export_batch WHERE batch_id = 'SBS-ROGUE-LEGACY'").use { ps ->
                        ps.executeQuery().use { rs ->
                            assertTrue(rs.next())
                            assertFalse(rs.getBoolean(1), "G3-M08(a): Rogue cross-tenant legacy sbs_export_batch must have v005_unique_enforced = FALSE")
                        }
                    }
                    conn.prepareStatement("SELECT mapper_id, v005_unique_enforced FROM onboarding.bt17_discovered_mapper WHERE entity_id = ?").use { ps ->
                        ps.setString(1, ownerEnt.value)
                        ps.executeQuery().use { rs ->
                            val flags = mutableMapOf<UUID, Boolean>()
                            while (rs.next()) flags[rs.getObject(1, UUID::class.java)] = rs.getBoolean(2)
                            assertEquals(true, flags[newerMapperId], "G3-M08(b): Newest legacy bt17_discovered_mapper must get v005_unique_enforced = TRUE")
                            assertEquals(false, flags[olderMapperId], "G3-M08(b): Older duplicate bt17_discovered_mapper must get v005_unique_enforced = FALSE")
                        }
                    }
                }
                // Rightful owner binds ownerOutboxId with exact key 'SBS-OWNER-EXACT' (G3-M08(a) + G3-m04!)
                g3Pool.connection.use { conn ->
                    conn.autoCommit = false
                    OnboardingDatabaseBootstrap.setLocalEntityContext(conn, ownerEnt)
                    // G3-m04: Unlinked outbox with key 'SBS-OWNER-EXACT' must REJECT shorter batch_id 'SBS-OWNER'!
                    val spM04 = conn.setSavepoint("sp_g3m04")
                    val m04Err = assertFailsWith<PSQLException> {
                        conn.prepareStatement(
                            """
                            INSERT INTO onboarding.sbs_export_batch (
                                batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                                voucher_count, line_count, total_debit_krw, total_credit_krw,
                                payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc
                            ) VALUES ('SBS-OWNER', ?, DATE '2026-11-15', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                                      1, 2, 100000, 100000, 'sha256:o', 'sha256:o', '{}'::jsonb, ?, now())
                            """.trimIndent(),
                        ).use { ps ->
                            ps.setString(1, ownerEnt.value); ps.setObject(2, ownerOutboxId); ps.executeUpdate()
                        }
                    }
                    assertEquals("23514", m04Err.sqlState, "G3-m04: Unlinked outbox must require exact export_batch_key == batch_id")
                    conn.rollback(spM04)

                    // Exact key 'SBS-OWNER-EXACT' succeeds for rightful owner despite rogue legacy row!
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.sbs_export_batch (
                            batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                            voucher_count, line_count, total_debit_krw, total_credit_krw,
                            payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc
                        ) VALUES ('SBS-OWNER-EXACT', ?, DATE '2026-11-15', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                                  1, 2, 100000, 100000, 'sha256:o', 'sha256:o', '{}'::jsonb, ?, now())
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, ownerEnt.value); ps.setObject(2, ownerOutboxId); ps.executeUpdate()
                    }
                    conn.commit()
                }
            } finally {
                g3Pool.close()
            }
        } finally {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { it.execute("DROP DATABASE IF EXISTS $g3m08Db WITH (FORCE)") }
                }
            }
        }
        // G3-M08(c): RED Tier-1 finding with amount_krw = 0 AND detail_json = {"recoverable_krw": 500000} rejected with 23514!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            val redScanId = UUID.randomUUID()
            val redCertId = UUID.randomUUID()
            conn.prepareStatement(
                """
                INSERT INTO onboarding.sw00_zero_pii_certificate (
                    cert_id, entity_id, scan_id, input_format, erp_profile, input_sha256,
                    scrubbed_output_sha256, redaction_counts_json, total_redactions,
                    residual_leak_count, pipa_basis, certificate_sha256, created_at_utc
                ) VALUES (?, ?, ?, 'CSV', 'DOUZONE', 'sha256:i', 'sha256:s', '{}'::jsonb, 0, 0, 'PIPA_58_2_LOCAL_ZERO_PII', 'sha256:c', now())
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, redCertId); ps.setString(2, entityA.value); ps.setObject(3, redScanId); ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO onboarding.sw00_scan_run (
                    scan_id, entity_id, erp_profile, zero_pii_cert_id, audience_roles,
                    public_privacy_policy_edit_required, bouncer_tier, abstained_for_lumped_books,
                    joinable_rate_bps, lumped_summary_rate_bps, unexplained_residual_rate_bps,
                    total_voucher_count, total_line_count, total_debit_krw, total_credit_krw,
                    trial_balance_drift_krw, tier1_settled_hard_won_krw, tier2_working_capital_krw,
                    tier3_control_exposure_krw, tier4_statement_bridge_krw, ebit_krw,
                    working_capital_net_krw, workflows_executed_count, scorecard_sha256, created_at_utc
                ) VALUES (?, ?, 'DOUZONE', ?, ARRAY['CFO'], FALSE, 'RED', TRUE,
                          0, 0, 0, 1, 2, 1000, 1000, 0, 0, 0, 0, 0, 0, 0, 12, 'sha256:r', now())
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, redScanId); ps.setString(2, entityA.value); ps.setObject(3, redCertId); ps.executeUpdate()
            }
            val spRedDet = conn.setSavepoint("sp_g3m08_red_detail")
            val redDetErr = assertFailsWith<PSQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sw00_diagnostic_finding (
                        finding_id, scan_id, entity_id, workflow_row_no, workflow_code,
                        reporting_tier, source_doc_id, amount_krw, lag_days,
                        is_misconduct_or_statutory, collapsed_by_brake_b, brake_b_cluster_key,
                        detail_json, created_at_utc
                    ) VALUES (?, ?, ?, 5, 'WF05_LEAK', 'TIER1_SETTLED_HARD_WON', 'V-RED', 0, NULL, FALSE, FALSE, NULL, '{"recoverable_krw": 500000}'::jsonb, now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID()); ps.setObject(2, redScanId); ps.setString(3, entityA.value); ps.executeUpdate()
                }
            }
            assertEquals("23514", redDetErr.sqlState, "G3-M08(c): RED finding with amount_krw=0 and nonzero detail_json.recoverable_krw must fail with 23514")
            conn.rollback(spRedDet)
            conn.rollback()
        }

        // =========================================================================
        // G3-m01, G3-m02, G3-m05: SQL comment stripping, trimmed clusterKey persistence, and unpadded artifact.fileName!
        // =========================================================================
        // G3-m01: Commented DROP SCHEMA ignored; inline comment-split DROP /* x */ SCHEMA caught!
        val safeCommentSql = "-- DROP SCHEMA public;\nSELECT 1;"
        val strippedSafe = SqlMigrationBootstrap.stripSqlComments(safeCommentSql)
        assertFalse(strippedSafe.contains("DROP SCHEMA"), "G3-m01: Commented DDL must be stripped before scanning")
        val sneakySql = "DROP /* bypass */ SCHEMA public;"
        val strippedSneaky = SqlMigrationBootstrap.stripSqlComments(sneakySql)
        assertTrue(Regex("""\bDROP\s+SCHEMA\b""", RegexOption.IGNORE_CASE).containsMatchIn(strippedSneaky), "G3-m01: Inline comment-split DROP /* bypass */ SCHEMA must be caught")

        // G3-m02: ConventionClusterService persists trimmed clusterKey consistently!
        val clusterSvc = ConventionClusterService(writerPool, writeGate = writeGate)
        val rawPaddedKey = "  CONV_MISSING_COST_CENTER:g3m02_${UUID.randomUUID().toString().take(6)}  "
        val resSha1 = clusterSvc.persistClusterResolution(
            resolution = RatifiedClusterResolution(
                entityId = entityA,
                clusterKey = rawPaddedKey,
                category = ConventionCategory.CONV_MISSING_COST_CENTER,
                disposition = ClusterResolutionDisposition.ACCEPT_FIRM_CONVENTION,
                resolvedBySeatId = cfoActorA.seatId!!,
                collapsedRowCount = 3,
                sampleDocIds = listOf("V-G3M02"),
                resolvedAtUtc = fixedNow,
            ),
            actor = cfoActorA,
        )
        val resSha2 = clusterSvc.persistClusterResolution(
            resolution = RatifiedClusterResolution(
                entityId = entityA,
                clusterKey = rawPaddedKey.trim(),
                category = ConventionCategory.CONV_MISSING_COST_CENTER,
                disposition = ClusterResolutionDisposition.ACCEPT_FIRM_CONVENTION,
                resolvedBySeatId = cfoActorA.seatId!!,
                collapsedRowCount = 3,
                sampleDocIds = listOf("V-G3M02"),
                resolvedAtUtc = fixedNow,
            ),
            actor = cfoActorA,
        )
        assertEquals(resSha1, resSha2, "G3-m02: Trimmed repeat lookup must return identical digest")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            conn.prepareStatement("SELECT cluster_key FROM onboarding.convention_cluster_rule WHERE entity_id = ? AND cluster_key = ?").use { ps ->
                ps.setString(1, entityA.value)
                ps.setString(2, rawPaddedKey.trim())
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next(), "G3-m02: Persisted cluster_key must be trimmed in PG18")
                    assertEquals(rawPaddedKey.trim(), rs.getString(1))
                }
            }
            conn.commit()
        }

        // G3-m05: Leading/trailing whitespace in artifact.fileName fails closed!
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(g3m01Art.copy(fileName = " ${g3m01Art.fileName} "), verifierKey = testKey)
            }.code,
        )
    }

    @Test
    fun test16Round4BlockersG4B01ToG4B09LiveExploits() {
        val testKey = ByteArray(32) { (0x91 + it).toByte() }
        val nonShadowSvc = Sw00FreeScanService(
            writerPool = writerPool,
            shadowScope = null,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
            writeGate = writeGate,
            verifierKey = testKey,
        )
        val bt17Svc = Bt17UnseenSchemaService(writerPool, verifierKey = testKey)

        // =========================================================================
        // G4-B01: All 12 Korean double-surname 4-char names (남궁민수, 제갈공명, 선우용녀, 독고민수)
        // MUST be scrubbed & air-lock enforced (previously missing non-capturing parens broke 11/12)!
        // =========================================================================
        val g4b01Csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요
            2026-11-15,V-G4B01,50100,상품매입,V-01,100000,0,남궁민수 제갈공명 선우용녀 독고민수 확인
            2026-11-15,V-G4B01,25100,외상매입금,V-01,0,100000,황보영희 사공민재 지급
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val g4b01Art = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("g4b01_double_surname.csv", g4b01Csv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        val g4b01Out = String(g4b01Art.scrubbedBytes, StandardCharsets.UTF_8)
        for (rawName in listOf("남궁민수", "제갈공명", "선우용녀", "독고민수", "황보영희", "사공민재")) {
            assertFalse(g4b01Out.contains(rawName), "G4-B01: Double-surname name '$rawName' must be scrubbed")
            assertTrue(
                Sw00LocalPiiScrubber.detectResidualPiiInText("TEST", "메모 $rawName 정산").isNotEmpty(),
                "G4-B01: Air-lock must detect raw double-surname name '$rawName'",
            )
        }
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g4b01Art, verifierKey = testKey)

        // =========================================================================
        // G4-B02: Sparse XLSX <c> cells omitting `r` attribute resolve via prevColIdx + 1 (col H = 담당자),
        // NOT ordinal cell count (col C), redacting BOTH Latin ("John Doe") and 2-char Korean ("이수")!
        // =========================================================================
        fun buildSparseOmittedRefXlsx(person1: String, person2: String): ByteArray {
            val baos = ByteArrayOutputStream()
            ZipOutputStream(baos).use { zos ->
                fun put(name: String, content: String) {
                    zos.putNextEntry(ZipEntry(name))
                    zos.write(content.toByteArray(StandardCharsets.UTF_8))
                    zos.closeEntry()
                }
                put(
                    "[Content_Types].xml",
                    """<?xml version="1.0" encoding="UTF-8"?>
                    <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
                      <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
                      <Default Extension="xml" ContentType="application/xml"/>
                      <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
                      <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
                    </Types>""".trimIndent(),
                )
                put(
                    "xl/workbook.xml",
                    """<?xml version="1.0" encoding="UTF-8"?>
                    <workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
                      <sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>
                    </workbook>""".trimIndent(),
                )
                // Row 1 has explicit columns A..H (H = 담당자). Row 2/3 skip B..F and jump straight to G,
                // then omit `r` on the next cell -> prevColIdx + 1 = H (담당자), NOT ordinal C!
                put(
                    "xl/worksheets/sheet1.xml",
                    """<?xml version="1.0" encoding="UTF-8"?>
                    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                      <sheetData>
                        <row r="1">
                          <c r="A1" t="str"><v>전표일자</v></c>
                          <c r="B1" t="str"><v>전표번호</v></c>
                          <c r="C1" t="str"><v>계정코드</v></c>
                          <c r="D1" t="str"><v>계정과목</v></c>
                          <c r="E1" t="str"><v>차변금액</v></c>
                          <c r="F1" t="str"><v>대변금액</v></c>
                          <c r="G1" t="str"><v>적요</v></c>
                          <c r="H1" t="str"><v>담당자</v></c>
                        </row>
                        <row r="2">
                          <c r="A2" t="str"><v>2026-11-15</v></c>
                          <c r="G2" t="str"><v>sparse row 1</v></c>
                          <c t="str"><v>$person1</v></c>
                        </row>
                        <row r="3">
                          <c r="A3" t="str"><v>2026-11-15</v></c>
                          <c r="G3" t="str"><v>sparse row 2</v></c>
                          <c t="str"><v>$person2</v></c>
                        </row>
                      </sheetData>
                    </worksheet>""".trimIndent(),
                )
            }
            return baos.toByteArray()
        }
        val sparseRaw = buildSparseOmittedRefXlsx("John Doe", "이수")
        val sparseArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("g4b02_sparse.xlsx", sparseRaw),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        Sw00LocalPiiScrubber.assertAirLockZeroPii(sparseArt, verifierKey = testKey)
        val sparseSheetOut = ZipInputStream(java.io.ByteArrayInputStream(sparseArt.scrubbedBytes)).use { zis ->
            var found = ""
            while (true) {
                val e = zis.nextEntry ?: break
                if (e.name == "xl/worksheets/sheet1.xml") {
                    found = zis.readBytes().toString(StandardCharsets.UTF_8)
                    break
                }
            }
            found
        }
        assertFalse(sparseSheetOut.contains("John Doe"), "G4-B02: Sparse omitted-r cell under col H (담당자) must redact 'John Doe'")
        assertFalse(sparseSheetOut.contains("이수"), "G4-B02: Sparse omitted-r cell under col H (담당자) must redact '이수'")
        val forgedSparse = Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
            artifact = sparseArt.copy(scrubbedBytes = sparseRaw),
            verifierKey = testKey,
        )
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(forgedSparse, verifierKey = testKey)
            }.code,
            "G4-B02: Air-lock must reject unredacted sparse omitted-r 담당자 cells",
        )

        // =========================================================================
        // G4-B03: "Credit Card Number" column MUST NOT be misclassified as money column via "credit";
        // compact 16-digit PANs (Visa 4532015112830366, MC 5425233430109903) MUST be scrubbed & blocked!
        // =========================================================================
        val g4b03Csv = """
            전표일자,전표번호,계정코드,계정과목,차변금액,대변금액,Credit Card Number
            2026-11-15,V-CC1,82500,소모품비,50000,0,4532015112830366
            2026-11-15,V-CC1,25300,미지급금,0,50000,5425233430109903
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val g4b03Art = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("g4b03_credit_card_col.csv", g4b03Csv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        val g4b03Out = String(g4b03Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(g4b03Out.contains("4532015112830366"), "G4-B03: Visa PAN in 'Credit Card Number' col must be scrubbed")
        assertFalse(g4b03Out.contains("5425233430109903"), "G4-B03: Mastercard PAN in 'Credit Card Number' col must be scrubbed")
        assertTrue(g4b03Out.contains("TOK_CARD_"), "G4-B03: Scrubbed PANs must tokenize as TOK_CARD_")
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g4b03Art, verifierKey = testKey)
        val forgedG4b03 = Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
            artifact = g4b03Art.copy(scrubbedBytes = g4b03Csv),
            verifierKey = testKey,
        )
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(forgedG4b03, verifierKey = testKey)
            }.code,
            "G4-B03: Air-lock must reject unredacted compact PANs in 'Credit Card Number' column",
        )

        // =========================================================================
        // G4-B04: (a) Unicode Nd digits (Arabic-Indic ٠-٩ & Math Bold 𝟎-𝟗);
        // (b) ROLE_INLINE_NAME_REGEX punctuation/honorifics ("담당자: 이수. 담당자: 김하늘빛님.") WITHOUT false-flagging "대표이사 결재 완료";
        // (c) "(02)1234-5678", dotted BizNo "123.45.12344", 15d Amex "378282246310005" & 19d PAN "4000123456789012343"!
        // =========================================================================
        val arabicPhone = "\u0660\u0661\u0660-\u0661\u0662\u0663\u0664-\u0665\u0666\u0667\u0668"
        val mathBoldRrn = "\uD835\uDFD6\uD835\uDFD3\uD835\uDFCE\uD835\uDFD2\uD835\uDFCF\uD835\uDFD0-\uD835\uDFCF\uD835\uDFD0\uD835\uDFD1\uD835\uDFD2\uD835\uDFD3\uD835\uDFD4\uD835\uDFCF"
        val g4b04Csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요
            2026-11-15,V-B04-1,50100,상품매입,V-01,100000,0,아랍전화 $arabicPhone 볼드주민 $mathBoldRrn
            2026-11-15,V-B04-1,25100,외상매입금,V-01,0,100000,담당자: 이수. 담당자: 김하늘빛님. 대표이사 결재 완료
            2026-11-15,V-B04-2,82500,소모품비,V-02,50000,0,유선 (02)1234-5678 사업자 123.45.12344 아멕스 378282246310005 비자19 4000123456789012343
            2026-11-15,V-B04-2,25300,미지급금,V-02,0,50000,대표이사 결재 완료 정상 전표
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val g4b04Art = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("g4b04_patterns.csv", g4b04Csv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        val g4b04Out = String(g4b04Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(g4b04Out.contains("010-1234-5678") || g4b04Out.contains(arabicPhone), "G4-B04(a): Arabic-Indic phone must be folded & scrubbed")
        assertFalse(g4b04Out.contains("850412-1234561") || g4b04Out.contains(mathBoldRrn), "G4-B04(a): Math-Bold RRN must be folded & scrubbed")
        assertFalse(g4b04Out.contains("이수"), "G4-B04(b): '담당자: 이수.' must be scrubbed")
        assertFalse(g4b04Out.contains("김하늘빛"), "G4-B04(b): '담당자: 김하늘빛님.' must be scrubbed")
        assertTrue(g4b04Out.contains("대표이사 결재 완료"), "G4-B04(b): '대표이사 결재 완료' must NOT be falsely rewritten or flagged")
        assertFalse(g4b04Out.contains("(02)1234-5678"), "G4-B04(c): Parenthesized landline '(02)1234-5678' must be scrubbed")
        assertFalse(g4b04Out.contains("123.45.12344"), "G4-B04(c): Dotted sole-prop BizNo '123.45.12344' must be scrubbed")
        assertFalse(g4b04Out.contains("378282246310005"), "G4-B04(c): 15-digit Amex PAN must be scrubbed")
        assertFalse(g4b04Out.contains("4000123456789012343"), "G4-B04(c): 19-digit Luhn PAN must be scrubbed")
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g4b04Art, verifierKey = testKey)
        assertTrue(
            Sw00LocalPiiScrubber.detectResidualPiiInText("TEST", "대표이사 결재 완료").isEmpty(),
            "G4-B04(b): Standalone corporate title '대표이사 결재 완료' must produce 0 leaks",
        )

        // =========================================================================
        // G4-B05: PlantIngestService with Firm #1 shadowScope MUST unconditionally refuse
        // TX-03b even when caller passes workflowCode = "P2P_AP_VOUCHER_SHADOW"!
        // =========================================================================
        val firm1Scope = Firm1ShadowScopeConfig(allowedEntityId = entityA, allowedFormat = Sw00InputFormat.CSV)
        val shadowPlantSvc = PlantIngestService(writerPool, shadowScope = firm1Scope, writeGate = writeGate)
        val plantRestPayload = """{"records":[{"work_order_no":"WO-B05","occurred_on":"2026-11-15","item_id":"SKU-1","lot_id":"LOT-B05","qty_minor":10,"unit_scale":0,"material_cost_krw":5000}]}""".toByteArray(StandardCharsets.UTF_8)
        val g4b05Err = assertFailsWith<OnboardingError> {
            shadowPlantSvc.ingestReadOnlyBatch(
                request = PlantIngestRequest(
                    entityId = entityA,
                    batchId = "PLT-G4B05-BYPASS",
                    inputFormat = PlantInputFormat.REST_JSON,
                    transportVerb = "GET",
                    sourceUri = "https://mes-readonly.internal/api/v1/lots",
                    payloadBytes = plantRestPayload,
                    ingestedAtUtc = fixedNow,
                ),
                workflowCode = Firm1ShadowScopeConfig.P2P_SHADOW_WORKFLOW_CODE,
            )
        }
        assertEquals(
            "ERR_BT05_TX03B_PLANT_COSTING_DISABLED_VERIFIED",
            g4b05Err.code,
            "G4-B05: PlantIngestService in shadow mode must refuse even with workflowCode=P2P_AP_VOUCHER_SHADOW",
        )

        // =========================================================================
        // G4-B06: Spaced Korean account names (`89990 / 급 여`, `89991 / 감가 상각비`) MUST be refused
        // under Firm #1 shadow scope (0 persisted rows), while benign memo "지급 여부 확인" still passes!
        // =========================================================================
        val shadowScanSvc = Sw00FreeScanService(
            writerPool = writerPool,
            shadowScope = firm1Scope,
            executionMode = Sw00ExecutionMode.FIRM1_SHADOW_SCOPED,
            writeGate = writeGate,
            verifierKey = testKey,
        )
        val spacedPayrollCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요
            2026-11-15,V-PAY-SP,89990,급 여,EMP-01,1000000,0,월정산
            2026-11-15,V-PAY-SP,10300,보통예금,BANK-01,0,1000000,출금
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val spacedPayrollArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("g4b06_payroll.csv", spacedPayrollCsv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        assertEquals(
            "ERR_BT05_HR03_PAYROLL_DISABLED_VERIFIED",
            assertFailsWith<OnboardingError> {
                shadowScanSvc.executeAndPersistScan(spacedPayrollArt, actor = cfoActorA, nowUtc = fixedNow)
            }.code,
            "G4-B06: Spaced account '89990 / 급 여' must be refused as HR-03 payroll",
        )
        val spacedDepCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요
            2026-11-15,V-DEP-SP,89991,감가 상각비,INT-01,500000,0,월상각
            2026-11-15,V-DEP-SP,25300,미지급금,V-01,0,500000,대체
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val spacedDepArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("g4b06_dep.csv", spacedDepCsv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        assertEquals(
            "ERR_BT05_FIXED_ASSETS_DISABLED_VERIFIED",
            assertFailsWith<OnboardingError> {
                shadowScanSvc.executeAndPersistScan(spacedDepArt, actor = cfoActorA, nowUtc = fixedNow)
            }.code,
            "G4-B06: Spaced account '89991 / 감가 상각비' must be refused as fixed assets",
        )
        // Benign AP memo "지급 여부 확인" must NOT false-trip "급여" across word boundary!
        val benignMemoCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요
            2026-11-15,V-OK-MEMO,50100,상품매입,V-01,200000,0,지급 여부 확인 완료
            2026-11-15,V-OK-MEMO,25100,외상매입금,V-01,0,200000,지급 여부 확인 완료
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val benignMemoArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("g4b06_benign.csv", benignMemoCsv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        val benignScan = shadowScanSvc.executeAndPersistScan(benignMemoArt, actor = cfoActorA, nowUtc = fixedNow)
        assertEquals(BouncerTier.GREEN, benignScan.bouncer.tier)

        // =========================================================================
        // G4-B07: Caller-constructed unpersisted all-zero FrozenDeterministicErpMapper on an unbalanced ₩1M ledger
        // MUST fail closed in BOTH Sw00FreeScanAnalyzer (ERR_BT17_ZERO_LEDGER_OR_UNMAPPED_AMOUNT_QUARANTINED)
        // AND Sw00FreeScanService (ERR_BT17_UNREGISTERED_MAPPER / zero-gross guard, 0 persisted scans)!
        // =========================================================================
        val g4b07Csv = """
            기장일,전표키,과목코드,과목명,상대처,실차변,실대변,영열1,영열2
            2026-11-15,V-UNBAL-1,50100,상품매입,V-01,1000000,0,0,0
            2026-11-15,V-UNBAL-1,25100,외상매입금,V-01,0,0,0,0
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val g4b07Art = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("g4b07_unregistered_zero.csv", g4b07Csv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        val g4b07Hyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(g4b07Art, verifierKey = testKey)
        val forgedColMap = mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 7, "credit" to 8)
        val forgedZeroMapper = FrozenDeterministicErpMapper(
            mapperId = UUID.randomUUID(),
            entityId = entityA,
            discoveredProfileId = ErpProfileId("BT17_FORGED_ZERO_G4B07"),
            inputFormat = Sw00InputFormat.CSV,
            headerFingerprintSha256 = g4b07Hyg.headerFingerprintSha256,
            discoveryProviderId = "CALLER_FORGED",
            canonicalToColumnIndex = forgedColMap,
            mapperSha256 = Bt17UnseenSchemaMapper.computeMapperSha256(
                entityA,
                ErpProfileId("BT17_FORGED_ZERO_G4B07"),
                Sw00InputFormat.CSV,
                g4b07Hyg.headerFingerprintSha256,
                "CALLER_FORGED",
                forgedColMap,
            ),
            frozenAtUtc = fixedNow,
        )
        assertEquals(
            "ERR_BT17_ZERO_LEDGER_OR_UNMAPPED_AMOUNT_QUARANTINED",
            assertFailsWith<OnboardingError> {
                Sw00FreeScanAnalyzer.analyze(g4b07Art, frozenMapper = forgedZeroMapper, verifierKey = testKey)
            }.code,
            "G4-B07: Direct analyze with all-zero mapper must fail closed even without DB service",
        )
        // Also test a valid non-zero UNPERSISTED mapper directly against Sw00FreeScanService -> MUST reject ERR_BT17_UNREGISTERED_MAPPER!
        val validColMap = mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6)
        val unpersistedRealMapper = FrozenDeterministicErpMapper(
            mapperId = UUID.randomUUID(),
            entityId = entityA,
            discoveredProfileId = ErpProfileId("BT17_UNPERSISTED_G4B07"),
            inputFormat = Sw00InputFormat.CSV,
            headerFingerprintSha256 = g4b07Hyg.headerFingerprintSha256,
            discoveryProviderId = "CALLER_UNPERSISTED",
            canonicalToColumnIndex = validColMap,
            mapperSha256 = Bt17UnseenSchemaMapper.computeMapperSha256(
                entityA,
                ErpProfileId("BT17_UNPERSISTED_G4B07"),
                Sw00InputFormat.CSV,
                g4b07Hyg.headerFingerprintSha256,
                "CALLER_UNPERSISTED",
                validColMap,
            ),
            frozenAtUtc = fixedNow,
        )
        assertEquals(
            "ERR_BT17_UNREGISTERED_MAPPER",
            assertFailsWith<OnboardingError> {
                nonShadowSvc.executeAndPersistScan(g4b07Art, actor = cfoActorA, frozenMapper = unpersistedRealMapper, nowUtc = fixedNow)
            }.code,
            "G4-B07: Sw00FreeScanService must reject any FrozenDeterministicErpMapper not persisted in onboarding.bt17_discovered_mapper",
        )

        // =========================================================================
        // G4-B08: 77/513 = 15.0097% > 15% MUST abstain (lumpedSummaryRateBps = 1501, RED, persisted cleanly in PG18)!
        // =========================================================================
        val g4b08Csv = buildString {
            appendLine("전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요")
            for (i in 1..513) {
                val memo = if (i <= 77) "월합계 세무사 일괄" else "일반 매입 #$i"
                val cp = if (i <= 77) "LUMPED" else "V-01"
                appendLine("2026-11-15,V-B08-$i,50100,상품매입,$cp,10000,0,$memo")
                appendLine("2026-11-15,V-B08-$i,25100,외상매입금,$cp,0,10000,$memo")
            }
        }.toByteArray(StandardCharsets.UTF_8)
        val g4b08Art = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("g4b08_77_of_513.csv", g4b08Csv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        val g4b08Res = nonShadowSvc.executeAndPersistScan(g4b08Art, actor = cfoActorA, nowUtc = fixedNow)
        assertEquals(513, g4b08Res.bouncer.totalVouchers)
        assertEquals(77, g4b08Res.bouncer.lumpedVouchers)
        assertEquals(1501, g4b08Res.bouncer.lumpedSummaryRateBps, "G4-B08: 77/513 must ceiling-round to 1501 bps")
        assertTrue(g4b08Res.bouncer.abstainedForLumpedBooks, "G4-B08: 77/513 (>15%) MUST abstain")
        assertEquals(BouncerTier.RED, g4b08Res.bouncer.tier, "G4-B08: 77/513 (>15%) MUST grade RED")

        // =========================================================================
        // G4-B09: Dated unbalanced voucher `---ADJ-001, 2026-11-15, 50100, ₩999,999` MUST NOT be dropped
        // as a separator line; BT-17 MUST detect the ₩999,999 drift & quarantine instead of freezing!
        // =========================================================================
        val g4b09Csv = """
            전표키,기장일,과목코드,과목명,상대처,차금액,대금액,비고란
            V-OK-1,2026-11-15,50100,상품매입,V-01,100000,0,정상 차변
            V-OK-1,2026-11-15,25100,외상매입금,V-01,0,100000,정상 대변
            ---ADJ-001,2026-11-15,50100,상품매입,V-01,999999,0,불균형 조정전표
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val g4b09Art = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("g4b09_dash_voucher.csv", g4b09Csv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        val g4b09Hyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(g4b09Art, verifierKey = testKey)
        val g4b09Provider = RecordedFixtureSchemaDiscoveryProvider(
            fixturesByHeaderFingerprint = mapOf(
                g4b09Hyg.headerFingerprintSha256 to Bt17SchemaDiscoveryProposal(
                    providerId = "G4B09_FIXTURE",
                    discoveredProfileId = ErpProfileId("BT17_G4B09_DASH"),
                    canonicalToColumnIndex = mapOf(
                        "voucher_no" to 0, "date" to 1, "account_code" to 2, "account_name" to 3,
                        "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7,
                    ),
                ),
            ),
        )
        assertEquals(
            "ERR_BT17_TIEOUT_BREAK_QUARANTINED",
            assertFailsWith<OnboardingError> {
                bt17Svc.discoverFreezeAndMap(entityA, g4b09Art, g4b09Provider, nowUtc = fixedNow)
            }.code,
            "G4-B09: Dated '---ADJ-001' unbalanced voucher must NOT be dropped as separator; BT-17 must quarantine drift",
        )
    }

    @Test
    fun test17Round4MajorsG4M01ToG4M08AndMinorsG4m01ToG4m04LivePg18() {
        val testKey = ByteArray(32) { (0xA3 + it).toByte() }
        val nonShadowSvc = Sw00FreeScanService(
            writerPool = writerPool,
            shadowScope = null,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
            writeGate = writeGate,
            verifierKey = testKey,
        )
        val bt17Svc = Bt17UnseenSchemaService(writerPool, verifierKey = testKey)

        // =========================================================================
        // G4-M01(a): Live PG 18.7 recursive JSONB traversal rejects nested objects, arrays,
        // scientific notation ("1e6"), and plus-signed ("+1000000") monetary fields on RED scans!
        // =========================================================================
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            val redCertId = UUID.randomUUID()
            val redScanId = UUID.randomUUID()
            conn.prepareStatement(
                """
                INSERT INTO onboarding.sw00_zero_pii_certificate (
                    cert_id, entity_id, scan_id, input_format, erp_profile, input_sha256,
                    scrubbed_output_sha256, redaction_counts_json, total_redactions,
                    residual_leak_count, pipa_basis, certificate_sha256, created_at_utc
                ) VALUES (?, ?, ?, 'CSV', 'DOUZONE', 'sha256:g4m01_in', 'sha256:g4m01_out', '{}'::jsonb, 0, 0, 'PIPA_58_2_LOCAL_ZERO_PII', 'sha256:g4m01_cert', now())
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, redCertId); ps.setString(2, entityA.value); ps.setObject(3, redScanId); ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO onboarding.sw00_scan_run (
                    scan_id, entity_id, erp_profile, zero_pii_cert_id, audience_roles,
                    public_privacy_policy_edit_required, bouncer_tier, abstained_for_lumped_books,
                    joinable_rate_bps, lumped_summary_rate_bps, unexplained_residual_rate_bps,
                    total_voucher_count, total_line_count, total_debit_krw, total_credit_krw,
                    trial_balance_drift_krw, tier1_settled_hard_won_krw, tier2_working_capital_krw,
                    tier3_control_exposure_krw, tier4_statement_bridge_krw, ebit_krw,
                    working_capital_net_krw, workflows_executed_count, scorecard_sha256, created_at_utc
                ) VALUES (?, ?, 'DOUZONE', ?, ARRAY['CFO'], FALSE, 'RED', FALSE,
                          5000, 0, 0, 1, 2, 1000, 1000, 0, 0, 0, 0, 0, 0, 0, 12, 'sha256:g4m01_sc', now())
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, redScanId); ps.setString(2, entityA.value); ps.setObject(3, redCertId); ps.executeUpdate()
            }
            val forbiddenRedPayloads = listOf(
                """{"breakdown":{"recoverable_krw":1000000}}""",
                """[{"recoverable_krw":1000000}]""",
                """{"recoverable_krw":"1e6"}""",
                """{"recoverable_krw":"+1000000"}""",
                """{"recoverable_krw":[0, 250000]}""",
            )
            for ((idx, payload) in forbiddenRedPayloads.withIndex()) {
                val sp = conn.setSavepoint("sp_g4m01_$idx")
                val err = assertFailsWith<PSQLException> {
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.sw00_diagnostic_finding (
                            finding_id, scan_id, entity_id, workflow_row_no, workflow_code,
                            reporting_tier, source_doc_id, amount_krw, is_misconduct_or_statutory,
                            collapsed_by_brake_b, detail_json, created_at_utc
                        ) VALUES (?, ?, ?, 4, 'WF04_DUPLICATE_PAYMENT', 'TIER1_SETTLED_HARD_WON',
                                  'V-RED-$idx', 0, TRUE, FALSE, ?::jsonb, now())
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setObject(2, redScanId)
                        ps.setString(3, entityA.value)
                        ps.setString(4, payload)
                        ps.executeUpdate()
                    }
                }
                assertEquals("23514", err.sqlState, "G4-M01(a): RED finding detail_json=$payload must fail with 23514")
                conn.rollback(sp)
            }
            // Zero-valued nested JSONB MUST still succeed cleanly.
            conn.prepareStatement(
                """
                INSERT INTO onboarding.sw00_diagnostic_finding (
                    finding_id, scan_id, entity_id, workflow_row_no, workflow_code,
                    reporting_tier, source_doc_id, amount_krw, is_misconduct_or_statutory,
                    collapsed_by_brake_b, detail_json, created_at_utc
                ) VALUES (?, ?, ?, 4, 'WF04_DUPLICATE_PAYMENT', 'TIER1_SETTLED_HARD_WON',
                          'V-RED-OK', 0, TRUE, FALSE, '{"breakdown":{"recoverable_krw":"0"},"monetary_suppressed_for_red_bouncer":true}'::jsonb, now())
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID()); ps.setObject(2, redScanId); ps.setString(3, entityA.value); ps.executeUpdate()
            }
            conn.rollback()
        }

        // =========================================================================
        // G4-M01(b): Live PG 18.7 V004 -> V005 upgrade where a same-tenant legacy mismatched-key
        // sbs_export_batch ('LEGACY') points to an unlinked outbox with export_batch_key='SBS-RIGHTFUL'
        // MUST set 'LEGACY' to v005_unique_enforced=FALSE so rightful batch 'SBS-RIGHTFUL' inserts cleanly!
        // =========================================================================
        val g4m01Db = "os_g4m01b_${UUID.randomUUID().toString().replace("-", "").take(8)}"
        val tmpCfg = baseCfg.copy(database = g4m01Db)
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("DROP DATABASE IF EXISTS $g4m01Db WITH (FORCE)")
                st.execute("CREATE DATABASE $g4m01Db")
            }
        }
        try {
            DatabasePool.bootstrapSchemaAndRoles(tmpCfg, resetSchemas = false)
            DatabasePool.preProvisionPeriods(tmpCfg, listOf(PeriodId("2026-11")))
            val v1To4G4 = OnboardingDatabaseBootstrap.applyForwardMigrations(tmpCfg, targetMaxVersion = 4)
            assertEquals(4, v1To4G4.currentVersion)
            val tmpPool = DatabasePool.createPool(tmpCfg, tmpCfg.writerRole, tmpCfg.writerPassword, "g4m01b-w", maxPoolSize = 4)
            try {
                val ent = "KR-ENT-G4M01B"
                val outboxId = UUID.randomUUID()
                DriverManager.getConnection(tmpCfg.jdbcUrl(), tmpCfg.superUser, tmpCfg.superPassword).use { conn ->
                    conn.autoCommit = false
                    conn.createStatement().use { st ->
                        st.execute(
                            """
                            INSERT INTO public.outbound_dispatch_outbox (
                                outbox_id, entity_id, export_batch_key, target_channel, payload_sha256, status
                            ) VALUES ('$outboxId', '$ent', 'SBS-RIGHTFUL', 'SBS_ERP_FILE', 'sha256:p', 'QUEUED')
                            """.trimIndent(),
                        )
                        // Seed same-tenant legacy V004 row with MISMATCHED batch_id='LEGACY' (vs export_batch_key='SBS-RIGHTFUL')!
                        st.execute(
                            """
                            INSERT INTO onboarding.sbs_export_batch (
                                batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                                voucher_count, line_count, total_debit_krw, total_credit_krw,
                                payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc
                            ) VALUES ('LEGACY', '$ent', DATE '2026-11-10', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                                      1, 2, 1000, 1000, 'sha256:p', 'sha256:m', '{}'::jsonb, '$outboxId', now())
                            """.trimIndent(),
                        )
                    }
                    conn.commit()
                }
                val upg = OnboardingDatabaseBootstrap.applyForwardMigrations(tmpCfg)
                assertEquals(5, upg.currentVersion)
                // Rightful batch 'SBS-RIGHTFUL' MUST insert cleanly without 23505 collision against legacy 'LEGACY'!
                tmpPool.connection.use { conn ->
                    conn.autoCommit = false
                    OnboardingDatabaseBootstrap.setLocalEntityContext(conn, ent)
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.sbs_export_batch (
                            batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                            voucher_count, line_count, total_debit_krw, total_credit_krw,
                            payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc
                        ) VALUES ('SBS-RIGHTFUL', ?, DATE '2026-11-11', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                                  1, 2, 1000, 1000, 'sha256:p2', 'sha256:m2', '{}'::jsonb, ?, now())
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setString(1, ent)
                        ps.setObject(2, outboxId)
                        assertEquals(1, ps.executeUpdate(), "G4-M01(b): Rightful batch 'SBS-RIGHTFUL' must not be blocked by mismatched legacy row")
                    }
                    conn.commit()
                }
            } finally {
                tmpPool.close()
            }
        } finally {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st -> st.execute("DROP DATABASE IF EXISTS $g4m01Db WITH (FORCE)") }
                }
            }
        }

        // =========================================================================
        // G4-M02(a)(b)(c): "Doe, John" in 담당자 (no self-broken cert), full-width header ｆｕｌｌ＿ｎａｍｅ,
        // and formula-escaped missing optional date `'-` in parseOptionalDateStrict!
        // =========================================================================
        val g4m02Csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,담당자,ｆｕｌｌ＿ｎａｍｅ,지급일,적요
            2026-11-15,V-M02,50100,상품매입,V-01,100000,0,"Doe, John",Alice Walker,-,John Doe 검수 완료
            2026-11-15,V-M02,25100,외상매입금,V-01,0,100000,"Doe, John",Alice Walker,-,Alice Walker 승인
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val g4m02Art = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("g4m02_comma_fw_date.csv", g4m02Csv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        Sw00LocalPiiScrubber.assertAirLockZeroPii(g4m02Art, verifierKey = testKey)
        val g4m02Out = String(g4m02Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(g4m02Out.contains("Doe, John") || g4m02Out.contains("John Doe"), "G4-M02(a): 'Doe, John' & 'John Doe' must be scrubbed with valid cert")
        assertFalse(g4m02Out.contains("Alice Walker"), "G4-M02(b): Full-width header ｆｕｌｌ＿ｎａｍｅ must redact 'Alice Walker'")
        val g4m02Ledger = Sw00ErpNormalizer.normalizeScrubbedArtifact(g4m02Art, verifierKey = testKey)
        assertEquals(2, g4m02Ledger.lines.size, "G4-M02(c): Formula-escaped '- optional date must parse cleanly as null")
        assertNull(g4m02Ledger.lines[0].paidDate)

        // =========================================================================
        // G4-M03(a)(b)(c): PlantIngest space-separated UTC timestamp -> KST date,
        // OPC-UA wrapped scrap_qty_minor/cost scale validation, and REST qty_scaled vs qty_minor/unit_scale conflict!
        // =========================================================================
        val spaceTsJson = """{"records":[{"work_order_no":"WO-TS","occurred_on":"2026-11-30 23:30:00Z","item_id":"SKU-1","lot_id":"LOT-TS","qty_minor":10,"unit_scale":0,"material_cost_krw":1000}]}""".toByteArray(StandardCharsets.UTF_8)
        val (_, tsRows) = PlantPayloadNormalizer.normalize(
            PlantIngestRequest(entityA, "PLT-G4M03A", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/v1", spaceTsJson, ingestedAtUtc = fixedNow),
        )
        assertEquals(LocalDate.of(2026, 12, 1), tsRows.single().occurredOn, "G4-M03(a): '2026-11-30 23:30:00Z' must convert to KST 2026-12-01")
        assertEquals("2026-12", tsRows.single().attributedPeriod.value)

        val opcScrapConflict = """{"messageType":"ReadResponse","messages":[{"payload":{"work_order_no":"WO-1","occurred_on":"2026-11-15","item_id":"SKU-1","lot_id":"L1","unit_scale":2,"qty_minor":{"v":100,"scale":2},"scrap_qty_minor":{"v":10,"scale":3},"material_cost_krw":1000}}]}""".toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_PLANT_OPCUA_SCALE_CONFLICT",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(PlantIngestRequest(entityA, "PLT-G4M03B1", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes", opcScrapConflict, ingestedAtUtc = fixedNow))
            }.code,
            "G4-M03(b): OPC-UA wrapped scrap_qty_minor scale mismatch must fail closed",
        )
        val opcCostScaleConflict = """{"messageType":"ReadResponse","messages":[{"payload":{"work_order_no":"WO-1","occurred_on":"2026-11-15","item_id":"SKU-1","lot_id":"L1","unit_scale":0,"qty_minor":100,"material_cost_krw":{"v":50000,"scale":2}}}]}""".toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_PLANT_OPCUA_SCALE_CONFLICT",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(PlantIngestRequest(entityA, "PLT-G4M03B2", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes", opcCostScaleConflict, ingestedAtUtc = fixedNow))
            }.code,
            "G4-M03(b): OPC-UA KRW cost field with non-zero scale must fail closed",
        )
        val restQtyScaleConflict = """{"records":[{"work_order_no":"WO-C","occurred_on":"2026-11-15","item_id":"SKU-1","lot_id":"L1","qty_scaled":{"v":1000,"scale":2},"qty_minor":1000,"unit_scale":0,"material_cost_krw":1000}]}""".toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_PLANT_QTY_SCALE_CONFLICT",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(PlantIngestRequest(entityA, "PLT-G4M03C1", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/v1", restQtyScaleConflict, ingestedAtUtc = fixedNow))
            }.code,
            "G4-M03(c): Conflicting REST qty_scaled vs unit_scale must fail closed",
        )
        val restQtyValConflict = """{"records":[{"work_order_no":"WO-C2","occurred_on":"2026-11-15","item_id":"SKU-1","lot_id":"L1","qty_scaled":{"v":1000,"scale":2},"qty_minor":500,"material_cost_krw":1000}]}""".toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_PLANT_QTY_SCALE_CONFLICT",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(PlantIngestRequest(entityA, "PLT-G4M03C2", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/v1", restQtyValConflict, ingestedAtUtc = fixedNow))
            }.code,
            "G4-M03(c): Conflicting REST qty_scaled.v vs qty_minor must fail closed",
        )

        // =========================================================================
        // G4-M04(a)(b)(c): RuleReplyCompiler dynamic in-batch VAT reclass check, credit-side VAT output default 25500
        // (rejecting input-VAT 13500 on credit), and consistent Unicode case-folding ("ß" vs "SS")!
        // =========================================================================
        val inBatchVatProg = RuleReplyCompiler.compile(
            entityA,
            listOf(
                RatifiedRuleReply(
                    ruleId = "G4M04A-R1",
                    predicate = RuleReplyPredicate(accountCodeEquals = "83100"),
                    actionKind = RuleReplyActionKind.RECLASSIFY_ACCOUNT,
                    targetAccountCode = "13500",
                    targetAccountName = "부가세대급금",
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "선급부가세 재분류",
                ),
                RatifiedRuleReply(
                    ruleId = "G4M04A-R2",
                    predicate = RuleReplyPredicate(accountCodeEquals = "82500"),
                    actionKind = RuleReplyActionKind.SPLIT_GROSS_TO_NET_AND_VAT_10PCT,
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "부가세 분리",
                ),
            ),
        )
        val inBatchLines = listOf(
            NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-INBATCH", LocalDate.of(2026, 11, 15), "83100", "잡비", "V1", 10_000L, 0L, "vat"),
            NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-INBATCH", LocalDate.of(2026, 11, 15), "82500", "소모품비", "V1", 110_000L, 0L, "gross"),
            NormalizedJournalLine(3, Sw00ErpProfile.DOUZONE, "V-INBATCH", LocalDate.of(2026, 11, 15), "25100", "외상매입금", "V1", 0L, 120_000L, "ap"),
        )
        assertEquals(
            "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
            assertFailsWith<OnboardingError> {
                RuleReplyCompiler.applyBatchDeterministic(inBatchVatProg, "RUN-G4M04A", inBatchLines)
            }.code,
            "G4-M04(a): In-batch RECLASSIFY_ACCOUNT to 13500 + SPLIT must fail closed",
        )
        // G4-M04(b): Credit-side split defaults to 25500 부가세예수금; explicit 13500 rejected!
        val creditSplitProg = RuleReplyCompiler.compile(
            entityA,
            listOf(
                RatifiedRuleReply(
                    ruleId = "G4M04B-CR",
                    predicate = RuleReplyPredicate(accountCodeEquals = "40100"),
                    actionKind = RuleReplyActionKind.SPLIT_GROSS_TO_NET_AND_VAT_10PCT,
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "매출 부가세예수금 분리",
                ),
            ),
        )
        val creditSplitLines = listOf(
            NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-CR-SPL", LocalDate.of(2026, 11, 15), "10800", "외상매출금", "C1", 110_000L, 0L, "ar"),
            NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-CR-SPL", LocalDate.of(2026, 11, 15), "40100", "상품매출", "C1", 0L, 110_000L, "rev"),
        )
        val creditSplitRes = RuleReplyCompiler.applyBatchDeterministic(creditSplitProg, "RUN-G4M04B-OK", creditSplitLines)
        val emittedCreditVat = creditSplitRes.allOutputLines.single { it.accountCode == "25500" }
        assertEquals("부가세예수금", emittedCreditVat.accountName, "G4-M04(b): Credit split must default to 25500 부가세예수금")
        assertEquals(10_000L, emittedCreditVat.creditKrw)
        val badCreditSplitProg = RuleReplyCompiler.compile(
            entityA,
            listOf(
                RatifiedRuleReply(
                    ruleId = "G4M04B-BAD",
                    predicate = RuleReplyPredicate(accountCodeEquals = "40100"),
                    actionKind = RuleReplyActionKind.SPLIT_GROSS_TO_NET_AND_VAT_10PCT,
                    vatAccountCode = "13500",
                    vatAccountName = "부가세대급금",
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "잘못된 대변 대급금",
                ),
            ),
        )
        assertEquals(
            "ERR_RULE_REPLY_INVALID_VAT_DIRECTION",
            assertFailsWith<OnboardingError> {
                RuleReplyCompiler.applyBatchDeterministic(badCreditSplitProg, "RUN-G4M04B-BAD", creditSplitLines)
            }.code,
            "G4-M04(b): Explicit input-VAT 13500 on credit-side split must fail closed",
        )
        // G4-M04(c): "ß" vs "SS" must NOT collide in programSha256 when matching differs!
        val predSharpS = RuleReplyPredicate(evidenceTypeEquals = "ß")
        val predDoubleS = RuleReplyPredicate(evidenceTypeEquals = "SS")
        assertNotEquals(predSharpS.canonicalSignature(), predDoubleS.canonicalSignature(), "G4-M04(c): 'ß' and 'SS' must have distinct canonical signatures")
        val ssLine = NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-SS", LocalDate.of(2026, 11, 15), "50100", "상품매입", "V1", 1000L, 0L, "m", evidenceType = "ss")
        assertFalse(predSharpS.matches(ssLine))
        assertTrue(predDoubleS.matches(ssLine))

        // =========================================================================
        // G4-M05(a)(b): Balanced +₩100k/-₩100k reversal-only ledger passes BT-17 (gross>0, net=0);
        // bare Latin personal name "John Doe" in CSV header refused BEFORE discoverSchema is invoked!
        // =========================================================================
        val revOnlyCsv = """
            기장일,전표키,과목코드,과목명,상대처,차금액,대금액,비고란
            2026-11-15,V-REV-1,50100,상품매입,V-01,100000,0,원거래 차변
            2026-11-15,V-REV-1,25100,외상매입금,V-01,0,100000,원거래 대변
            2026-11-15,V-REV-2,50100,상품매입,V-01,-100000,0,역분개 차변
            2026-11-15,V-REV-2,25100,외상매입금,V-01,0,-100000,역분개 대변
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val revOnlyArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g4m05a_rev_only.csv", revOnlyCsv), localSalt, entityA, verifierKey = testKey)
        val revOnlyHyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(revOnlyArt, verifierKey = testKey)
        val revOnlyProvider = RecordedFixtureSchemaDiscoveryProvider(
            fixturesByHeaderFingerprint = mapOf(
                revOnlyHyg.headerFingerprintSha256 to Bt17SchemaDiscoveryProposal(
                    providerId = "G4M05A_FIXTURE",
                    discoveredProfileId = ErpProfileId("BT17_G4M05A_REVONLY"),
                    canonicalToColumnIndex = mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7),
                ),
            ),
        )
        val revOnlyRes = bt17Svc.discoverFreezeAndMap(entityA, revOnlyArt, revOnlyProvider, nowUtc = fixedNow)
        assertEquals(0L, revOnlyRes.totalDebitKrw)
        assertEquals(0L, revOnlyRes.trialBalanceDriftKrw)
        assertEquals(4, revOnlyRes.ledger.lines.size, "G4-M05(a): Balanced +100k/-100k reversal-only ledger must pass BT-17")

        val latinHeaderCsv = """
            기장일,전표키,과목코드,차금액,대금액,John Doe
            2026-11-15,V-LH-1,50100,100000,0,memo
            2026-11-15,V-LH-1,25100,0,100000,memo
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val latinHeaderArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g4m05b_latin_hdr.csv", latinHeaderCsv), localSalt, entityA, verifierKey = testKey)
        var providerCalls = 0
        val spyProvider = object : UnseenSchemaDiscoveryProvider {
            override val providerId: String = "SPY"
            override fun discoverSchema(probe: Bt17SchemaProbe): Bt17SchemaDiscoveryProposal {
                providerCalls++
                error("discoverSchema must never be invoked on PII header")
            }
        }
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                bt17Svc.discoverFreezeAndMap(entityA, latinHeaderArt, spyProvider, nowUtc = fixedNow)
            }.code,
            "G4-M05(b): Bare Latin name 'John Doe' in header must fail closed before discoverSchema",
        )
        assertEquals(0, providerCalls, "G4-M05(b): Discovery provider must receive 0 calls on PII header")

        // =========================================================================
        // G4-M06(a)(b)(c): 금융상품 != INVENTORY, Hometax <InvoicerParty><ID>, uncached XLSX <f> fails closed!
        // =========================================================================
        for (finProd in listOf("단기금융상품", "금융상품", "장기금융상품", "유가증권")) {
            assertEquals(
                CanonicalKoreanAccountClass.OTHER,
                KoreanAccountClassifier.classify("10400", finProd),
                "G4-M06(a): '$finProd' must NOT classify as INVENTORY",
            )
        }
        assertEquals(CanonicalKoreanAccountClass.INVENTORY, KoreanAccountClassifier.classify("14600", "상품"))
        val hometaxXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <TaxInvoice>
              <IssueID>ETAX-G4M06B-01</IssueID>
              <IssueDate>2026-11-15</IssueDate>
              <SupplyDate>2026-11-15</SupplyDate>
              <InvoicerParty><ID>123-81-54321</ID></InvoicerParty>
              <ChargeTotalAmount>1000000</ChargeTotalAmount>
              <TaxTotalAmount>100000</TaxTotalAmount>
              <GrandTotalAmount>1100000</GrandTotalAmount>
              <DescriptionText>원자재 납품</DescriptionText>
            </TaxInvoice>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val hometaxArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g4m06b_hometax.xml", hometaxXml), localSalt, entityA, verifierKey = testKey)
        val hometaxLedger = Sw00ErpNormalizer.normalizeScrubbedArtifact(hometaxArt, verifierKey = testKey)
        assertEquals("123-81-54321", hometaxLedger.lines.first().counterpartyCode, "G4-M06(b): Must extract <InvoicerParty><ID>")
        assertTrue(hometaxLedger.lines.all { it.isJoinable }, "G4-M06(b): Hometax invoice with <InvoicerParty><ID> must be joinable")

        val uncachedFormulaXlsx = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                fun put(name: String, content: String) {
                    zos.putNextEntry(ZipEntry(name)); zos.write(content.toByteArray(StandardCharsets.UTF_8)); zos.closeEntry()
                }
                put("[Content_Types].xml", """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>""")
                put("xl/workbook.xml", """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>""")
                put(
                    "xl/worksheets/sheet1.xml",
                    """<?xml version="1.0" encoding="UTF-8"?>
                    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                      <sheetData>
                        <row r="1">
                          <c r="A1" t="str"><v>전표일자</v></c>
                          <c r="B1" t="str"><v>전표번호</v></c>
                          <c r="C1" t="str"><v>계정코드</v></c>
                          <c r="D1" t="str"><v>차변금액</v></c>
                          <c r="E1" t="str"><v>대변금액</v></c>
                        </row>
                        <row r="2">
                          <c r="A2" t="str"><v>2026-11-15</v></c>
                          <c r="B2" t="str"><v>V-F1</v></c>
                          <c r="C2" t="str"><v>50100</v></c>
                          <c r="D2"><f>100000+200000</f></c>
                          <c r="E2"><v>0</v></c>
                        </row>
                      </sheetData>
                    </worksheet>""".trimIndent(),
                )
            }
            baos.toByteArray()
        }
        val uncachedArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g4m06c_uncached.xlsx", uncachedFormulaXlsx), localSalt, entityA, verifierKey = testKey)
        assertEquals(
            "ERR_SW00_UNCACHED_XLSX_FORMULA",
            assertFailsWith<OnboardingError> {
                Sw00ErpNormalizer.normalizeScrubbedArtifact(uncachedArt, verifierKey = testKey)
            }.code,
            "G4-M06(c): Uncached XLSX <f> formula cell in debit column must fail closed instead of reading 0 KRW",
        )

        // =========================================================================
        // G4-M07(a)(b)(c): Daily-reset ERP voucher "0001" across Nov 1 & Nov 2, reversal outbox linked_event_id
        // manifest_sha256 check, and unbound batch stale clean-reconcile replay watermark freeze!
        // =========================================================================
        val master = sampleSbsMaster()
        val vNov1 = sampleSbsVoucher(eventId = UUID.randomUUID(), debitKrw = 100_000L, memo = "11월1일 매입", lineMemo = "11/1")
            .copy(postingDate = LocalDate.of(2026, 11, 1))
        val vNov2 = sampleSbsVoucher(eventId = UUID.randomUUID(), debitKrw = 200_000L, memo = "11월2일 매입", lineMemo = "11/2")
            .copy(postingDate = LocalDate.of(2026, 11, 2))
        val sbsSvc = SbsErpTransferService(writerPool, writeGate = writeGate)
        val dailyResetBatchId = "SBS-G4M07A-${UUID.randomUUID().toString().take(6)}"
        val dailyBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = dailyResetBatchId,
            entityId = entityA,
            businessDate = LocalDate.of(2026, 11, 2),
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(vNov1, vNov2),
            masterSnapshot = master,
            nowUtc = fixedNow,
        )
        sbsSvc.persistExportBundle(dailyBundle)
        // Both rows share daily-reset erpVoucherNo = "0001" on DIFFERENT postingDates (Nov 1 vs Nov 2)!
        val dailyResetLog = dailyBundle.manifest.vouchers.map { v ->
            ErpPostingLogRow("0001", v.postingDate, ErpVoucherStatus.POSTED, v.debitKrw, v.creditKrw, v.lineCount, v.taggedMemo20ByteSafe)
        }
        val tClean1 = Instant.parse("2026-12-09T01:00:00Z")
        val tClean2 = Instant.parse("2026-12-09T05:00:00Z")
        val recDaily1 = sbsSvc.reconcileAndStampWatermark(
            originalManifest = dailyBundle.manifest,
            erpPostingLog = dailyResetLog,
            erpTrialBalance = dailyBundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) },
            nowUtc = tClean1,
        )
        assertEquals(SbsReconcileStatus.RECONCILED_CLEAN, recDaily1.status, "G4-M07(a): Daily-reset ERP '0001' across Nov 1 & Nov 2 must reconcile cleanly")
        assertTrue(recDaily1.fieldMismatches.isEmpty())
        assertEquals(tClean1, recDaily1.watermarkStampedUtc)
        // G4-M07(c): Replaying stale clean evidence on unbound batch with newer tClean2 MUST NOT advance watermark!
        val recDailyReplay = sbsSvc.reconcileAndStampWatermark(
            originalManifest = dailyBundle.manifest,
            erpPostingLog = dailyResetLog,
            erpTrialBalance = dailyBundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) },
            nowUtc = tClean2,
        )
        assertEquals(recDaily1.reconcileId, recDailyReplay.reconcileId, "G4-M07(c): Unbound clean replay must return original reconcile_id")
        assertEquals(tClean1, recDailyReplay.watermarkStampedUtc, "G4-M07(c): Unbound clean replay must NOT advance watermark to newer nowUtc")

        // G4-M07(b): Tampered linked_event_id manifest_sha256 on reversal outbox MUST fail closed!
        val revParentId = "SBS-G4M07B-${UUID.randomUUID().toString().take(6)}"
        val revParentBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = revParentId,
            entityId = entityA,
            businessDate = LocalDate.of(2026, 11, 3),
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(vNov1),
            masterSnapshot = master,
            nowUtc = fixedNow,
        )
        sbsSvc.persistExportBundle(revParentBundle)
        val dupLog = listOf(
            ErpPostingLogRow("ERP-D1", vNov1.postingDate, ErpVoucherStatus.POSTED, 100_000L, 100_000L, 2, revParentBundle.manifest.vouchers[0].taggedMemo20ByteSafe),
            ErpPostingLogRow("ERP-D2", vNov1.postingDate, ErpVoucherStatus.POSTED, 100_000L, 100_000L, 2, revParentBundle.manifest.vouchers[0].taggedMemo20ByteSafe),
        )
        val dupReport = SbsTransferProtocol.reconcilePostingLog(revParentBundle.manifest, dupLog)
        val revId = "$revParentId-REV1"
        val revBundle = SbsTransferProtocol.generateContraReversalBatch(revId, revParentBundle, dupReport.duplicateDetails, master, nowUtc = fixedNow)
        val wrongRevSubmit = writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = cfoActorA,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.g4m07b_rev_tamper",
                occurredOn = LocalDate.of(2026, 11, 3),
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf("batch_id" to revId, "manifest_sha256" to "0000000000000000000000000000000000000000000000000000000000000000"),
                queueOutboxExportKey = "$revId-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        val tamperedRevOutboxId = assertNotNull(wrongRevSubmit.outboxId)
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.autoCommit = false
            // Bypass trigger ONLY to simulate a pre-existing V004 legacy reversal row with tampered linked_event_id manifest_sha256!
            conn.createStatement().use { st -> st.execute("ALTER TABLE onboarding.sbs_export_batch DISABLE TRIGGER trg_sbs_batch_outbox_tenant_bind") }
            conn.prepareStatement(
                """
                INSERT INTO onboarding.sbs_export_batch (
                    batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                    parent_batch_id, voucher_count, line_count, total_debit_krw, total_credit_krw,
                    payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc, v005_unique_enforced
                ) VALUES (?, ?, DATE '2026-11-03', 'CONTRA_REVERSAL', 'DOUZONE', 'UTF8_BOM',
                          ?, 1, 2, 100000, 100000, ?, ?, '{}'::jsonb, ?, now(), FALSE)
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, revId)
                ps.setString(2, entityA.value)
                ps.setString(3, revParentId)
                ps.setString(4, revBundle.manifest.payloadSha256)
                ps.setString(5, revBundle.manifest.manifestSha256)
                ps.setObject(6, tamperedRevOutboxId)
                ps.executeUpdate()
            }
            conn.createStatement().use { st -> st.execute("ALTER TABLE onboarding.sbs_export_batch ENABLE TRIGGER trg_sbs_batch_outbox_tenant_bind") }
            conn.commit()
        }
        val revLog = dupLog + revBundle.manifest.vouchers.map { r ->
            ErpPostingLogRow("ERP-REV1", r.postingDate, ErpVoucherStatus.POSTED, r.debitKrw, r.creditKrw, r.lineCount, r.taggedMemo20ByteSafe)
        }
        assertEquals(
            "ERR_BATCH_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                sbsSvc.reconcileAndStampWatermark(
                    originalManifest = revParentBundle.manifest,
                    erpPostingLog = revLog,
                    reversalManifests = listOf(revBundle.manifest),
                    erpTrialBalance = revParentBundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) },
                    nowUtc = fixedNow,
                )
            }.code,
            "G4-M07(b): Reversal outbox with mismatched linked_event_id manifest_sha256 must fail closed",
        )

        // =========================================================================
        // G4-M08(a)(b)(c): WF32 distinct-voucher split grouping & Tier-1->Tier-2 exclusion,
        // RED finding strict detail allowlist (no merchant_category), and multi-line WF22/WF36 disambiguation!
        // =========================================================================
        // (a1) Single multi-line card voucher (₩300k + ₩250k under SAME V-SINGLE) must NOT flag SAME_DAY_SPLIT_BILLING!
        val singleCardMultiCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,증빙구분,적요
            2026-11-12,V-SINGLE,81300,접대비,CP-DINER,300000,0,법인카드,식사 1
            2026-11-12,V-SINGLE,81300,접대비,CP-DINER,250000,0,법인카드,음료 2
            2026-11-12,V-SINGLE,25300,미지급금,CP-DINER,0,550000,법인카드,카드결제
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val singleCardArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g4m08a_single_card.csv", singleCardMultiCsv), localSalt, entityA, verifierKey = testKey)
        val singleCardScan = Sw00FreeScanAnalyzer.analyze(singleCardArt, verifierKey = testKey)
        assertTrue(
            singleCardScan.findings.none { it.workflowCode == "WF32_CORP_CARD_POLICY_ANOMALY" },
            "G4-M08(a): Single multi-line voucher must NOT trigger SAME_DAY_SPLIT_BILLING",
        )
        // (a2) Two distinct split vouchers (V-SP1 + V-SP2) ALSO having early AP payout (WF15) must NOT double-count into Tier 2!
        val splitPlusEarlyCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,증빙구분,만기일,지급일,적요
            2026-11-12,V-SP1,81300,접대비,CP-SPLIT,300000,0,법인카드,,,분할 1
            2026-11-12,V-SP1,25100,외상매입금,CP-SPLIT,300000,0,,2026-12-30,2026-11-12,조기지급
            2026-11-12,V-SP1,10300,보통예금,BANK-01,0,600000,,,,출금
            2026-11-12,V-SP2,81300,접대비,CP-SPLIT,300000,0,법인카드,,,분할 2
            2026-11-12,V-SP2,25100,외상매입금,CP-SPLIT,300000,0,,2026-12-30,2026-11-12,조기지급
            2026-11-12,V-SP2,10300,보통예금,BANK-01,0,600000,,,,출금
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val splitPlusEarlyArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g4m08a_split_early.csv", splitPlusEarlyCsv), localSalt, entityA, verifierKey = testKey)
        val splitPlusEarlyScan = Sw00FreeScanAnalyzer.analyze(splitPlusEarlyArt, verifierKey = testKey)
        assertEquals(600_000L, splitPlusEarlyScan.tier1SettledHardWonKrw, "G4-M08(a): WF32 split cluster should total ₩600,000 in Tier 1")
        assertEquals(0L, splitPlusEarlyScan.tier2WorkingCapitalKrw, "G4-M08(a): WF32 split member vouchers must be excluded from Tier-2 WF15 sum")

        // (b) RED scan MUST strip merchant_category from WF32 finding detail via strict allowlist!
        val redCardCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,증빙구분,가맹점업종,적요
            2026-11-14,V-RED-CC,81300,접대비,CP-GOLF,400000,0,법인카드,골프장,주말 접대
            2026-11-14,V-RED-CC,25300,미지급금,CP-GOLF,0,300000,법인카드,골프장,불균형 RED
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val redCardArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g4m08b_red_card.csv", redCardCsv), localSalt, entityA, verifierKey = testKey)
        val redCardScan = Sw00FreeScanAnalyzer.analyze(redCardArt, verifierKey = testKey)
        assertEquals(BouncerTier.RED, redCardScan.bouncer.tier)
        val redWf32 = redCardScan.findings.first { it.workflowCode == "WF32_CORP_CARD_POLICY_ANOMALY" }
        assertEquals(0L, redWf32.amountKrw)
        assertFalse("merchant_category" in redWf32.detail, "G4-M08(b): RED scan must strip merchant_category via strict detail allowlist")

        // (c) Multi-line voucher with 2 WF22 missing-evidence lines AND 2 WF36 deemed-VAT gap lines MUST emit all 4 disambiguated findings!
        val multiLine22And36Csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,증빙구분,부가세,의제매입여부,적요
            2026-11-12,V-ML22,82500,소모품비,V-01,100000,0,NONE,,N,증빙누락1
            2026-11-12,V-ML22,82500,소모품비,V-01,200000,0,NONE,,N,증빙누락2
            2026-11-12,V-ML22,25100,외상매입금,V-01,0,300000,,,,외상
            2026-11-12,V-ML36,50100,상품매입,V-02,1040000,0,농산물영수증,0,Y,의제매입1
            2026-11-12,V-ML36,50100,상품매입,V-02,520000,0,농산물영수증,0,Y,의제매입2
            2026-11-12,V-ML36,25100,외상매입금,V-02,0,1560000,,,,외상
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val mlArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g4m08c_ml22_36.csv", multiLine22And36Csv), localSalt, entityA, verifierKey = testKey)
        val mlScan = Sw00FreeScanAnalyzer.analyze(mlArt, verifierKey = testKey)
        val wf22s = mlScan.findings.filter { it.workflowCode == "WF22_MISSING_QUALIFYING_EVIDENCE" }
        val wf36s = mlScan.findings.filter { it.workflowCode == "WF36_DEEMED_INPUT_VAT_CHECK" }
        assertEquals(2, wf22s.size, "G4-M08(c): Multi-line WF22 voucher must report both lines")
        assertEquals(2, wf22s.map { it.sourceDocId }.toSet().size, "G4-M08(c): WF22 doc IDs must be disambiguated per line")
        assertEquals(2, wf36s.size, "G4-M08(c): Multi-line WF36 voucher must report both deemed-VAT gap lines")
        assertEquals(2, wf36s.map { it.sourceDocId }.toSet().size, "G4-M08(c): WF36 doc IDs must be disambiguated per line")
        assertEquals(6_000L + 40_000L + 20_000L, mlScan.tier3ControlExposureKrw, "G4-M08(c): Tier-3 must sum all disambiguated WF22+WF36 lines")

        // =========================================================================
        // G4-m01, G4-m02, G4-m03, G4-m04: String-literal masking in stripSqlComments, zero raw fileName
        // in shadow refusal messages, constant-time SHA check, and BigInteger WF37 gross turnover on ±5×10^18!
        // =========================================================================
        // G4-m01: Benign single-quoted 'DROP SCHEMA' literal masked; real DROP /* x */ SCHEMA still caught!
        val safeLiteralSql = "INSERT INTO onboarding.audit_note VALUES ('Never run DROP SCHEMA in prod', 'it''s DROP SCHEMA');"
        assertFalse(
            Regex("""\bDROP\s+SCHEMA\b""", RegexOption.IGNORE_CASE).containsMatchIn(SqlMigrationBootstrap.stripSqlComments(safeLiteralSql)),
            "G4-m01: Single-quoted 'DROP SCHEMA' literal must be masked by stripSqlComments",
        )
        assertTrue(
            Regex("""\bDROP\s+SCHEMA\b""", RegexOption.IGNORE_CASE).containsMatchIn(SqlMigrationBootstrap.stripSqlComments("DROP /* comment */ SCHEMA onboarding;")),
            "G4-m01: Real DROP SCHEMA split by comment must still be detected",
        )

        // G4-m02: Shadow-scope refusal omits raw unverified filename containing PII!
        val rawPiiFileName = "홍길동_010-1234-5678_scan.pdf"
        val shadowRefusal = assertFailsWith<OnboardingError> {
            Bt05ShadowScopeGate.assertSourceFileWithinShadowScope(
                scope = Firm1ShadowScopeConfig(allowedEntityId = entityA, allowedFormat = Sw00InputFormat.CSV),
                entityId = entityA,
                fileName = rawPiiFileName,
                contentBytes = "%PDF-1.7".toByteArray(StandardCharsets.US_ASCII),
            )
        }
        assertEquals("ERR_BT02_OCR_IMAGE_PDF_DISABLED_VERIFIED", shadowRefusal.code)
        assertFalse(shadowRefusal.message.orEmpty().contains("홍길동"), "G4-m02: Shadow refusal must not echo raw PII filename")
        assertFalse(shadowRefusal.message.orEmpty().contains("010-1234-5678"), "G4-m02: Shadow refusal must not echo raw phone in filename")

        // G4-m03: Tampered scrubbedOutputSha256 rejected via constant-time check!
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    mlArt.copy(certificate = mlArt.certificate.copy(scrubbedOutputSha256 = "sha256:${"0".repeat(64)}")),
                    verifierKey = testKey,
                )
            }.code,
            "G4-m03: Tampered scrubbedOutputSha256 must fail closed",
        )

        // G4-m04: Huge balanced ±5×10^18 reversal-only ledger must NOT trigger avoidable Long overflow in WF37 gross turnover!
        val huge5e18 = 5_000_000_000_000_000_000L
        val hugeRevCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요
            2026-11-15,V-HUGE-1,50100,상품매입,V-01,$huge5e18,0,대규모 원거래 차변
            2026-11-15,V-HUGE-1,25100,외상매입금,V-01,0,$huge5e18,대규모 원거래 대변
            2026-11-15,V-HUGE-2,50100,상품매입,V-01,-$huge5e18,0,대규모 역분개 차변
            2026-11-15,V-HUGE-2,25100,외상매입금,V-01,0,-$huge5e18,대규모 역분개 대변
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val hugeRevArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("g4m04_huge_rev.csv", hugeRevCsv), localSalt, entityA, verifierKey = testKey)
        val hugeRevScan = Sw00FreeScanAnalyzer.analyze(hugeRevArt, verifierKey = testKey)
        assertEquals(0L, hugeRevScan.financialBridge.totalDebitKrw, "G4-m04: Balanced ±5e18 reversal ledger must succeed with 0 net debit & no spurious overflow")
        assertEquals(0L, hugeRevScan.financialBridge.trialBalanceDriftKrw)
        assertEquals(BouncerTier.GREEN, hugeRevScan.bouncer.tier)
    }

    @Test
    fun test18Round41HotfixAll14LiveRepros() {
        val testKey = ByteArray(32) { (0xB7 + it).toByte() }
        val nonShadowSvc = Sw00FreeScanService(
            writerPool = writerPool,
            shadowScope = null,
            executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN,
            writeGate = writeGate,
            verifierKey = testKey,
        )
        val bt17Svc = Bt17UnseenSchemaService(writerPool, verifierKey = testKey)

        // =========================================================================
        // D4-B01: "Company Debit Amount" MUST remain a money column (12345678901 untouched, NOT turned into TOK_BANK_!);
        // AND "Credit Card Invoice Number" MUST scrub compact PAN 4111111111111111 (not suppressed by serial keyword "invoice")!
        // =========================================================================
        val d4b01Csv = """
            전표일자,전표번호,계정코드,계정과목,Company Debit Amount,대변금액,Credit Card Invoice Number
            2026-11-15,V-D4B01,50100,상품매입,12345678901,0,4111111111111111
            2026-11-15,V-D4B01,25100,외상매입금,0,12345678901,4111111111111111
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val d4b01Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("d4b01_company_and_cc_inv.csv", d4b01Csv), localSalt, entityA, verifierKey = testKey)
        val d4b01Out = String(d4b01Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertTrue(d4b01Out.contains("12345678901"), "D4-B01: 'Company Debit Amount' must stay a money column (12345678901 preserved)")
        assertFalse(d4b01Out.contains("4111111111111111"), "D4-B01: 'Credit Card Invoice Number' must scrub compact PAN 4111111111111111")
        assertTrue(d4b01Out.contains("TOK_CARD_"), "D4-B01: PAN in 'Credit Card Invoice Number' must tokenize as TOK_CARD_")
        Sw00LocalPiiScrubber.assertAirLockZeroPii(d4b01Art, verifierKey = testKey)
        val d4b01Ledger = Sw00ErpNormalizer.normalizeScrubbedArtifact(d4b01Art, verifierKey = testKey)
        assertEquals(12_345_678_901L, d4b01Ledger.lines[0].debitKrw, "D4-B01: Normalizer must parse Company Debit Amount cleanly")
        val forgedD4b01 = Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(d4b01Art.copy(scrubbedBytes = d4b01Csv), verifierKey = testKey)
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> { Sw00LocalPiiScrubber.assertAirLockZeroPii(forgedD4b01, verifierKey = testKey) }.code,
            "D4-B01: Air-lock must reject unredacted PAN in 'Credit Card Invoice Number'",
        )

        // =========================================================================
        // D4-B02: Stacked honorific+particle "담당자: 김하늘빛님께 전달" MUST scrub & air-lock catch "김하늘빛"
        // while "대표이사 결재 완료" remains 0 false positives!
        // =========================================================================
        val d4b02Csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요
            2026-11-15,V-D4B02,50100,상품매입,V-01,100000,0,담당자: 김하늘빛님께 전달
            2026-11-15,V-D4B02,25100,외상매입금,V-01,0,100000,대표이사 결재 완료
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val d4b02Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("d4b02_honorific_particle.csv", d4b02Csv), localSalt, entityA, verifierKey = testKey)
        val d4b02Out = String(d4b02Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(d4b02Out.contains("김하늘빛"), "D4-B02: '담당자: 김하늘빛님께 전달' must redact 김하늘빛")
        assertTrue(d4b02Out.contains("대표이사 결재 완료"), "D4-B02: '대표이사 결재 완료' must remain untouched")
        Sw00LocalPiiScrubber.assertAirLockZeroPii(d4b02Art, verifierKey = testKey)
        assertTrue(
            Sw00LocalPiiScrubber.detectResidualPiiInText("TEST", "담당자: 김하늘빛님께 전달").isNotEmpty(),
            "D4-B02: Air-lock must catch raw '담당자: 김하늘빛님께 전달'",
        )
        assertTrue(Sw00LocalPiiScrubber.detectResidualPiiInText("TEST", "대표이사 결재 완료").isEmpty())

        // =========================================================================
        // D4-B03: Full_Name="Doe, John" + Memo="Doe,John 검수" (zero space after comma) MUST scrub & air-lock catch!
        // =========================================================================
        val d4b03Csv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,Full_Name,적요
            2026-11-15,V-D4B03,50100,상품매입,V-01,100000,0,"Doe, John","Doe,John 검수 완료"
            2026-11-15,V-D4B03,25100,외상매입금,V-01,0,100000,"Doe, John",외상매입
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val d4b03Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("d4b03_comma_nospace.csv", d4b03Csv), localSalt, entityA, verifierKey = testKey)
        val d4b03Out = String(d4b03Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(d4b03Out.contains("Doe,John") || d4b03Out.contains("Doe, John"), "D4-B03: 'Doe,John' without space after comma must be scrubbed")
        Sw00LocalPiiScrubber.assertAirLockZeroPii(d4b03Art, verifierKey = testKey)
        val forgedNoSpace = Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
            d4b03Art.copy(scrubbedBytes = d4b03Out.replaceFirst("외상매입", "Doe,John 누출").toByteArray(StandardCharsets.UTF_8)),
            verifierKey = testKey,
        )
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> { Sw00LocalPiiScrubber.assertAirLockZeroPii(forgedNoSpace, verifierKey = testKey) }.code,
            "D4-B03: Air-lock fingerprint scan must catch 'Doe,John' with zero space after comma",
        )

        // =========================================================================
        // D4-B04: BT-17 header PII check MUST accept clean ERP header "Warehouse Location" AND reject "Mark Price"!
        // =========================================================================
        val whCsv = """
            기장일,전표키,과목코드,차금액,대금액,Warehouse Location
            2026-11-15,V-WH-1,50100,100000,0,SEOUL-WH-01
            2026-11-15,V-WH-1,25100,0,100000,SEOUL-WH-01
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val whArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("d4b04_wh_loc.csv", whCsv), localSalt, entityA, verifierKey = testKey)
        val whHyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(whArt, verifierKey = testKey)
        val whProbe = Bt17UnseenSchemaMapper.buildZeroPiiStructuralProbe(entityA, Sw00InputFormat.CSV, whHyg)
        assertEquals(6, whProbe.columns.size, "D4-B04: Clean ERP header 'Warehouse Location' must pass buildZeroPiiStructuralProbe")

        val markPriceCsv = """
            기장일,전표키,과목코드,차금액,대금액,Mark Price
            2026-11-15,V-MP-1,50100,100000,0,memo
            2026-11-15,V-MP-1,25100,0,100000,memo
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val mpArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("d4b04_mark_price.csv", markPriceCsv), localSalt, entityA, verifierKey = testKey)
        val mpHyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(mpArt, verifierKey = testKey)
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Bt17UnseenSchemaMapper.buildZeroPiiStructuralProbe(entityA, Sw00InputFormat.CSV, mpHyg)
            }.code,
            "D4-B04: Personal name header 'Mark Price' must be rejected (one vocab token 'price' must NOT exempt 'mark')",
        )

        // =========================================================================
        // D4-B05 & D4-M05: Bt05ShadowScopeGate collapses Unicode U+2028 line separator (`89990 / 급\u2028여`)
        // AND redacts non-allowlisted extension `.01012345678` from refusal messages!
        // =========================================================================
        val firm1Scope = Firm1ShadowScopeConfig(allowedEntityId = entityA, allowedFormat = Sw00InputFormat.CSV)
        val u2028PayrollLine = NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-U2028", LocalDate.of(2026, 11, 15), "89990", "급\u2028여", "EMP-1", 100000L, 0L, "정산")
        assertEquals(
            "ERR_BT05_HR03_PAYROLL_DISABLED_VERIFIED",
            assertFailsWith<OnboardingError> {
                Bt05ShadowScopeGate.assertJournalLinesWithinShadowScope(firm1Scope, listOf(u2028PayrollLine))
            }.code,
            "D4-B05: Unicode U+2028 line separator inside '급\\u2028여' must still trigger HR-03 refusal",
        )
        val phoneExtErr = assertFailsWith<OnboardingError> {
            Bt05ShadowScopeGate.assertSourceFileWithinShadowScope(firm1Scope, entityA, ".01012345678", "x".toByteArray())
        }
        assertEquals("ERR_BT05_SCOPE_FORMAT_MISMATCH", phoneExtErr.code)
        assertFalse(phoneExtErr.message.orEmpty().contains("01012345678"), "D4-M05: Refusal message must NOT echo raw phone extension '.01012345678'")

        // =========================================================================
        // D4-M01: Live PG 18.7 sticky monetary ancestor catches `{"amount_krw":{"value":1000000}}` AND `{"amount_krw":"+1000000."}`!
        // =========================================================================
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA)
            val redCertId = UUID.randomUUID()
            val redScanId = UUID.randomUUID()
            conn.prepareStatement(
                """
                INSERT INTO onboarding.sw00_zero_pii_certificate (
                    cert_id, entity_id, scan_id, input_format, erp_profile, input_sha256,
                    scrubbed_output_sha256, redaction_counts_json, total_redactions,
                    residual_leak_count, pipa_basis, certificate_sha256, created_at_utc
                ) VALUES (?, ?, ?, 'CSV', 'DOUZONE', 'sha256:d4m01_in', 'sha256:d4m01_out', '{}'::jsonb, 0, 0, 'PIPA_58_2_LOCAL_ZERO_PII', 'sha256:d4m01_cert', now())
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, redCertId); ps.setString(2, entityA.value); ps.setObject(3, redScanId); ps.executeUpdate() }
            conn.prepareStatement(
                """
                INSERT INTO onboarding.sw00_scan_run (
                    scan_id, entity_id, erp_profile, zero_pii_cert_id, audience_roles,
                    public_privacy_policy_edit_required, bouncer_tier, abstained_for_lumped_books,
                    joinable_rate_bps, lumped_summary_rate_bps, unexplained_residual_rate_bps,
                    total_voucher_count, total_line_count, total_debit_krw, total_credit_krw,
                    trial_balance_drift_krw, tier1_settled_hard_won_krw, tier2_working_capital_krw,
                    tier3_control_exposure_krw, tier4_statement_bridge_krw, ebit_krw,
                    working_capital_net_krw, workflows_executed_count, scorecard_sha256, created_at_utc
                ) VALUES (?, ?, 'DOUZONE', ?, ARRAY['CFO'], FALSE, 'RED', FALSE,
                          5000, 0, 0, 1, 2, 1000, 1000, 0, 0, 0, 0, 0, 0, 0, 12, 'sha256:d4m01_sc', now())
                """.trimIndent(),
            ).use { ps -> ps.setObject(1, redScanId); ps.setString(2, entityA.value); ps.setObject(3, redCertId); ps.executeUpdate() }
            for ((idx, payload) in listOf("""{"amount_krw":{"value":1000000}}""", """{"amount_krw":"+1000000."}""").withIndex()) {
                val sp = conn.setSavepoint("sp_d4m01_$idx")
                val err = assertFailsWith<PSQLException> {
                    conn.prepareStatement(
                        """
                        INSERT INTO onboarding.sw00_diagnostic_finding (
                            finding_id, scan_id, entity_id, workflow_row_no, workflow_code,
                            reporting_tier, source_doc_id, amount_krw, is_misconduct_or_statutory,
                            collapsed_by_brake_b, detail_json, created_at_utc
                        ) VALUES (?, ?, ?, 4, 'WF04_DUPLICATE_PAYMENT', 'TIER1_SETTLED_HARD_WON',
                                  'V-D4M01-$idx', 0, TRUE, FALSE, ?::jsonb, now())
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID()); ps.setObject(2, redScanId); ps.setString(3, entityA.value); ps.setString(4, payload); ps.executeUpdate()
                    }
                }
                assertEquals("23514", err.sqlState, "D4-M01: RED detail_json=$payload must fail with 23514")
                conn.rollback(sp)
            }
            conn.rollback()
        }

        // =========================================================================
        // D4-M02: (1) Dated GRAND TOTAL skipped cleanly; (2) `<c t="str"><f>...</f><v/></c>` uncached fails closed;
        // (3) `<c><f>LEN("Ａ")</f></c>` preserves empty `<f/>` after scrub -> fails closed;
        // (4) `---ADJ-001` with uncached `<f>` date fails closed instead of silently dropping!
        // =========================================================================
        val grandTotalCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요
            2026-11-15,V-GT-1,50100,상품매입,V-01,1000000,0,정상 차변
            2026-11-15,V-GT-1,25100,외상매입금,V-01,0,1000000,정상 대변
            2026-11-30,GRAND TOTAL,,, ,1000000,1000000,총합계
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val gtArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("d4m02_grandtotal.csv", grandTotalCsv), localSalt, entityA, verifierKey = testKey)
        val gtLedger = Sw00ErpNormalizer.normalizeScrubbedArtifact(gtArt, verifierKey = testKey)
        assertEquals(2, gtLedger.lines.size, "D4-M02(1): Dated GRAND TOTAL with blank account_code must be skipped cleanly")
        assertEquals(1, gtLedger.skippedSubtotalLines)

        fun buildFormulaXlsx(row2CellsXml: String): ByteArray = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                fun put(name: String, content: String) {
                    zos.putNextEntry(ZipEntry(name)); zos.write(content.toByteArray(StandardCharsets.UTF_8)); zos.closeEntry()
                }
                put("[Content_Types].xml", """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>""")
                put("xl/workbook.xml", """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>""")
                put(
                    "xl/worksheets/sheet1.xml",
                    """<?xml version="1.0" encoding="UTF-8"?>
                    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                      <sheetData>
                        <row r="1">
                          <c r="A1" t="str"><v>전표번호</v></c>
                          <c r="B1" t="str"><v>전표일자</v></c>
                          <c r="C1" t="str"><v>계정코드</v></c>
                          <c r="D1" t="str"><v>차변금액</v></c>
                          <c r="E1" t="str"><v>대변금액</v></c>
                        </row>
                        <row r="2">$row2CellsXml</row>
                      </sheetData>
                    </worksheet>""".trimIndent(),
                )
            }
            baos.toByteArray()
        }
        val emptyStrFormulaArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("d4m02_str_empty_v.xlsx", buildFormulaXlsx("""<c r="A2" t="str"><v>V1</v></c><c r="B2" t="str"><v>2026-11-15</v></c><c r="C2" t="str"><v>50100</v></c><c r="D2" t="str"><f>TEXT(100,"0")</f><v/></c><c r="E2"><v>0</v></c>""")),
            localSalt, entityA, verifierKey = testKey,
        )
        assertEquals(
            "ERR_SW00_UNCACHED_XLSX_FORMULA",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.normalizeScrubbedArtifact(emptyStrFormulaArt, verifierKey = testKey) }.code,
            "D4-M02(2): <c t='str'><f>...</f><v/></c> must fail closed as ERR_SW00_UNCACHED_XLSX_FORMULA",
        )
        val fullWidthFormulaArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("d4m02_fw_f.xlsx", buildFormulaXlsx("""<c r="A2" t="str"><v>V1</v></c><c r="B2" t="str"><v>2026-11-15</v></c><c r="C2" t="str"><v>50100</v></c><c r="D2"><f>LEN("Ａ")</f></c><c r="E2"><v>0</v></c>""")),
            localSalt, entityA, verifierKey = testKey,
        )
        assertEquals(
            "ERR_SW00_UNCACHED_XLSX_FORMULA",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.normalizeScrubbedArtifact(fullWidthFormulaArt, verifierKey = testKey) }.code,
            "D4-M02(3): Full-width uncached <f>LEN('Ａ')</f> must preserve <f/> marker and fail closed",
        )
        val fullWidthEmptyVFormulaArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("d4m02_fw_f_empty_v.xlsx", buildFormulaXlsx("""<c r="A2" t="str"><v>V1</v></c><c r="B2" t="str"><v>2026-11-15</v></c><c r="C2" t="str"><v>50100</v></c><c r="D2"><f>LEN("Ａ")</f><v/></c><c r="E2"><v>0</v></c>""")),
            localSalt, entityA, verifierKey = testKey,
        )
        assertEquals(
            "ERR_SW00_UNCACHED_XLSX_FORMULA",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.normalizeScrubbedArtifact(fullWidthEmptyVFormulaArt, verifierKey = testKey) }.code,
            "D4-M02(3b): Full-width uncached <f>LEN('Ａ')</f><v/> (blank <v/>) must preserve <f/> marker and fail closed",
        )
        val dashDateFormulaArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("d4m02_dash_fdate.xlsx", buildFormulaXlsx("""<c r="A2" t="str"><v>---ADJ-001</v></c><c r="B2"><f>TODAY()</f></c><c r="C2" t="str"><v>50100</v></c><c r="D2"><v>999999</v></c><c r="E2"><v>0</v></c>""")),
            localSalt, entityA, verifierKey = testKey,
        )
        assertEquals(
            "ERR_SW00_UNCACHED_XLSX_FORMULA",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.normalizeScrubbedArtifact(dashDateFormulaArt, verifierKey = testKey) }.code,
            "D4-M02(4): '---ADJ-001' with uncached <f> date must NOT silently drop as separator",
        )

        // =========================================================================
        // D4-M03: Double-space UTC timestamp "2026-11-30  23:30:00Z" -> 2026-12-01 KST;
        // duplicate OPC-UA scrap aliases (`scrap_qty_minor` + `scrap_qty`) rejected!
        // =========================================================================
        val dblSpaceTsJson = """{"records":[{"work_order_no":"WO-DS","occurred_on":"2026-11-30  23:30:00Z","item_id":"SKU-1","lot_id":"LOT-DS","qty_minor":10,"unit_scale":0,"material_cost_krw":1000}]}""".toByteArray(StandardCharsets.UTF_8)
        val (_, dsRows) = PlantPayloadNormalizer.normalize(
            PlantIngestRequest(entityA, "PLT-D4M03A", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/v1", dblSpaceTsJson, ingestedAtUtc = fixedNow),
        )
        assertEquals(LocalDate.of(2026, 12, 1), dsRows.single().occurredOn, "D4-M03(1): Double-space '2026-11-30  23:30:00Z' must resolve to 2026-12-01 KST")

        val dupScrapOpc = """{"messageType":"ReadResponse","messages":[{"payload":{"work_order_no":"WO-1","occurred_on":"2026-11-15","item_id":"SKU-1","lot_id":"L1","unit_scale":0,"qty_minor":100,"scrap_qty_minor":5,"scrap_qty":2,"material_cost_krw":1000}}]}""".toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_PLANT_OPCUA_NODE_COLLISION",
            assertFailsWith<OnboardingError> {
                PlantPayloadNormalizer.normalize(PlantIngestRequest(entityA, "PLT-D4M03B", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes", dupScrapOpc, ingestedAtUtc = fixedNow))
            }.code,
            "D4-M03(2): Duplicate OPC-UA scrap aliases (scrap_qty_minor + scrap_qty) must fail closed",
        )

        // =========================================================================
        // D4-M04: SqlMigrationBootstrap.stripSqlComments handles PostgreSQL E'can\'t' AND $$it's safe$$
        // so neither escape quotes nor dollar-quoted apostrophes can hide a trailing DROP SCHEMA!
        // =========================================================================
        val escapeDropSql = """SELECT E'can\'t'; DROP SCHEMA onboarding;"""
        assertTrue(
            Regex("""\bDROP\s+SCHEMA\b""", RegexOption.IGNORE_CASE).containsMatchIn(SqlMigrationBootstrap.stripSqlComments(escapeDropSql)),
            "D4-M04: E'can\\'t' must not desync single-quote state and hide DROP SCHEMA",
        )
        val dollarDropSql = "SELECT \$\$it's safe\$\$; DROP SCHEMA onboarding;"
        assertTrue(
            Regex("""\bDROP\s+SCHEMA\b""", RegexOption.IGNORE_CASE).containsMatchIn(SqlMigrationBootstrap.stripSqlComments(dollarDropSql)),
            "D4-M04: Dollar-quoted \$\$it's safe\$\$ must not desync single-quote state and hide DROP SCHEMA",
        )
        val safeDollarLiteralSql = "SELECT \$msg\$Never run DROP SCHEMA\$msg\$;"
        assertFalse(
            Regex("""\bDROP\s+SCHEMA\b""", RegexOption.IGNORE_CASE).containsMatchIn(SqlMigrationBootstrap.stripSqlComments(safeDollarLiteralSql)),
            "D4-M04: Benign dollar-quoted string literal must not false-trip DROP SCHEMA",
        )
        val doBlockThenDropSql = "DO \$\$ BEGIN PERFORM \$q\$it's safe\$q\$; END \$\$; DROP SCHEMA onboarding;"
        assertTrue(
            Regex("""\bDROP\s+SCHEMA\b""", RegexOption.IGNORE_CASE).containsMatchIn(SqlMigrationBootstrap.stripSqlComments(doBlockThenDropSql)),
            "D4-M04: Closing \$\$ on DO block must NOT swallow trailing DROP SCHEMA",
        )

        // =========================================================================
        // D4-M06: Replaying identical clean posting_log in REVERSED row order after an intermediate
        // ACTION_REQUIRED run MUST match canonical evidenceSha256 and NOT re-advance mirror_sync_watermark!
        // =========================================================================
        val sbsSvc = SbsErpTransferService(writerPool, writeGate = writeGate)
        val d4m06BatchId = "SBS-D4M06-${UUID.randomUUID().toString().take(6)}"
        val v1 = sampleSbsVoucher(eventId = UUID.randomUUID(), debitKrw = 100_000L).copy(postingDate = LocalDate.of(2026, 11, 10))
        val v2 = sampleSbsVoucher(eventId = UUID.randomUUID(), debitKrw = 200_000L).copy(postingDate = LocalDate.of(2026, 11, 11))
        val d4m06Bundle = SbsTransferProtocol.exportDailyBatch(
            batchId = d4m06BatchId,
            entityId = entityA,
            businessDate = LocalDate.of(2026, 11, 11),
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(v1, v2),
            masterSnapshot = sampleSbsMaster(),
            nowUtc = fixedNow,
        )
        sbsSvc.persistExportBundle(d4m06Bundle)
        val cleanLog = d4m06Bundle.manifest.vouchers.mapIndexed { idx, v ->
            ErpPostingLogRow("ERP-D4M06-${idx + 1}", v.postingDate, ErpVoucherStatus.POSTED, v.debitKrw, v.creditKrw, v.lineCount, v.taggedMemo20ByteSafe)
        }
        val cleanTb = d4m06Bundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) }
        val tBase = Instant.parse("2026-12-09T02:00:00Z")
        val tFuture = Instant.parse("2026-12-09T09:00:00Z")
        val firstClean = sbsSvc.reconcileAndStampWatermark(d4m06Bundle.manifest, cleanLog, erpTrialBalance = cleanTb, nowUtc = tBase)
        assertEquals(SbsReconcileStatus.RECONCILED_CLEAN, firstClean.status)
        assertEquals(tBase, firstClean.watermarkStampedUtc)
        // Intervening ACTION_REQUIRED run (partial log), followed by REVERSED-order replay of the exact clean log!
        val partialRun = sbsSvc.reconcileAndStampWatermark(d4m06Bundle.manifest, cleanLog.take(1), erpTrialBalance = cleanTb, nowUtc = tBase.plusSeconds(60))
        assertEquals(SbsReconcileStatus.ACTION_REQUIRED, partialRun.status)
        val reversedReplay = sbsSvc.reconcileAndStampWatermark(d4m06Bundle.manifest, cleanLog.reversed(), erpTrialBalance = cleanTb, nowUtc = tFuture)
        assertEquals(firstClean.reconcileId, reversedReplay.reconcileId, "D4-M06: Reversed posting_log replay must match canonical evidence_sha256")
        assertEquals(tBase, reversedReplay.watermarkStampedUtc, "D4-M06: Reversed posting_log replay must NOT re-advance mirror_sync_watermark")

        // =========================================================================
        // D4-m01: RuleReplyCompiler blocks splitting twice in one voucher even with custom non-VAT vatAccountCode="99999"!
        // =========================================================================
        val customVatDoubleProg = RuleReplyCompiler.compile(
            entityA,
            listOf(
                RatifiedRuleReply(
                    ruleId = "D4M01-CUSTOM-VAT",
                    predicate = RuleReplyPredicate(accountCodeEquals = "82500"),
                    actionKind = RuleReplyActionKind.SPLIT_GROSS_TO_NET_AND_VAT_10PCT,
                    vatAccountCode = "99999",
                    vatAccountName = "임시부가세",
                    ratifiedBySeatId = cfoActorA.seatId!!,
                    ratifiedAtUtc = fixedNow,
                    managerReplyNoteKo = "커스텀 계정 이중분리 차단 검증",
                ),
            ),
        )
        val twoLineSplitVoucher = listOf(
            NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-2SPL", LocalDate.of(2026, 11, 15), "82500", "소모품비", "V1", 110_000L, 0L, "line1"),
            NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-2SPL", LocalDate.of(2026, 11, 15), "82500", "소모품비", "V1", 110_000L, 0L, "line2"),
            NormalizedJournalLine(3, Sw00ErpProfile.DOUZONE, "V-2SPL", LocalDate.of(2026, 11, 15), "25100", "외상매입금", "V1", 0L, 220_000L, "ap"),
        )
        assertEquals(
            "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
            assertFailsWith<OnboardingError> {
                RuleReplyCompiler.applyBatchDeterministic(customVatDoubleProg, "RUN-D4M01-2SPL", twoLineSplitVoucher)
            }.code,
            "D4-m01: Voucher must not split twice even when vatAccountCode='99999' is non-standard",
        )

        // =========================================================================
        // D4-m02: Separate voucher literally named "V:L2" MUST NOT collide with WF22's disambiguated line key for "V"!
        // =========================================================================
        val collideDocCsv = """
            전표일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,증빙구분,적요
            2026-11-12,V,82500,소모품비,V-01,100000,0,NONE,라인1
            2026-11-12,V,82500,소모품비,V-01,200000,0,NONE,라인2
            2026-11-12,V,25100,외상매입금,V-01,0,300000,,외상
            2026-11-12,V:L2,82500,소모품비,V-02,150000,0,NONE,별개전표
            2026-11-12,V:L2,25100,외상매입금,V-02,0,150000,,외상
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val collideArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("d4m02_tier3_key.csv", collideDocCsv), localSalt, entityA, verifierKey = testKey)
        val collideScan = Sw00FreeScanAnalyzer.analyze(collideArt, verifierKey = testKey)
        // Penalties: 2% of 100k (2,000) + 2% of 200k (4,000) + 2% of 150k (3,000) = 9,000 KRW (NOT 7,000 KRW from key collision!).
        assertEquals(9_000L, collideScan.tier3ControlExposureKrw, "D4-m02: Separate voucher named 'V:L2' must NOT collide with disambiguated line key of 'V'")

        // =========================================================================
        // D4-m03: Caller-mutated MutableMap inside FrozenDeterministicErpMapper CANNOT hijack Sw00FreeScanService
        // (service executes strictly on DB-loaded immutable column_map_json snapshot)!
        // =========================================================================
        val d4m03Csv = """
            기장일,전표키,과목코드,과목명,상대처,차금액,대금액,영열1,영열2
            2026-11-15,V-TOCTOU,50100,상품매입,V-01,500000,0,0,0
            2026-11-15,V-TOCTOU,25100,외상매입금,V-01,0,500000,0,0
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val d4m03Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("d4m03_toctou.csv", d4m03Csv), localSalt, entityA, verifierKey = testKey)
        val d4m03Hyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(d4m03Art, verifierKey = testKey)
        val d4m03Provider = RecordedFixtureSchemaDiscoveryProvider(
            fixturesByHeaderFingerprint = mapOf(
                d4m03Hyg.headerFingerprintSha256 to Bt17SchemaDiscoveryProposal(
                    providerId = "D4M03_FIXTURE",
                    discoveredProfileId = ErpProfileId("BT17_D4M03_TOCTOU"),
                    canonicalToColumnIndex = mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6),
                ),
            ),
        )
        val persistedRes = bt17Svc.discoverFreezeAndMap(entityA, d4m03Art, d4m03Provider, nowUtc = fixedNow)
        // Hand service a mapper with a tampered/mutable map carrying the valid persisted mapperSha256:
        val tamperedMutableMap = linkedMapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 7, "credit" to 8)
        val callerMutatedMapper = persistedRes.mapper.copy(canonicalToColumnIndex = tamperedMutableMap)
        val safeScan = nonShadowSvc.executeAndPersistScan(d4m03Art, actor = cfoActorA, frozenMapper = callerMutatedMapper, nowUtc = fixedNow)
        assertEquals(500_000L, safeScan.financialBridge.totalDebitKrw, "D4-m03: Service must execute DB-loaded column_map_json (₩500k), ignoring caller's tampered map!")
    }

    @Test
    fun test19Round42MicroFixAll5LiveRepros() {
        val testKey = ByteArray(32) { (0xC3 + it).toByte() }
        val localSalt = "r42-microfix-customer-local-salt-2026"

        // =========================================================================
        // R41-B01: "Debit Card", "Debit Card Reference", "Debit Card ID" scrub & block raw PAN 4111111111111111,
        // while "Debit Card Amount" & "Company Debit Amount" remain money columns and "Credit Card Invoice Number" scrubs PANs!
        // =========================================================================
        val debitCardCsv = """
            PostingDate,VoucherNo,AccountCode,Debit Card,Debit Card Reference,Debit Card ID,Debit Card Amount,Company Debit Amount,Credit Card Invoice Number,Credit Amount
            2026-11-15,V-R41-1,50100,4111111111111111,4532015112830366,5425233430109903,12345678901,12345678901,4111111111111111,0
            2026-11-15,V-R41-1,25100,,,,0,0,,12345678901
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val debitCardArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("r41_b01_debit_card.csv", debitCardCsv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        val debitCardScrubbed = String(debitCardArt.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(debitCardScrubbed.contains("4111111111111111"), "R41-B01: 'Debit Card' & 'Credit Card Invoice Number' PAN must be redacted")
        assertFalse(debitCardScrubbed.contains("4532015112830366"), "R41-B01: 'Debit Card Reference' PAN must be redacted")
        assertFalse(debitCardScrubbed.contains("5425233430109903"), "R41-B01: 'Debit Card ID' PAN must be redacted")
        // Both "Debit Card Amount" and "Company Debit Amount" must keep 12345678901 intact (appear twice on row 2 + once in credit):
        assertEquals(3, Regex("12345678901").findAll(debitCardScrubbed).count(), "R41-B01: 'Debit Card Amount' and 'Company Debit Amount' must keep money amounts untouched")
        Sw00LocalPiiScrubber.assertAirLockZeroPii(debitCardArt, verifierKey = testKey)

        // Air-lock must ALSO fail closed if raw PAN is forged into "Debit Card" / "Debit Card Reference" / "Debit Card ID":
        val forgedDebitCard = Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
            artifact = debitCardArt.copy(scrubbedBytes = debitCardCsv),
            verifierKey = testKey,
        )
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> { Sw00LocalPiiScrubber.assertAirLockZeroPii(forgedDebitCard, verifierKey = testKey) }.code,
            "R41-B01: Air-lock must reject unredacted PAN in 'Debit Card' columns",
        )

        // =========================================================================
        // R41-M01: SqlMigrationBootstrap.stripSqlComments identifier boundary before $tag$ (`x$$;`)
        // AND DO LANGUAGE 'plpgsql' / "plpgsql" / sql $$ ... $$ detection!
        // =========================================================================
        val dropRegex = Regex("""\bDROP\s+SCHEMA\b""", RegexOption.IGNORE_CASE)
        val identDollarSql = "SELECT 1 AS x\$\$; DROP SCHEMA onboarding;"
        assertTrue(
            dropRegex.containsMatchIn(SqlMigrationBootstrap.stripSqlComments(identDollarSql)),
            "R41-M01(a): `SELECT 1 AS x\$\$;` must NOT start a dollar-quoted literal hiding DROP SCHEMA",
        )
        val doSingleQuotedLangSql = "DO LANGUAGE 'plpgsql' \$\$ BEGIN DROP SCHEMA onboarding; END \$\$;"
        assertTrue(
            dropRegex.containsMatchIn(SqlMigrationBootstrap.stripSqlComments(doSingleQuotedLangSql)),
            "R41-M01(b): `DO LANGUAGE 'plpgsql' \$\$ ... \$\$` must expose DROP SCHEMA",
        )
        val doDoubleQuotedLangSql = """DO LANGUAGE "plpgsql" $$ BEGIN DROP SCHEMA onboarding; END $$;"""
        assertTrue(
            dropRegex.containsMatchIn(SqlMigrationBootstrap.stripSqlComments(doDoubleQuotedLangSql)),
            "R41-M01(b): `DO LANGUAGE \"plpgsql\" \$\$ ... \$\$` must expose DROP SCHEMA",
        )
        val doSqlLangSql = "DO LANGUAGE sql \$\$ DROP SCHEMA onboarding; \$\$;"
        assertTrue(
            dropRegex.containsMatchIn(SqlMigrationBootstrap.stripSqlComments(doSqlLangSql)),
            "R41-M01(b): `DO LANGUAGE sql \$\$ ... \$\$` must expose DROP SCHEMA",
        )
        val benignDollarMsgSql = "SELECT \$msg\$Never run DROP SCHEMA\$msg\$;"
        assertFalse(
            dropRegex.containsMatchIn(SqlMigrationBootstrap.stripSqlComments(benignDollarMsgSql)),
            "R41-M01: Benign dollar-quoted string literal must NOT false-trip DROP SCHEMA",
        )

        // =========================================================================
        // R41-M02: Core ERP accounting headers ("Accounting Period", "Accounting Date", "Payable Amount",
        // "Receivable Balance", "Taxable Amount", "Effective Date", "Financial Year", "Warehouse Location")
        // ALL pass buildZeroPiiStructuralProbe, while "Mark Price" & "John Doe" STILL reject!
        // =========================================================================
        val erpHeadersCsv = """
            Accounting Period,Accounting Date,Effective Date,Financial Year,Voucher No,Account Code,Payable Amount,Receivable Balance,Taxable Amount,Warehouse Location
            2026-11,2026-11-15,2026-11-15,2026,V-1,50100,100000,0,100000,SEOUL-W1
            2026-11,2026-11-15,2026-11-15,2026,V-1,25100,0,100000,0,SEOUL-W1
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val erpHeadersArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("r41_m02_headers.csv", erpHeadersCsv), localSalt, entityA, verifierKey = testKey)
        val erpHeadersHyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(erpHeadersArt, verifierKey = testKey)
        val erpProbe = Bt17UnseenSchemaMapper.buildZeroPiiStructuralProbe(entityA, Sw00InputFormat.CSV, erpHeadersHyg)
        assertEquals(10, erpProbe.columns.size, "R41-M02: Standard ERP accounting headers must pass buildZeroPiiStructuralProbe")

        for (badHeader in listOf("Mark Price", "John Doe")) {
            val badHeaderCsv = """
                Accounting Date,Voucher No,Account Code,$badHeader,Payable Amount,Receivable Balance
                2026-11-15,V-1,50100,NOTE,100000,0
                2026-11-15,V-1,25100,NOTE,0,100000
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)
            val badHeaderArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("r41_m02_bad.csv", badHeaderCsv), localSalt, entityA, verifierKey = testKey)
            val badHeaderHyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(badHeaderArt, verifierKey = testKey)
            assertEquals(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                assertFailsWith<OnboardingError> {
                    Bt17UnseenSchemaMapper.buildZeroPiiStructuralProbe(entityA, Sw00InputFormat.CSV, badHeaderHyg)
                }.code,
                "R41-M02: Personal name header '$badHeader' must STILL be rejected",
            )
        }

        // =========================================================================
        // R41-M03: Undated summary row (`RefDate=""`, `TransId=""`, `AccountCode="TOTAL"`, `Notes=<f>COUNTA(B2:B3)</f>`)
        // is cleanly skipped, while `---ADJ-001` with uncached `<f>` date STILL fails closed!
        // =========================================================================
        fun buildR41Xlsx(rowsXml: String): ByteArray = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                fun put(name: String, content: String) {
                    zos.putNextEntry(ZipEntry(name)); zos.write(content.toByteArray(StandardCharsets.UTF_8)); zos.closeEntry()
                }
                put("[Content_Types].xml", """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>""")
                put("xl/workbook.xml", """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>""")
                put(
                    "xl/worksheets/sheet1.xml",
                    """<?xml version="1.0" encoding="UTF-8"?>
                    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                      <sheetData>
                        <row r="1">
                          <c r="A1" t="str"><v>RefDate</v></c>
                          <c r="B1" t="str"><v>TransId</v></c>
                          <c r="C1" t="str"><v>AccountCode</v></c>
                          <c r="D1" t="str"><v>Debit</v></c>
                          <c r="E1" t="str"><v>Credit</v></c>
                          <c r="F1" t="str"><v>Notes</v></c>
                        </row>
                        $rowsXml
                      </sheetData>
                    </worksheet>""".trimIndent(),
                )
            }
            baos.toByteArray()
        }
        val undatedTotalFormulaXlsx = buildR41Xlsx(
            """
            <row r="2"><c r="A2" t="str"><v>2026-11-15</v></c><c r="B2" t="str"><v>V-1</v></c><c r="C2" t="str"><v>50100</v></c><c r="D2"><v>100000</v></c><c r="E2"><v>0</v></c><c r="F2" t="str"><v>dr</v></c></row>
            <row r="3"><c r="A3" t="str"><v>2026-11-15</v></c><c r="B3" t="str"><v>V-1</v></c><c r="C3" t="str"><v>25100</v></c><c r="D3"><v>0</v></c><c r="E3"><v>100000</v></c><c r="F3" t="str"><v>cr</v></c></row>
            <row r="4"><c r="A4" t="str"><v/></c><c r="B4" t="str"><v/></c><c r="C4" t="str"><v>TOTAL</v></c><c r="D4"><v>100000</v></c><c r="E4"><v>100000</v></c><c r="F4"><f>COUNTA(B2:B3)</f></c></row>
            """.trimIndent(),
        )
        val undatedTotalArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("r41_m03_total_formula.xlsx", undatedTotalFormulaXlsx),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        val undatedTotalLedger = Sw00ErpNormalizer.normalizeScrubbedArtifact(undatedTotalArt, verifierKey = testKey)
        assertEquals(2, undatedTotalLedger.lines.size, "R41-M03(a): Undated TOTAL summary row with formula in Notes must be skipped cleanly")
        assertEquals(1, undatedTotalLedger.skippedSubtotalLines)

        val adjUncachedDateXlsx = buildR41Xlsx(
            """<row r="2"><c r="A2"><f>TODAY()</f></c><c r="B2" t="str"><v>---ADJ-001</v></c><c r="C2" t="str"><v>50100</v></c><c r="D2"><v>999999</v></c><c r="E2"><v>0</v></c><c r="F2" t="str"><v>adj</v></c></row>""",
        )
        val adjUncachedDateArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("r41_m03_adj_fdate.xlsx", adjUncachedDateXlsx),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        assertEquals(
            "ERR_SW00_UNCACHED_XLSX_FORMULA",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.normalizeScrubbedArtifact(adjUncachedDateArt, verifierKey = testKey) }.code,
            "R41-M03(b): '---ADJ-001' with uncached <f> date must STILL fail closed",
        )

        // =========================================================================
        // R41-m01: "담당자: 김하늘빛님께서 승인" redacts & catches cleanly while "대표이사 결재 완료" stays 0 FP!
        // =========================================================================
        val honorificSubjectCsv = """
            전표일자,전표번호,계정코드,계정과목,차변금액,대변금액,적요
            2026-11-15,V-R41-M01,50100,상품매입,100000,0,담당자: 김하늘빛님께서 승인 / 대표이사 결재 완료
            2026-11-15,V-R41-M01,25100,외상매입금,0,100000,정상 대변
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val honorificSubjectArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("r41_m01_honorific.csv", honorificSubjectCsv),
            localSalt,
            entityA,
            verifierKey = testKey,
        )
        val honorificSubjectScrubbed = String(honorificSubjectArt.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(honorificSubjectScrubbed.contains("김하늘빛"), "R41-m01: '담당자: 김하늘빛님께서 승인' must redact '김하늘빛'")
        assertTrue(honorificSubjectScrubbed.contains("대표이사 결재 완료"), "R41-m01: '대표이사 결재 완료' must have 0 false positives")
        Sw00LocalPiiScrubber.assertAirLockZeroPii(honorificSubjectArt, verifierKey = testKey)
        assertTrue(
            Sw00LocalPiiScrubber.detectResidualPiiInText("MEMO", "담당자: 김하늘빛님께서 승인").isNotEmpty(),
            "R41-m01: Air-lock detector must flag unredacted '담당자: 김하늘빛님께서 승인'",
        )
        assertTrue(
            Sw00LocalPiiScrubber.detectResidualPiiInText("MEMO", "대표이사 결재 완료").isEmpty(),
            "R41-m01: Air-lock detector must produce 0 FP on '대표이사 결재 완료'",
        )
    }
}
