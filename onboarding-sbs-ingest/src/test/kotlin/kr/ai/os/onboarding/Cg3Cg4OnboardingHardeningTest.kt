package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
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
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.sql.DriverManager
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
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

    private fun seedEntityAndSeats(entity: EntityId, seedOpenPeriod: Boolean): Pair<ActorRef, String> {
        val e = entity.value
        val seatId = "SEAT_CFO_$e"
        val personTok = "pers_cfo_$e"
        val pkey = "pkey_cfo_$e"
        writerPool.connection.use { conn ->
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
                payload = mapOf("batch_id" to "OTHER"),
                queueOutboxExportKey = "SBS-CG4-UNRELATED-${UUID.randomUUID()}",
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

            // Bind unrelatedClaim.outboxId (entityA) once -> succeeds; second batch with SAME outbox_id -> SQLSTATE 23505!
            conn.prepareStatement(
                """
                INSERT INTO onboarding.sbs_export_batch
                    (batch_id, entity_id, business_date, batch_kind, erp_profile, encoding_name,
                     voucher_count, line_count, total_debit_krw, total_credit_krw,
                     payload_sha256, manifest_sha256, manifest_json, outbox_id, created_at_utc)
                VALUES ('SBS-U1', ?, DATE '2026-11-15', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                        1, 2, 1000000, 1000000, 'sha256:pu1', 'sha256:u1', '{}'::jsonb, ?, now())
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityA.value)
                ps.setObject(2, unrelatedClaim.outboxId)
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
                    VALUES ('SBS-U2', ?, DATE '2026-11-15', 'INITIAL', 'DOUZONE', 'UTF8_BOM',
                            1, 2, 1000000, 1000000, 'sha256:pu2', 'sha256:u2', '{}'::jsonb, ?, now())
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityA.value)
                    ps.setObject(2, unrelatedClaim.outboxId)
                    ps.executeUpdate()
                }
            }
            assertEquals("23505", dupErr.sqlState, "V005 uq_sbs_export_batch_outbox_id must enforce 1:1 outbox binding")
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
}
