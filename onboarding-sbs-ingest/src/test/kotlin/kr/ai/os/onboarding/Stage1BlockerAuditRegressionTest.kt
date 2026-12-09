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
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Live PostgreSQL 18.7 regression suite proving closure of all `B1-Part2` Stage-1 audit findings
 * (`9B / 4M / 3m`) across `:onboarding-sbs-ingest`.
 */
class Stage1BlockerAuditRegressionTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate

    private val testDbName = "os_stage1_blocker_audit_test"
    private val entityA = EntityId("ENT_STAGE1_TENANT_A")
    private val entityB = EntityId("ENT_STAGE1_TENANT_B")
    private val localSalt = "stage1-blocker-audit-salt-2026"
    private val cfoActor = ActorRef(
        ActorKind.HUMAN,
        "human:cfo_stage1",
        "SEAT_CFO",
        "pers_cfo_s1",
        "pkey_cfo_s1",
        hw2faVerified = true,
    )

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
        DatabasePool.preProvisionPeriods(cfg, (1..12).map { PeriodId("2026-%02d".format(it)) })
        OnboardingDatabaseBootstrap.applyForwardMigrations(cfg)
        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "s1-audit-writer", maxPoolSize = 6)
        writeGate = WriteGate(writerPool)
        seedTenant(entityA)
        seedOpenPeriod(entityA, "2026-11")
    }

    private fun seedOpenPeriod(entityId: EntityId, periodYm: String) {
        val ym = java.time.YearMonth.parse(periodYm)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?, ?, 'STATUTORY', ?, ?, ?, 'OPEN', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, periodYm)
                ps.setDate(4, java.sql.Date.valueOf(ym.atDay(1)))
                ps.setDate(5, java.sql.Date.valueOf(ym.atEndOfMonth()))
                ps.executeUpdate()
            }
            conn.commit()
        }
    }

    private fun seedAcctMgrSeat(entityId: EntityId): ActorRef {
        val personTok = "pers_acct_${entityId.value.takeLast(8)}"
        val pkey = "pkey_acct_${entityId.value.takeLast(8)}"
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, 'SEAT_ACCT_MGR', ?, 'ACCOUNTING_MANAGER', 'INDIVIDUAL_SEAT', ARRAY['FINANCE']::TEXT[], ARRAY['ACCOUNTING_MANAGER']::TEXT[], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, ?, ?, 'hw_acct', 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, personTok)
                ps.setString(4, pkey)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, 'hold_acct_mgr', ?, 'SEAT_ACCT_MGR', ?, ?, 'PRIMARY', ?, 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setString(3, personTok)
                ps.setString(4, pkey)
                ps.setTimestamp(5, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z")))
                ps.executeUpdate()
            }
            conn.commit()
        }
        return ActorRef(ActorKind.HUMAN, "human:acct_mgr", "SEAT_ACCT_MGR", personTok, pkey, hw2faVerified = true)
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

    private fun seedTenant(entityId: EntityId) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING").use { ps ->
                ps.setString(1, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?, ?, 'KR', 'KRW', ARRAY['vendor.onboarding.v1'], 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_book (row_id, entity_id, book_id, book_kind, currency_code, valid_from_seq) VALUES (?, ?, 'STATUTORY', 'STATUTORY', 'KRW', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq) VALUES (?, 'SEAT_CFO', ?, 'CFO', 'INDIVIDUAL_SEAT', ARRAY['FINANCE','GOV']::TEXT[], ARRAY['CFO']::TEXT[], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, 'pers_cfo_s1', 'pkey_cfo_s1', 'hw_cfo_s1', 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq) VALUES (?, 'hold_cfo_s1', ?, 'SEAT_CFO', 'pers_cfo_s1', 'pkey_cfo_s1', 'PRIMARY', ?, 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.setTimestamp(3, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z")))
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO entitlement_module (
                    row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                    activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq
                ) VALUES (?, ?, 'SBS_TRANSFER', 'vendor.onboarding.v1', 'SBS_ERP_GL', 'SEAT_CFO',
                          'LIVE', 'INTERNAL_STATE', 'RUNG_2_DRAFT', 'ORACLE_ELIGIBLE', TRUE, 0)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.commit()
        }
    }

    @Test
    fun test01B01MirrorWatermarkPortAbstractionInjectedIntoSbsAndPlantServices() {
        val recordedCalls = CopyOnWriteArrayList<Triple<String, String, Instant>>()
        val spyPort = object : MirrorWatermarkPort {
            override fun upsertMirrorSyncWatermarkUtc(
                tx: WriteGate.WriteGateTx,
                subledgerDomain: String,
                syncedThroughUtc: Instant,
                maxStalenessSeconds: Int,
            ): Instant {
                recordedCalls.add(Triple(tx.moduleExecutor().entityId.value, subledgerDomain, syncedThroughUtc))
                return WriteGateMirrorWatermarkPort.upsertMirrorSyncWatermarkUtc(tx, subledgerDomain, syncedThroughUtc, maxStalenessSeconds)
            }
        }

        val sbsService = SbsErpTransferService(writerPool, writeGate, watermarkPort = spyPort)
        val plantService = PlantIngestService(writerPool, watermarkPort = spyPort)

        // 1. SBS reconcile routes watermark update through MirrorWatermarkPort.
        val bizDate = LocalDate.of(2026, 11, 20)
        val tsSbs = Instant.parse("2026-11-20T09:00:00Z")
        val master = SbsMasterSnapshot(
            entityId = entityA,
            erpProfile = SbsErpProfile.DOUZONE,
            capturedAtUtc = tsSbs,
            accountCodes = setOf("50100", "25100"),
            partnerCodes = setOf("V-100"),
        )
        val bundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-B01-01",
            entityId = entityA,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(
                SbsVoucherInput(
                    sourceEventId = UUID.randomUUID(),
                    postingDate = bizDate,
                    headerMemo = "원재료 매입",
                    lines = listOf(
                        SbsVoucherLine(1, "50100", "V-100", 1_000_000L, 0L, "상품매입"),
                        SbsVoucherLine(2, "25100", "V-100", 0L, 1_000_000L, "외상매입금"),
                    ),
                ),
            ),
            masterSnapshot = master,
            nowUtc = tsSbs,
        )
        sbsService.persistExportBundle(bundle)
        val v0 = bundle.manifest.vouchers.single()
        val recon = sbsService.reconcileAndStampWatermark(
            originalManifest = bundle.manifest,
            erpPostingLog = listOf(
                ErpPostingLogRow("ERP-B01-1", v0.postingDate, ErpVoucherStatus.POSTED, v0.debitKrw, v0.creditKrw, v0.lineCount, v0.taggedMemo20ByteSafe),
            ),
            erpTrialBalance = bundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) },
            nowUtc = tsSbs,
        )
        assertEquals(SbsReconcileStatus.RECONCILED_CLEAN, recon.status)

        // 2. Plant ingest routes watermark update through MirrorWatermarkPort.
        val tsPlant = Instant.parse("2026-11-20T10:00:00Z")
        val plantCsv = """
            work_order_no,plant_code,line_code,occurred_on,attributed_period,item_id,lot_id,movement_kind,qty_minor,unit_code,unit_scale,material_cost_krw
            WO-B01-1,PLT-1,L1,2026-11-20,2026-11,SKU-1,LOT-B01,FINISHED_GOODS_RECEIPT,50,EA,0,250000
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val plantRes = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(entityA, "PLT-B01-1", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/b01.csv", plantCsv, ingestedAtUtc = tsPlant),
        )
        assertEquals(PlantIngestStatus.STAGED, plantRes.status)

        assertTrue(recordedCalls.any { it == Triple(entityA.value, OnboardingSbsIngestModule.SUBLEDGER_SBS_ERP_GL, tsSbs) })
        assertTrue(recordedCalls.any { it == Triple(entityA.value, OnboardingSbsIngestModule.SUBLEDGER_IN07B_PLANT_COGS, tsPlant) })
    }

    @Test
    fun test02B03ForceRlsEnabledOnAll15OnboardingTablesAndBlocksCrossTenantAccess() {
        // 1. Verify pg_class relrowsecurity=true AND relforcerowsecurity=true on ALL 15 onboarding.* tables.
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { conn ->
            conn.prepareStatement(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'onboarding' AND c.relkind = 'r' AND c.relname <> 'schema_migrations'
                ORDER BY c.relname
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    val rlsTables = mutableListOf<String>()
                    while (rs.next()) {
                        val name = rs.getString("relname")
                        assertTrue(rs.getBoolean("relrowsecurity"), "onboarding.$name must have ENABLE ROW LEVEL SECURITY")
                        assertTrue(rs.getBoolean("relforcerowsecurity"), "onboarding.$name must have FORCE ROW LEVEL SECURITY")
                        rlsTables.add(name)
                    }
                    assertEquals(15, rlsTables.size, "Expected exactly 15 onboarding.* tables under FORCE RLS, got $rlsTables")
                }
            }
        }

        // 2. Persist a real SW00 scan for Entity A, then prove unset GUC and Entity B see 0 rows and cannot insert Entity A rows.
        val sw00Service = Sw00FreeScanService(writerPool, executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN)
        val validCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
            2026-11-10,RLS-001,50100,상품매입,V-RLS,500000,0,RLS 테스트
            2026-11-10,RLS-001,25100,외상매입금,V-RLS,0,500000,RLS 테스트
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val scrubbed = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("rls.csv", validCsv), localSalt, entityA)
        val scanA = sw00Service.executeAndPersistScan(scrubbed, actor = cfoActor)

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            // Unset GUC -> 0 rows visible on populated table
            conn.createStatement().use { st ->
                st.executeQuery("SELECT COUNT(*) FROM onboarding.sw00_scan_run").use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "Unset app.current_entity_id must see 0 onboarding.sw00_scan_run rows")
                }
            }
            // Entity B GUC -> cannot see Entity A scan and cannot insert row claiming Entity A!
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityB.value)
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.sw00_scan_run WHERE scan_id = ?").use { ps ->
                ps.setObject(1, scanA.scanId)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "Entity B must see 0 rows of Entity A")
                }
            }
            val rlsErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.convention_cluster_rule (
                        cluster_rule_id, entity_id, cluster_key, convention_category,
                        resolution_disposition, resolved_by_seat_id, collapsed_row_count, sample_doc_ids, rule_sha256
                    ) VALUES (?, ?, 'FORGED_KEY', 'CONV_MISSING_COST_CENTER', 'ACCEPT_FIRM_CONVENTION', 'SEAT_CFO', 3, ARRAY['D1'], 'sha256:x')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityA.value)
                    ps.executeUpdate()
                }
            }
            assertEquals("42501", rlsErr.sqlState, "Cross-tenant INSERT must fail RLS WITH CHECK (SQLSTATE 42501)")
            conn.rollback()
        }
    }

    @Test
    fun test03B07AndM03AirLockHmacFingerprintsPiiClassesMod11RrnFormulaEscapeMultilineCsvAnd50MbCap() {
        // 1. 50 MB cap enforced across ALL 4 formats (CSV, TSV, XML, XLSX).
        val over50Mb = ByteArray((Sw00IntakeFirewall.MAX_INPUT_BYTES + 1L).toInt()) { 'A'.code.toByte() }
        for (name in listOf("huge.csv", "huge.tsv", "huge.xml", "huge.xlsx")) {
            assertEquals(
                "ERR_SW00_INPUT_SIZE_EXCEEDED",
                assertFailsWith<OnboardingError>("Expected 50MB cap block on $name") {
                    Sw00IntakeFirewall.enforceFlatFileOnly(Sw00IntakeDescriptor(name, over50Mb))
                }.code,
            )
        }

        // 2. Scrubbing: bare & spaced Hangul names, sole-prop BizNo (without row-local marker), unlabeled 11-15 digit bank,
        //    mod-11 valid compact RRN (8504121234561), while preserving corporate BizNo (120-81-44556),
        //    non-RRN 13-digit invoice serial (2611051234567), and accounting nouns, PLUS multiline RFC-4180 CSV & formula escape!
        val messyCsv = (
            "회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요\r\n" +
                "2026-11-12,V-M1,50100,상품매입,V-01,1000000,0,\"=SUM(A1:A2) 김 철 수 214-09-55123\r\n세금계산서번호 2611051234567 110445566778\"\r\n" +
                "2026-11-12,V-M1,25100,외상매입금,V-01,0,1000000,\"+CMD|'/C calc' 홍길동 120-81-44556 8504121234561\"\r\n"
            ).toByteArray(StandardCharsets.UTF_8)

        val scrubbed = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("messy_multiline.csv", messyCsv),
            localSalt,
            entityA,
            verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
        )
        val outText = String(scrubbed.scrubbedBytes, StandardCharsets.UTF_8)

        // PII removed
        assertFalse(outText.contains("김 철 수"), "Spaced Hangul name must be scrubbed")
        assertFalse(outText.contains("홍길동"), "Bare Hangul name must be scrubbed")
        assertFalse(outText.contains("214-09-55123"), "Sole-prop BizNo must be scrubbed without row-local marker")
        assertFalse(outText.contains("110445566778"), "Unlabeled 12-digit bank account must be scrubbed")
        assertFalse(outText.contains("8504121234561"), "Mod-11 valid compact RRN must be scrubbed")

        // Non-PII preserved
        assertTrue(outText.contains("120-81-44556"), "Corporate BizNo (81) must NOT be redacted")
        assertTrue(outText.contains("2611051234567"), "Invalid-mod-11 13-digit invoice serial must NOT be redacted")
        assertTrue(outText.contains("상품매입") && outText.contains("외상매입금"), "Korean accounting nouns must remain intact")

        // CSV formula neutralization verified
        assertTrue(outText.contains("'=SUM(A1:A2)"), "Leading '=' formula cell must be neutralized with leading apostrophe")
        assertTrue(outText.contains("'+CMD|'/C calc'"), "Leading '+' formula cell must be neutralized with leading apostrophe")
        assertTrue(Sw00LocalPiiScrubber.formatDelimitedLine(listOf("@HYPERLINK(1)", "\t=2+2", "-1+1"), ',').let {
            it.contains("'@HYPERLINK(1)") && it.contains("'\t=2+2") && it.contains("'-1+1")
        })

        // RFC-4180 multiline record survived intact into normalizer (exact 2 journal lines, not split on embedded CRLF!)
        val ledger = Sw00ErpNormalizer.normalizeScrubbedArtifact(
            scrubbed,
            verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
        )
        assertEquals(2, ledger.lines.size, "Multiline quoted CSV cell must normalize as 2 lines, not 3")
        assertEquals(1_000_000L, ledger.lines[0].debitKrw)

        // Unclosed quote fails closed
        assertEquals(
            "ERR_SW00_MALFORMED_CSV_UNCLOSED_QUOTE",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.parseDelimitedRecords("a,b\n1,\"unclosed\n", ',')
            }.code,
        )

        // 3. Air-lock HMAC fingerprint check (eliminates emptySet() bypass!):
        //    Smuggle a scrubbed person name ("홍길동") AND a rare 2-char harvested name ("곽우") back into scrubbedBytes
        //    and re-sign ONLY certificateSha256; assertAirLockZeroPii MUST catch them via HMAC fingerprint seal!
        assertTrue(outText.contains("TOK_PERSON_"), "Scrubbed output must contain TOK_PERSON_... tokens")
        val smuggledBytes = outText.replaceFirst("TOK_PERSON_", "홍길동 TOK_PERSON_").toByteArray(StandardCharsets.UTF_8)
        assertTrue(String(smuggledBytes, StandardCharsets.UTF_8).contains("홍길동"))
        val smuggledSha = CanonicalJson.sha256Tagged(smuggledBytes)
        val forgedCert = scrubbed.certificate.copy(
            scrubbedOutputSha256 = smuggledSha,
            certificateSha256 = Sw00LocalPiiScrubber.computeCertificateSha256(
                certId = scrubbed.certificate.certId,
                entityId = scrubbed.certificate.entityId,
                scanId = scrubbed.certificate.scanId,
                inputFormat = scrubbed.certificate.inputFormat,
                erpProfile = scrubbed.certificate.erpProfile,
                inputSha256 = scrubbed.certificate.inputSha256,
                scrubbedOutputSha256 = smuggledSha,
                redactionCountsByKind = scrubbed.certificate.redactionCountsByKind,
                totalRedactions = scrubbed.certificate.totalRedactions,
                residualLeakCount = 0,
                pipaBasis = scrubbed.certificate.pipaBasis,
                issuedAtUtc = scrubbed.certificate.issuedAtUtc,
                discoveredProfileId = scrubbed.certificate.discoveredProfileId,
                leakFingerprintsSealSha256 = scrubbed.certificate.leakFingerprintsSealSha256,
            ),
        )
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
                        scrubbed.copy(scrubbedBytes = smuggledBytes, certificate = forgedCert),
                    ),
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }.code,
        )

        // Also test rare 2-char harvested name ("곽우") that regex alone cannot detect -> caught strictly via HMAC fingerprint!
        val twoCharCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,담당자,적요
            2026-11-12,V-2C,50100,상품매입,V-01,100000,0,곽우,원재료 입고
            2026-11-12,V-2C,25100,외상매입금,V-01,0,100000,곽우,원재료 외상
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val scrubbed2c = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("twochar.csv", twoCharCsv),
            localSalt,
            entityA,
            verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
        )
        val smuggled2cBytes = String(scrubbed2c.scrubbedBytes, StandardCharsets.UTF_8)
            .replace("원재료 입고", "곽우 원재료 입고")
            .toByteArray(StandardCharsets.UTF_8)
        val smuggled2cSha = CanonicalJson.sha256Tagged(smuggled2cBytes)
        val forged2cCert = scrubbed2c.certificate.copy(
            scrubbedOutputSha256 = smuggled2cSha,
            certificateSha256 = Sw00LocalPiiScrubber.computeCertificateSha256(
                certId = scrubbed2c.certificate.certId,
                entityId = scrubbed2c.certificate.entityId,
                scanId = scrubbed2c.certificate.scanId,
                inputFormat = scrubbed2c.certificate.inputFormat,
                erpProfile = scrubbed2c.certificate.erpProfile,
                inputSha256 = scrubbed2c.certificate.inputSha256,
                scrubbedOutputSha256 = smuggled2cSha,
                redactionCountsByKind = scrubbed2c.certificate.redactionCountsByKind,
                totalRedactions = scrubbed2c.certificate.totalRedactions,
                residualLeakCount = 0,
                pipaBasis = scrubbed2c.certificate.pipaBasis,
                issuedAtUtc = scrubbed2c.certificate.issuedAtUtc,
                discoveredProfileId = scrubbed2c.certificate.discoveredProfileId,
                leakFingerprintsSealSha256 = scrubbed2c.certificate.leakFingerprintsSealSha256,
            ),
        )
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
                        scrubbed2c.copy(scrubbedBytes = smuggled2cBytes, certificate = forged2cCert),
                    ),
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }.code,
        )

        // Stripping harvestedLeakFingerprints when totalRedactions > 0 must fail closed as tamper!
        val strippedCert = scrubbed.certificate.copy(harvestedLeakFingerprints = emptySet())
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    scrubbed.copy(certificate = strippedCert),
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }.code,
        )
    }

    @Test
    fun test04M08BouncerRedZeroesHeadlineTier1To3AndEbitInMemoryAndPg18() {
        // Unbalanced ledger (₩500,000 TB drift) with a real duplicate AP payout + positive revenue -> Bouncer RED MUST zero Tier 1-3 & EBIT!
        val redCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            2026-11-10,V-RED-REV,10800,외상매출금,CUST-1,5000000,0,제품 매출,TAX_INVOICE
            2026-11-10,V-RED-REV,40100,상품매출,CUST-1,0,5000000,제품 매출,TAX_INVOICE
            2026-11-10,V-RED-1,25100,외상매입금,V-DUP,2000000,0,외상매입 대금 지급,BANK_TRANSFER
            2026-11-10,V-RED-1,10300,보통예금,V-DUP,0,2000000,외상매입 대금 지급,BANK_TRANSFER
            2026-11-11,V-RED-2,25100,외상매입금,V-DUP,2000000,0,외상매입 대금 중복 지급,BANK_TRANSFER
            2026-11-11,V-RED-2,10300,보통예금,V-DUP,0,1500000,누락 분개 50만원 차액,BANK_TRANSFER
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val scrubbed = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("red_books.csv", redCsv), localSalt, entityA)
        val sw00Service = Sw00FreeScanService(writerPool, executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN)
        val res = sw00Service.executeAndPersistScan(scrubbed, actor = cfoActor)

        assertEquals(BouncerTier.RED, res.bouncer.tier)
        assertEquals(500_000L, res.financialBridge.trialBalanceDriftKrw)
        assertTrue(res.findings.any { it.workflowCode == "WF04_DUPLICATE_PAYMENT" }, "Underlying WF04 finding exists yet RED zeroes headline totals")
        assertEquals(0L, res.tier1SettledHardWonKrw, "Bouncer RED must zero Tier 1 headline ROI")
        assertEquals(0L, res.tier2WorkingCapitalKrw, "Bouncer RED must zero Tier 2 headline ROI")
        assertEquals(0L, res.tier3ControlExposureKrw, "Bouncer RED must zero Tier 3 headline exposure")
        assertEquals(0L, res.financialBridge.ebitKrw, "Bouncer RED must zero headline EBIT")
        assertTrue(res.buyerSafeSummaryKo.contains("보류 안내") && res.buyerSafeSummaryKo.contains("₩0"), "RED Korean summary must display zeroed abstention notice")

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)
            conn.prepareStatement(
                """
                SELECT bouncer_tier, tier1_settled_hard_won_krw, tier2_working_capital_krw,
                       tier3_control_exposure_krw, ebit_krw, trial_balance_drift_krw
                FROM onboarding.sw00_scan_run WHERE scan_id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, res.scanId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("RED", rs.getString("bouncer_tier"))
                    assertEquals(0L, rs.getLong("tier1_settled_hard_won_krw"))
                    assertEquals(0L, rs.getLong("tier2_working_capital_krw"))
                    assertEquals(0L, rs.getLong("tier3_control_exposure_krw"))
                    assertEquals(0L, rs.getLong("ebit_krw"))
                    assertEquals(500_000L, rs.getLong("trial_balance_drift_krw"))
                }
            }
            conn.commit()
        }
    }

    @Test
    fun test05M09CoaPortabilityTriangleNegativesAndFailClosedUnrecognizedSchema() {
        // 1. Triangle negatives (△ / ▲) parsed accurately as strict integer Won.
        assertEquals(-500_000L, Sw00ErpNormalizer.parseStrictIntegerKrw("△500,000", "tri-hollow"))
        assertEquals(-250_000L, Sw00ErpNormalizer.parseStrictIntegerKrw("▲ 250,000원", "tri-solid"))

        // 2. Non-Douzone 4-digit & custom-numbered COA works cleanly via canonical Korean account-name dictionary.
        val customCoaCsv = """
            회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
            2026-11-10,C-001,9108,외상매출금,CUST-01,10000000,0,제품 판매,TAX_INVOICE
            2026-11-10,C-001,9401,상품매출,CUST-01,0,10000000,제품 판매,TAX_INVOICE
            2026-11-10,C-002,9501,상품매입,VEND-01,4000000,0,원자재 매입,TAX_INVOICE
            2026-11-10,C-002,9251,외상매입금,VEND-01,0,4000000,원자재 매입,TAX_INVOICE
            2026-11-10,C-003,9501,상품매입,VEND-01,4000000,0,원자재 추가 매입,TAX_INVOICE
            2026-11-10,C-003,9251,외상매입금,VEND-01,0,4000000,원자재 추가 매입,TAX_INVOICE
            2026-11-11,C-005,9251,외상매입금,VEND-01,4000000,0,외상대금 1차 이체,BANK_TRANSFER
            2026-11-11,C-005,9103,보통예금,VEND-01,0,4000000,외상대금 1차 이체,BANK_TRANSFER
            2026-11-12,C-006,9251,외상매입금,VEND-01,4000000,0,외상대금 중복 이체,BANK_TRANSFER
            2026-11-12,C-006,9103,보통예금,VEND-01,0,4000000,외상대금 중복 이체,BANK_TRANSFER
            2026-11-10,C-004,9830,소모품비,VEND-02,△500000,0,소모품 반품 차감,CARD
            2026-11-10,C-004,9103,보통예금,VEND-02,0,△500000,소모품 반품 입금,CARD
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val customScrubbed = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("custom_coa.csv", customCoaCsv), localSalt, entityA)
        val customScan = Sw00FreeScanAnalyzer.analyze(customScrubbed)
        assertEquals(BouncerTier.GREEN, customScan.bouncer.tier)
        assertEquals(10_000_000L, customScan.financialBridge.revenueKrw, "Custom 4-digit COA revenue (9401 상품매출) must map cleanly")
        assertEquals(8_000_000L, customScan.financialBridge.cogsKrw, "Custom 4-digit COA COGS (9501 상품매입) must map cleanly")
        assertTrue(
            customScan.findings.any { it.workflowCode == "WF04_DUPLICATE_PAYMENT" },
            "Custom 4-digit COA (9251 외상매입금) must fire WF04 duplicate payment",
        )

        // 3. Unknown CSV headers AND non-TaxInvoice XML MUST fail closed (ERR_SW00_UNRECOGNIZED_SCHEMA) — zero silent DOUZONE fallback!
        val unknownCsv = "ColAlpha,ColBeta,ColGamma,ColDelta\nA,B,C,D\n".toByteArray(StandardCharsets.UTF_8)
        val unknownScrubbed = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("mystery.csv", unknownCsv), localSalt, entityA)
        assertEquals(
            "ERR_SW00_UNRECOGNIZED_SCHEMA",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.normalizeScrubbedArtifact(unknownScrubbed) }.code,
        )

        val unknownXml = """<?xml version="1.0" encoding="UTF-8"?><CustomErpExport><Row><Amt>1000</Amt></Row></CustomErpExport>"""
            .toByteArray(StandardCharsets.UTF_8)
        val unknownXmlScrubbed = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("mystery.xml", unknownXml), localSalt, entityA)
        assertEquals(
            "ERR_SW00_UNRECOGNIZED_SCHEMA",
            assertFailsWith<OnboardingError> { Sw00ErpNormalizer.normalizeScrubbedArtifact(unknownXmlScrubbed) }.code,
        )

        // 4. effectiveProfileName rendered in buyerSafeSummaryKo (using unseen BT-17 profile fallback).
        val unseenCsv = """
            장부일;전표ID;계정번호;계정라벨;상대처;차변원;대변원;비고메모
            20261110;U-M09;9501;상품매입;V-1;1000000;0;자체ERP 매입
            20261110;U-M09;9251;외상매입금;V-1;0;1000000;자체ERP 외상
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val unseenScrubbed = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("unseen_m09.csv", unseenCsv),
            localSalt,
            entityA,
            discoveredProfileId = "BT17_HANBIT_INHOUSE_V2",
        )
        val hyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(unseenScrubbed)
        val frozenColMap = mapOf(
            "date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3,
            "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7,
        )
        val frozen = FrozenDeterministicErpMapper(
            mapperId = UUID.randomUUID(),
            entityId = entityA,
            discoveredProfileId = ErpProfileId("BT17_HANBIT_INHOUSE_V2"),
            inputFormat = Sw00InputFormat.CSV,
            headerFingerprintSha256 = hyg.headerFingerprintSha256,
            discoveryProviderId = "TEST_PROVIDER",
            canonicalToColumnIndex = frozenColMap,
            mapperSha256 = Bt17UnseenSchemaMapper.computeMapperSha256(
                entityId = entityA,
                discoveredProfileId = ErpProfileId("BT17_HANBIT_INHOUSE_V2"),
                inputFormat = Sw00InputFormat.CSV,
                headerFingerprintSha256 = hyg.headerFingerprintSha256,
                discoveryProviderId = "TEST_PROVIDER",
                canonicalToColumnIndex = frozenColMap,
            ),
            frozenAtUtc = Instant.now(),
        )
        val unseenScan = Sw00FreeScanAnalyzer.analyze(unseenScrubbed, frozenMapper = frozen)
        assertTrue(
            unseenScan.buyerSafeSummaryKo.contains("BT17_HANBIT_INHOUSE_V2"),
            "buyerSafeSummaryKo must render effectiveProfileName instead of hardcoded DOUZONE: ${unseenScan.buyerSafeSummaryKo}",
        )
    }

    @Test
    fun test06B09SbsAtomicOutboxRollbackOutOfBandBlocksCleanAndMandatoryTrialBalance() {
        val sbsService = SbsErpTransferService(writerPool, writeGate)
        val bizDate = LocalDate.of(2026, 11, 21)
        val master = SbsMasterSnapshot(
            entityId = entityA,
            erpProfile = SbsErpProfile.DOUZONE,
            capturedAtUtc = Instant.parse("2026-11-21T00:00:00Z"),
            accountCodes = setOf("50100", "25100"),
            partnerCodes = setOf("V-200"),
        )
        val bundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-B09-01",
            entityId = entityA,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(
                SbsVoucherInput(
                    sourceEventId = UUID.randomUUID(),
                    postingDate = bizDate,
                    headerMemo = "원재료 입고",
                    lines = listOf(
                        SbsVoucherLine(1, "50100", "V-200", 2_000_000L, 0L, "상품매입"),
                        SbsVoucherLine(2, "25100", "V-200", 0L, 2_000_000L, "외상매입금"),
                    ),
                ),
            ),
            masterSnapshot = master,
        )
        val submitRes = writeGate.submit(
            SubmitBundle(
                entityId = entityA,
                actor = cfoActor,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.daily_batch_b09",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf(
                    "batch_id" to "SBS-B09-01",
                    "manifest_sha256" to bundle.manifest.manifestSha256.removePrefix("sha256:"),
                ),
                queueOutboxExportKey = "SBS-B09-01-OUTBOX-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        sbsService.persistExportBundle(bundle, outboxId = submitRes.outboxId)
        val v0 = bundle.manifest.vouchers.single()
        val cleanLog = listOf(
            ErpPostingLogRow("ERP-B09-1", v0.postingDate, ErpVoucherStatus.POSTED, v0.debitKrw, v0.creditKrw, v0.lineCount, v0.taggedMemo20ByteSafe),
        )
        val cleanTb = bundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) }

        // 1. Omitting erpTrialBalance MUST block RECONCILED_CLEAN.
        val noTbReport = SbsTransferProtocol.reconcilePostingLog(bundle.manifest, cleanLog, erpTrialBalance = null)
        assertEquals(SbsReconcileStatus.ACTION_REQUIRED, noTbReport.status)
        assertFalse(noTbReport.tbVerified)
        assertNull(noTbReport.watermarkStampedUtc)

        // 2. Non-empty outOfBandErpVoucherNos MUST block RECONCILED_CLEAN.
        val withOutOfBand = cleanLog + ErpPostingLogRow(
            "ERP-ROGUE-999", bizDate, ErpVoucherStatus.POSTED, 500_000L, 500_000L, 2, "미등록 수기전표",
        )
        val oobReport = SbsTransferProtocol.reconcilePostingLog(bundle.manifest, withOutOfBand, erpTrialBalance = cleanTb)
        assertEquals(SbsReconcileStatus.ACTION_REQUIRED, oobReport.status)
        assertEquals(listOf("ERP-ROGUE-999"), oobReport.outOfBandErpVoucherNos)
        assertNull(oobReport.watermarkStampedUtc)

        // 3. Fenced outbox finalize-before-commit: pre-commit crash rolls back watermark & recon run while keeping outbox DISPATCHING!
        val claimed = assertNotNull(writeGate.outboxClaim(entityA, "worker-b09"))
        assertEquals(submitRes.outboxId, claimed.outboxId)

        val crashTs = Instant.parse("2026-11-21T12:00:00Z")
        assertFailsWith<IllegalStateException> {
            sbsService.reconcileAndStampWatermark(
                originalManifest = bundle.manifest,
                erpPostingLog = cleanLog,
                erpTrialBalance = cleanTb,
                outboxClaim = claimed,
                nowUtc = crashTs,
                beforeCommitHook = { throw IllegalStateException("Simulated pre-commit crash") },
            )
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)
            conn.prepareStatement("SELECT status FROM public.outbound_dispatch_outbox WHERE outbox_id = ?").use { ps ->
                ps.setObject(1, claimed.outboxId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("DISPATCHING", rs.getString("status"), "Crash before commit must keep outbox DISPATCHING")
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.sbs_reconciliation_run WHERE batch_id = 'SBS-B09-01'").use { ps ->
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "Crash before commit must roll back sbs_reconciliation_run")
                }
            }
            conn.commit()
        }

        // Now complete cleanly -> fenced finalize commits outbox DISPATCHED before TX 1 commits recon run & watermark!
        val cleanRes = sbsService.reconcileAndStampWatermark(
            originalManifest = bundle.manifest,
            erpPostingLog = cleanLog,
            erpTrialBalance = cleanTb,
            outboxClaim = claimed,
            nowUtc = crashTs,
        )
        assertEquals(SbsReconcileStatus.RECONCILED_CLEAN, cleanRes.status)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("SELECT status FROM public.outbound_dispatch_outbox WHERE outbox_id = ?").use { ps ->
                ps.setObject(1, claimed.outboxId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("DISPATCHED", rs.getString("status"))
                }
            }
            conn.commit()
        }
    }

    @Test
    fun test07B10PlantBareWriteVerbsOverflowQtyScrapBoundsWr01OpenCheckAndTx03aStagingLink() {
        val plantService = PlantIngestService(writerPool)
        val plantEntity = EntityId("ENT_PLANT_B10_AUDIT")

        // 1. Bare write verbs (WRITE, COMMAND, CONTROL, EXECUTE, MUTATE) hard-blocked in CSV cells and JSON scalars.
        val bareVerbCases = listOf(
            PlantIngestRequest(
                plantEntity, "B10-V1", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/v1.csv",
                "work_order_no,occurred_on,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\nWO-EXECUTE-1,2026-11-10,SKU-1,L1,MATERIAL_ISSUE,10,1000\n".toByteArray(),
            ),
            PlantIngestRequest(
                plantEntity, "B10-V2", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/v2.csv",
                "work_order_no,occurred_on,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\nWO-1,2026-11-10,SKU-MUTATE,L1,MATERIAL_ISSUE,10,1000\n".toByteArray(),
            ),
            PlantIngestRequest(
                plantEntity, "B10-V3", PlantInputFormat.REST_JSON, "GET", "https://mes/r",
                """{"records":[{"work_order_no":"WO-1","occurred_on":"2026-11-10","item_id":"SKU-1","lot_id":"L1","note":"CONTROL line 1","qty_minor":10,"material_cost_krw":1000}]}""".toByteArray(),
            ),
            PlantIngestRequest(
                plantEntity, "B10-V4", PlantInputFormat.REST_JSON, "GET", "https://mes/r",
                """{"records":[{"work_order_no":"WO-1","occurred_on":"2026-11-10","item_id":"SKU-1","lot_id":"L1","tag":"COMMAND","qty_minor":10,"material_cost_krw":1000}]}""".toByteArray(),
            ),
            PlantIngestRequest(
                plantEntity, "B10-V5", PlantInputFormat.REST_JSON, "GET", "https://mes/r",
                """{"records":[{"work_order_no":"WO-1","occurred_on":"2026-11-10","item_id":"SKU-1","lot_id":"L1","tag":"WRITE","qty_minor":10,"material_cost_krw":1000}]}""".toByteArray(),
            ),
        )
        for (req in bareVerbCases) {
            assertEquals(
                "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                assertFailsWith<OnboardingError>("Expected bare verb block on ${req.batchId}") {
                    plantService.ingestReadOnlyBatch(req)
                }.code,
            )
        }

        // 2. Math.addExact overflow rejected (ERR_AMOUNT_OVERFLOW).
        val overflowCsv = (
            "work_order_no,occurred_on,item_id,lot_id,movement_kind,qty_minor,material_cost_krw,labor_cost_krw\n" +
                "WO-OVF,2026-11-10,SKU-1,L1,MATERIAL_ISSUE,10,${Long.MAX_VALUE},1\n"
            ).toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_AMOUNT_OVERFLOW",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(
                    PlantIngestRequest(plantEntity, "B10-OVF", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/ovf.csv", overflowCsv),
                )
            }.code,
        )

        // 3. qtyMinor == 0 and scrapQtyMinor > qtyMinor rejected fail-closed.
        val zeroQtyCsv = "work_order_no,occurred_on,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\nWO-Z,2026-11-10,SKU-1,L1,MATERIAL_ISSUE,0,1000\n".toByteArray()
        assertEquals(
            "ERR_PLANT_INVALID_QTY",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(PlantIngestRequest(plantEntity, "B10-ZERO", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/z.csv", zeroQtyCsv))
            }.code,
        )
        val badScrapCsv = "work_order_no,occurred_on,item_id,lot_id,movement_kind,qty_minor,scrap_qty_minor,material_cost_krw\nWO-S,2026-11-10,SKU-1,L1,SCRAP_YIELD,10,11,1000\n".toByteArray()
        assertEquals(
            "ERR_PLANT_SCRAP_EXCEEDS_QTY",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(PlantIngestRequest(plantEntity, "B10-SCRAP", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/s.csv", badScrapCsv))
            }.code,
        )

        // 4. WR-01 OPEN period check against public.period: CLOSED_CORRECTION_WINDOW blocked, OPEN allowed!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?, ?, 'STATUTORY', '2026-10', DATE '2026-10-01', DATE '2026-10-31', 'CLOSED_CORRECTION_WINDOW', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, plantEntity.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?, ?, 'STATUTORY', '2026-11', DATE '2026-11-01', DATE '2026-11-30', 'OPEN', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, plantEntity.value)
                ps.executeUpdate()
            }
            conn.commit()
        }
        val closedPeriodCsv = "work_order_no,occurred_on,attributed_period,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\nWO-CL,2026-10-15,2026-10,SKU-1,L-CL,MATERIAL_ISSUE,10,5000\n".toByteArray()
        assertEquals(
            "ERR_WR01_PERIOD_NOT_OPEN",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(PlantIngestRequest(plantEntity, "B10-CLOSED", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/cl.csv", closedPeriodCsv))
            }.code,
        )

        // 5. Multiline RFC-4180 CSV + OPEN period succeeds and persists/returns TX-03a staging batch ref on STAGED & IDEMPOTENT_REPLAY!
        val openMultilineCsv = (
            "work_order_no,plant_code,line_code,occurred_on,attributed_period,item_id,lot_id,movement_kind,qty_minor,scrap_qty_minor,material_cost_krw\r\n" +
                "\"WO-OPEN\r\n-01\",PLT-1,L1,2026-11-15,2026-11,SKU-OPEN,LOT-OPEN-1,FINISHED_GOODS_RECEIPT,100,5,300000\r\n"
            ).toByteArray(StandardCharsets.UTF_8)
        val req = PlantIngestRequest(plantEntity, "B10-TX03A-01", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/open.csv", openMultilineCsv)
        val staged = plantService.ingestReadOnlyBatch(req)
        assertEquals(PlantIngestStatus.STAGED, staged.status)
        val tx03a = assertNotNull(staged.tx03aStagingBatchRef, "STAGED plant batch must return read-only TX-03a staging ref")
        assertTrue(tx03a.stagingBatchRef.startsWith("TX03A:${plantEntity.value}:B10-TX03A-01:"))
        assertEquals(listOf(PeriodId("2026-11")), tx03a.attributedPeriods)

        val replayed = plantService.ingestReadOnlyBatch(req)
        assertEquals(PlantIngestStatus.IDEMPOTENT_REPLAY, replayed.status)
        assertEquals(tx03a.stagingBatchRef, replayed.tx03aStagingBatchRef?.stagingBatchRef)

        // Verify persisted tx03a_staging_batch_ref AND PG18 CHECK constraint on scrap > qty!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, plantEntity.value)
            conn.prepareStatement("SELECT tx03a_staging_batch_ref FROM onboarding.plant_ingest_batch WHERE ingest_uuid = ?").use { ps ->
                ps.setObject(1, staged.ingestUuid)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(tx03a.stagingBatchRef, rs.getString(1))
                }
            }
            val chkErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.plant_cogs_lot_staging (
                        staging_id, ingest_uuid, entity_id, batch_id, work_order_no, plant_code, line_code,
                        occurred_on, attributed_period, item_id, lot_id, movement_kind,
                        qty_minor, unit_code, unit_scale, scrap_qty_minor,
                        material_cost_krw, labor_cost_krw, overhead_cost_krw, total_cogs_krw, source_line_no
                    ) VALUES (?, ?, ?, 'B10-TX03A-01', 'WO-BAD', 'P1', 'L1', DATE '2026-11-15', '2026-11', 'SKU', 'LOT-BAD', 'SCRAP_YIELD',
                              10, 'EA', 0, 15, 100, 0, 0, 100, 99)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setObject(2, staged.ingestUuid)
                    ps.setString(3, plantEntity.value)
                    ps.executeUpdate()
                }
            }
            assertEquals("23514", chkErr.sqlState, "PG18 CHECK constraint must reject scrap_qty_minor > qty_minor")
            conn.rollback()
        }
    }

    @Test
    fun test08MajorsAndMinorsConventionClusterWiredInSw00RuleReplySplitGuardCompositeFkAndResetGuard() {
        // 1. ConventionClusterDeduplicator wired inside Sw00FreeScanService (ratified cluster suppresses recurring convention flags!).
        val dedupeEntity = EntityId("ENT_SW00_DEDUPE_WIRED")
        seedTenant(dedupeEntity)
        val dedupeAcctMgr = seedAcctMgrSeat(dedupeEntity)
        val sw00Service = Sw00FreeScanService(writerPool, executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN)
        val clusterService = ConventionClusterService(writerPool)

        val repeatedMissingCcCsv = buildString {
            appendLine("회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분")
            for (i in 1..4) {
                appendLine("2026-11-1$i,CC-$i,82200,복리후생비,V-CAFE-$i,20000,0,팀 간식 구매 #$i,CARD")
                appendLine("2026-11-1$i,CC-$i,25300,미지급금,V-CAFE-$i,0,20000,팀 간식 구매 #$i,CARD")
            }
        }.toByteArray(StandardCharsets.UTF_8)
        val scrubbedCc = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("cc_conv.csv", repeatedMissingCcCsv), localSalt, dedupeEntity)

        val scanBefore = sw00Service.executeAndPersistScan(scrubbedCc, actor = cfoActor)
        val ccClusterFinding = scanBefore.findings.firstOrNull { it.workflowCode == "WF37_ROUTINE_COST_CENTER_CONVENTION" }
        assertNotNull(ccClusterFinding, "Unresolved recurring missing-CC pattern must collapse to 1 cluster card")
        assertTrue(ccClusterFinding.collapsedByBrakeB)
        assertNotNull(ccClusterFinding.brakeBClusterKey)

        // Ratify the cluster rule in PG18, then re-run Sw00FreeScanService -> recurring convention flag is suppressed!
        clusterService.persistClusterResolution(
            resolution = RatifiedClusterResolution(
                entityId = dedupeEntity,
                clusterKey = ccClusterFinding.brakeBClusterKey!!,
                category = ConventionCategory.CONV_MISSING_COST_CENTER,
                disposition = ClusterResolutionDisposition.ACCEPT_FIRM_CONVENTION,
                resolvedBySeatId = "SEAT_ACCT_MGR",
                collapsedRowCount = 4,
                sampleDocIds = listOf("CC-1", "CC-2"),
            ),
            actor = dedupeAcctMgr,
        )
        val scrubbedCcAfter = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("cc_conv_after.csv", repeatedMissingCcCsv), localSalt, dedupeEntity)
        val scanAfter = sw00Service.executeAndPersistScan(scrubbedCcAfter, actor = cfoActor)
        assertTrue(
            scanAfter.findings.none { it.workflowCode == "WF37_ROUTINE_COST_CENTER_CONVENTION" },
            "Ratified convention cluster persisted in PG18 must suppress recurring flags inside Sw00FreeScanService",
        )

        // 2. RuleReplyCompiler: fail closed on no-op SPLIT_GROSS_TO_NET_AND_VAT_10PCT & catch Math.addExact overflow!
        val splitRule = RatifiedRuleReply(
            ruleId = "RR-SPLIT-GUARD",
            predicate = RuleReplyPredicate(accountCodeEquals = "82500"),
            actionKind = RuleReplyActionKind.SPLIT_GROSS_TO_NET_AND_VAT_10PCT,
            targetAccountCode = "82500",
            targetAccountName = "소모품비",
            ratifiedBySeatId = "SEAT_ACCT_MGR",
            ratifiedAtUtc = Instant.now(),
            managerReplyNoteKo = "부가세 분리",
        )
        val compiledSplit = RuleReplyCompiler.compile(entityA, listOf(splitRule))
        // Gross = 10 KRW -> vat = 0 -> MUST throw ERR_RULE_REPLY_CANNOT_SPLIT_LINE (no silent no-op!)
        val tinyGrossLines = listOf(
            NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-TINY", LocalDate.of(2026, 11, 10), "82500", "소모품비", "V1", 10L, 0L, "소액"),
            NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-TINY", LocalDate.of(2026, 11, 10), "25300", "미지급금", "V1", 0L, 10L, "소액"),
        )
        assertEquals(
            "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
            assertFailsWith<OnboardingError> {
                RuleReplyCompiler.applyBatchDeterministic(compiledSplit, "RUN-TINY", tinyGrossLines)
            }.code,
        )
        // Both sides non-zero -> MUST throw ERR_RULE_REPLY_CANNOT_SPLIT_LINE!
        val bothSidesLines = listOf(
            NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-BOTH", LocalDate.of(2026, 11, 10), "82500", "소모품비", "V1", 1100L, 1100L, "양변"),
        )
        assertEquals(
            "ERR_RULE_REPLY_CANNOT_SPLIT_LINE",
            assertFailsWith<OnboardingError> {
                RuleReplyCompiler.applyBatchDeterministic(compiledSplit, "RUN-BOTH", bothSidesLines)
            }.code,
        )
        // Overflow check in RuleReplyCompiler
        val overflowLines = listOf(
            NormalizedJournalLine(1, Sw00ErpProfile.DOUZONE, "V-OVF", LocalDate.of(2026, 11, 10), "50100", "상품매입", "V1", Long.MAX_VALUE, 0L, "x"),
            NormalizedJournalLine(2, Sw00ErpProfile.DOUZONE, "V-OVF", LocalDate.of(2026, 11, 10), "50100", "상품매입", "V1", 1L, 0L, "y"),
        )
        assertEquals(
            "ERR_AMOUNT_OVERFLOW",
            assertFailsWith<OnboardingError> {
                RuleReplyCompiler.applyBatchDeterministic(compiledSplit, "RUN-OVF", overflowLines)
            }.code,
        )

        // 3. Composite parent FK on onboarding.rule_reply_voucher_transform blocks orphan / cross-tenant insert (SQLSTATE 23503).
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityA.value)
            val fkErr = assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.rule_reply_voucher_transform (
                        transform_id, compilation_ref, entity_id, voucher_no, applied_rule_ids,
                        debit_krw, credit_krw, before_sha256, after_sha256
                    ) VALUES (?, ?, ?, 'V-ORPHAN', ARRAY['RR-1'], 100, 100, 'sha256:a', 'sha256:b')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setObject(2, UUID.randomUUID())
                    ps.setString(3, entityA.value)
                    ps.executeUpdate()
                }
            }
            assertEquals("23503", fkErr.sqlState, "Orphan compilation_ref must fail composite FK (SQLSTATE 23503)")
            conn.rollback()
        }

        // 4. Destructive resetOnboardingSchema=true guard refuses non-test/drill DB names fail-closed!
        assertEquals(
            "ERR_DESTRUCTIVE_RESET_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                OnboardingDatabaseBootstrap.bootstrapOnboardingSchema(
                    cfg.copy(database = "os_production_kr"),
                    resetOnboardingSchema = true,
                )
            }.code,
        )
    }

    @Test
    fun test09BlindAuditBl01Bl04Bl05Mj02Mn03AdversarialRegressions() {
        // =========================================================================
        // BL-01: Concurrent outboxHoldUnwind race rolls back sbs_reconciliation_run & watermark (zero split-brain),
        //        and post-finalize crash recovers idempotently for same batch_id while rejecting mismatched batch_id!
        // =========================================================================
        val sbsService = SbsErpTransferService(writerPool, writeGate)
        val raceEntity = EntityId("ENT_BL01_RACE")
        seedTenant(raceEntity)
        val bizDate = LocalDate.of(2026, 11, 22)
        val master = SbsMasterSnapshot(
            entityId = raceEntity,
            erpProfile = SbsErpProfile.DOUZONE,
            capturedAtUtc = Instant.parse("2026-11-22T00:00:00Z"),
            accountCodes = setOf("50100", "25100"),
            partnerCodes = setOf("V-BL01"),
        )
        val raceBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-BL01-RACE",
            entityId = raceEntity,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(
                SbsVoucherInput(
                    sourceEventId = UUID.randomUUID(),
                    postingDate = bizDate,
                    headerMemo = "원재료 매입",
                    lines = listOf(
                        SbsVoucherLine(1, "50100", "V-BL01", 1_500_000L, 0L, "상품매입"),
                        SbsVoucherLine(2, "25100", "V-BL01", 0L, 1_500_000L, "외상매입금"),
                    ),
                ),
            ),
            masterSnapshot = master,
        )
        val raceSubmit = writeGate.submit(
            SubmitBundle(
                entityId = raceEntity,
                actor = cfoActor,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.daily_batch_bl01_race",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf(
                    "batch_id" to "SBS-BL01-RACE",
                    "manifest_sha256" to raceBundle.manifest.manifestSha256.removePrefix("sha256:"),
                ),
                queueOutboxExportKey = "SBS-BL01-RACE-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        sbsService.persistExportBundle(raceBundle, outboxId = raceSubmit.outboxId)
        val rv0 = raceBundle.manifest.vouchers.single()
        val raceLog = listOf(
            ErpPostingLogRow("ERP-BL01-1", rv0.postingDate, ErpVoucherStatus.POSTED, rv0.debitKrw, rv0.creditKrw, rv0.lineCount, rv0.taggedMemo20ByteSafe),
        )
        val raceTb = raceBundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) }

        val raceClaim = assertNotNull(writeGate.outboxClaim(raceEntity, "worker-bl01-race"))
        assertEquals(raceSubmit.outboxId, raceClaim.outboxId)

        // Inject concurrent HOLD_UNWIND right after TX 1 read and BEFORE outboxFinalize commits!
        val holdErr = assertFailsWith<OnboardingError> {
            sbsService.reconcileAndStampWatermark(
                originalManifest = raceBundle.manifest,
                erpPostingLog = raceLog,
                erpTrialBalance = raceTb,
                outboxClaim = raceClaim,
                nowUtc = Instant.parse("2026-11-22T09:00:00Z"),
                beforeCommitHook = {
                    assertTrue(writeGate.outboxHoldUnwind(raceClaim.outboxId), "Concurrent HOLD_UNWIND must succeed")
                },
            )
        }
        assertEquals("ERR_OUTBOX_HOLD_UNWIND_FROZEN", holdErr.code)
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, raceEntity.value)
            conn.prepareStatement("SELECT status FROM public.outbound_dispatch_outbox WHERE outbox_id = ?").use { ps ->
                ps.setObject(1, raceClaim.outboxId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("HOLD_UNWIND", rs.getString("status"))
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.sbs_reconciliation_run WHERE entity_id = ? AND batch_id = 'SBS-BL01-RACE'").use { ps ->
                ps.setString(1, raceEntity.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "BL-01: Concurrent HOLD_UNWIND must roll back sbs_reconciliation_run to 0 rows")
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM public.mirror_sync_watermark WHERE entity_id = ? AND subledger_domain = 'SBS_ERP_GL'").use { ps ->
                ps.setString(1, raceEntity.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "BL-01: Concurrent HOLD_UNWIND must leave mirror_sync_watermark unchanged")
                }
            }
            conn.commit()
        }

        // BL-01 Part B: Crash AFTER outboxFinalize commits DISPATCHED, BEFORE TX 1 commits -> idempotent retry succeeds for same batch_id,
        // while reusing already-DISPATCHED outbox for a different batch_id fails closed!
        val retryBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-BL01-RETRY",
            entityId = raceEntity,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(
                SbsVoucherInput(
                    sourceEventId = UUID.randomUUID(),
                    postingDate = bizDate,
                    headerMemo = "원재료 재시도",
                    lines = listOf(
                        SbsVoucherLine(1, "50100", "V-BL01", 900_000L, 0L, "상품매입"),
                        SbsVoucherLine(2, "25100", "V-BL01", 0L, 900_000L, "외상매입금"),
                    ),
                ),
            ),
            masterSnapshot = master,
        )
        val retrySubmit = writeGate.submit(
            SubmitBundle(
                entityId = raceEntity,
                actor = cfoActor,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.daily_batch_bl01_retry",
                occurredOn = bizDate,
                attributedPeriod = PeriodId("2026-11"),
                compartmentId = "FINANCE",
                payload = mapOf(
                    "batch_id" to "SBS-BL01-RETRY",
                    "manifest_sha256" to retryBundle.manifest.manifestSha256.removePrefix("sha256:"),
                ),
                queueOutboxExportKey = "SBS-BL01-RETRY-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        sbsService.persistExportBundle(retryBundle, outboxId = retrySubmit.outboxId)
        val retryV0 = retryBundle.manifest.vouchers.single()
        val retryLog = listOf(
            ErpPostingLogRow("ERP-BL01-R1", retryV0.postingDate, ErpVoucherStatus.POSTED, retryV0.debitKrw, retryV0.creditKrw, retryV0.lineCount, retryV0.taggedMemo20ByteSafe),
        )
        val retryTb = retryBundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) }
        val retryClaim = assertNotNull(writeGate.outboxClaim(raceEntity, "worker-bl01-retry"))
        assertEquals(retrySubmit.outboxId, retryClaim.outboxId)

        assertFailsWith<IllegalStateException> {
            sbsService.reconcileAndStampWatermark(
                originalManifest = retryBundle.manifest,
                erpPostingLog = retryLog,
                erpTrialBalance = retryTb,
                outboxClaim = retryClaim,
                nowUtc = Instant.parse("2026-11-22T10:00:00Z"),
                afterOutboxFinalizeHook = { throw IllegalStateException("Crash between outboxFinalize and TX1 commit") },
            )
        }
        // Forged retry with different batch_id MUST fail closed with ERR_OUTBOX_LEASE_FENCE_LOST!
        val otherBatchBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-BL01-OTHER",
            entityId = raceEntity,
            businessDate = bizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(
                SbsVoucherInput(
                    sourceEventId = UUID.randomUUID(),
                    postingDate = bizDate,
                    headerMemo = "원재료 다른배치",
                    lines = listOf(
                        SbsVoucherLine(1, "50100", "V-BL01", 700_000L, 0L, "상품매입"),
                        SbsVoucherLine(2, "25100", "V-BL01", 0L, 700_000L, "외상매입금"),
                    ),
                ),
            ),
            masterSnapshot = master,
        )
        sbsService.persistExportBundle(otherBatchBundle)
        val otherV0 = otherBatchBundle.manifest.vouchers.single()
        val otherLog = listOf(
            ErpPostingLogRow("ERP-BL01-O1", otherV0.postingDate, ErpVoucherStatus.POSTED, otherV0.debitKrw, otherV0.creditKrw, otherV0.lineCount, otherV0.taggedMemo20ByteSafe),
        )
        val otherTb = otherBatchBundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) }
        val mismatchErr = assertFailsWith<OnboardingError> {
            sbsService.reconcileAndStampWatermark(
                originalManifest = otherBatchBundle.manifest,
                erpPostingLog = otherLog,
                erpTrialBalance = otherTb,
                outboxClaim = retryClaim,
                nowUtc = Instant.parse("2026-11-22T10:01:00Z"),
            )
        }
        assertEquals("ERR_OUTBOX_LEASE_FENCE_LOST", mismatchErr.code)

        // Legitimate retry with matching batch_id recovers idempotently and commits recon run + watermark!
        val recovered = sbsService.reconcileAndStampWatermark(
            originalManifest = retryBundle.manifest,
            erpPostingLog = retryLog,
            erpTrialBalance = retryTb,
            outboxClaim = retryClaim,
            nowUtc = Instant.parse("2026-11-22T10:00:00Z"),
        )
        assertEquals(SbsReconcileStatus.RECONCILED_CLEAN, recovered.status)
        assertEquals(Instant.parse("2026-11-22T10:00:00Z"), recovered.watermarkStampedUtc)

        // =========================================================================
        // BL-04: All 7 SW00 PIPA §58-2 scrubber/air-lock bypass payloads + leakFingerprintsSealSha256=null tamper!
        // =========================================================================
        val bl04BypassPayloads = listOf(
            "850412 - 1234561",
            "850412  1234561",
            "850412\u00A01234561",
            "850412\n1234561",
            "900101 - 5123456",
            "110 445 566778",
            "110\u2013445\u2013566778",
        )
        val bl04Csv = buildString {
            appendLine("회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요")
            bl04BypassPayloads.forEachIndexed { idx, payload ->
                val vno = "BL04-${idx + 1}"
                appendLine("2026-11-15,$vno,50100,상품매입,V-01,100000,0,\"지급메모 $payload 기준 2026-11-15 1430\"")
                appendLine("2026-11-15,$vno,25100,외상매입금,V-01,0,100000,정산완료")
            }
        }.toByteArray(StandardCharsets.UTF_8)
        val bl04Scrubbed = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("bl04.csv", bl04Csv), localSalt, entityA)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(bl04Scrubbed)
        val bl04Out = String(bl04Scrubbed.scrubbedBytes, StandardCharsets.UTF_8)
        for (p in bl04BypassPayloads) {
            assertFalse(bl04Out.contains(p), "BL-04 bypass '$p' leaked past scrubOffline")
        }
        assertTrue(bl04Out.contains("2026-11-15 1430"), "Benign ISO date+time must not be falsely redacted as bank account")

        // Verify Room-1 air-lock stateless scanner also catches ALL 7 bypasses if smuggled into scrubbedBytes!
        for (p in bl04BypassPayloads) {
            val smuggled = (bl04Out + "\n2026-11-15,SMUG,50100,상품매입,V-01,1000,0,\"$p\"").toByteArray(StandardCharsets.UTF_8)
            val smuggledSha = CanonicalJson.sha256Tagged(smuggled)
            val forged = bl04Scrubbed.certificate.copy(
                scrubbedOutputSha256 = smuggledSha,
                certificateSha256 = Sw00LocalPiiScrubber.computeCertificateSha256(
                    certId = bl04Scrubbed.certificate.certId,
                    entityId = entityA,
                    scanId = bl04Scrubbed.certificate.scanId,
                    inputFormat = Sw00InputFormat.CSV,
                    erpProfile = bl04Scrubbed.certificate.erpProfile,
                    inputSha256 = bl04Scrubbed.certificate.inputSha256,
                    scrubbedOutputSha256 = smuggledSha,
                    redactionCountsByKind = bl04Scrubbed.certificate.redactionCountsByKind,
                    totalRedactions = bl04Scrubbed.certificate.totalRedactions,
                    residualLeakCount = 0,
                    pipaBasis = bl04Scrubbed.certificate.pipaBasis,
                    issuedAtUtc = bl04Scrubbed.certificate.issuedAtUtc,
                    discoveredProfileId = bl04Scrubbed.certificate.discoveredProfileId,
                    leakFingerprintsSealSha256 = bl04Scrubbed.certificate.leakFingerprintsSealSha256,
                ),
            )
            assertEquals(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                assertFailsWith<OnboardingError>("BL-04 air-lock must reject smuggled '$p'") {
                    Sw00LocalPiiScrubber.assertAirLockZeroPii(
                        Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
                            bl04Scrubbed.copy(scrubbedBytes = smuggled, certificate = forged),
                        ),
                        verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                    )
                }.code,
            )
        }

        // BL-04 seal bypass: setting leakFingerprintsSealSha256 = null MUST fail closed both with original AND recomputed certSha!
        val nullSealOriginalSha = bl04Scrubbed.certificate.copy(leakFingerprintsSealSha256 = null)
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(bl04Scrubbed.copy(certificate = nullSealOriginalSha))
            }.code,
        )
        val nullSealRecomputedSha = nullSealOriginalSha.copy(
            certificateSha256 = Sw00LocalPiiScrubber.computeCertificateSha256(
                certId = bl04Scrubbed.certificate.certId,
                entityId = entityA,
                scanId = bl04Scrubbed.certificate.scanId,
                inputFormat = Sw00InputFormat.CSV,
                erpProfile = bl04Scrubbed.certificate.erpProfile,
                inputSha256 = bl04Scrubbed.certificate.inputSha256,
                scrubbedOutputSha256 = bl04Scrubbed.certificate.scrubbedOutputSha256,
                redactionCountsByKind = bl04Scrubbed.certificate.redactionCountsByKind,
                totalRedactions = bl04Scrubbed.certificate.totalRedactions,
                residualLeakCount = 0,
                pipaBasis = bl04Scrubbed.certificate.pipaBasis,
                issuedAtUtc = bl04Scrubbed.certificate.issuedAtUtc,
                discoveredProfileId = bl04Scrubbed.certificate.discoveredProfileId,
                leakFingerprintsSealSha256 = null,
            ),
        )
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(bl04Scrubbed.copy(certificate = nullSealRecomputedSha))
            }.code,
        )

        // =========================================================================
        // BL-05: All 5 EX-H04 machine write-control adversarial bypass payloads rejected with 0 PG18 rows!
        // =========================================================================
        val plantService = PlantIngestService(writerPool, writeGate = writeGate)
        val bl05Entity = EntityId("ENT_BL05_EXH04")
        val validPlantCsv = "work_order_no,occurred_on,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\nWO-1,2026-11-10,SKU-1,L1,MATERIAL_ISSUE,10,1000\n"
            .toByteArray(StandardCharsets.UTF_8)
        val bl05Cases = listOf(
            PlantIngestRequest(
                bl05Entity, "BL05-1", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://plc/read",
                """{"messageType":"WriteSingleRegister","messages":[{"payload":{"work_order_no":"WO-1","occurred_on":"2026-11-10","item_id":"SKU-1","lot_id":"L1","qty_minor":10,"material_cost_krw":1000}}]}""".toByteArray(),
            ),
            PlantIngestRequest(
                bl05Entity, "BL05-2", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/kr_ctrl.csv",
                "work_order_no,occurred_on,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\n설비제어-긴급정지-PLC쓰기명령,2026-11-10,SKU-1,밸브개방,MATERIAL_ISSUE,10,1000\n".toByteArray(),
            ),
            PlantIngestRequest(
                bl05Entity, "BL05-3", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/fw_ctrl.csv",
                "work_order_no,occurred_on,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\nＷＲＩＴＥ-ＰＬＣ＿ＷＲＩＴＥ,2026-11-10,SKU-1,L1,MATERIAL_ISSUE,10,1000\n".toByteArray(),
            ),
            PlantIngestRequest(
                bl05Entity, "BL05-4", PlantInputFormat.REST_JSON, "GET", "https://mes.plant.local/api/v1/plc/write",
                """{"records":[{"work_order_no":"WO-1","occurred_on":"2026-11-10","item_id":"SKU-1","lot_id":"L1","qty_minor":10,"material_cost_krw":1000}]}""".toByteArray(),
            ),
            PlantIngestRequest(
                bl05Entity, "BL05-5", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/meta.csv",
                validPlantCsv,
                requestMetadata = mapOf("command" to "start_line_1", "mode" to "WRITE NOW"),
            ),
        )
        for (req in bl05Cases) {
            assertEquals(
                "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                assertFailsWith<OnboardingError>("BL-05 must block ${req.batchId}") {
                    plantService.ingestReadOnlyBatch(req)
                }.code,
            )
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, bl05Entity.value)
            for (tbl in listOf("onboarding.plant_ingest_batch", "onboarding.plant_cogs_lot_staging")) {
                conn.prepareStatement("SELECT COUNT(*) FROM $tbl WHERE entity_id = ?").use { ps ->
                    ps.setString(1, bl05Entity.value)
                    ps.executeQuery().use { rs ->
                        rs.next()
                        assertEquals(0, rs.getInt(1), "BL-05 refused payloads must stage 0 rows into $tbl")
                    }
                }
            }
            conn.commit()
        }

        // =========================================================================
        // MJ-02: BT-17 drifting mapper is quarantined and NEVER frozen into onboarding.bt17_discovered_mapper!
        // =========================================================================
        val mj02Entity = EntityId("ENT_MJ02_BT17_DRIFT")
        val driftCsv = """
            전표날짜,전표아이디,계정번호,계정라벨,거래처아이디,차변원화,대변원화,비고
            2026-11-18,DRIFT-1,50100,상품매입,V-01,1000000,0,불일치 테스트
            2026-11-18,DRIFT-1,25100,외상매입금,V-01,0,900000,차대 10만원 불일치
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val driftScrubbed = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("drift_unseen.csv", driftCsv), localSalt, mj02Entity)
        val bt17Service = Bt17UnseenSchemaService(writerPool)
        val driftProvider = object : UnseenSchemaDiscoveryProvider {
            override val providerId: String = "mj02-drift-provider"
            override fun discoverSchema(probe: Bt17SchemaProbe): Bt17SchemaDiscoveryProposal =
                Bt17SchemaDiscoveryProposal(
                    providerId = providerId,
                    discoveredProfileId = ErpProfileId("BT17_MJ02_DRIFT_V1"),
                    canonicalToColumnIndex = mapOf(
                        "date" to 0,
                        "voucher_no" to 1,
                        "account_code" to 2,
                        "account_name" to 3,
                        "counterparty" to 4,
                        "debit" to 5,
                        "credit" to 6,
                        "memo" to 7,
                    ),
                )
        }
        assertEquals(
            "ERR_BT17_TIEOUT_BREAK_QUARANTINED",
            assertFailsWith<OnboardingError> {
                bt17Service.discoverFreezeAndMap(mj02Entity, driftScrubbed, driftProvider)
            }.code,
        )
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, mj02Entity.value)
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.bt17_discovered_mapper WHERE entity_id = ?").use { ps ->
                ps.setString(1, mj02Entity.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "MJ-02: Failed tie-out must persist 0 rows in onboarding.bt17_discovered_mapper")
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.bt17_quarantine_log WHERE entity_id = ? AND reason_code = 'ERR_BT17_TIEOUT_BREAK_QUARANTINED'").use { ps ->
                ps.setString(1, mj02Entity.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(1, rs.getInt(1), "MJ-02: Failed tie-out must persist quarantine record")
                }
            }
            conn.commit()
        }

        // =========================================================================
        // MN-03: Far-future watermark timestamp (2099-01-01) is clamped to PG clock_timestamp()!
        // =========================================================================
        val mn03Entity = EntityId("ENT_MN03_CLOCK_CLAMP")
        val farFuture = Instant.parse("2099-01-01T00:00:00Z")
        val upperBound = Instant.now().plusSeconds(60)
        val clamped1 = OnboardingDatabaseBootstrap.upsertMirrorSyncWatermarkUtc(
            writeGate = writeGate,
            entityId = mn03Entity.value,
            subledgerDomain = OnboardingSbsIngestModule.SUBLEDGER_SBS_ERP_GL,
            syncedThroughUtc = farFuture,
        )
        assertTrue(!clamped1.isAfter(upperBound), "MN-03: Future watermark must clamp to PG clock_timestamp(), got $clamped1")
        assertTrue(clamped1.isBefore(farFuture))

        // Monotonic non-regression still holds after clamping!
        val earlier = Instant.parse("2026-01-01T00:00:00Z")
        val kept = OnboardingDatabaseBootstrap.upsertMirrorSyncWatermarkUtc(
            writeGate = writeGate,
            entityId = mn03Entity.value,
            subledgerDomain = OnboardingSbsIngestModule.SUBLEDGER_SBS_ERP_GL,
            syncedThroughUtc = earlier,
        )
        assertEquals(clamped1, kept, "MN-03: Monotonic non-regression must still preserve watermark")

        seedOpenPeriod(mn03Entity, "2026-11")
        val plantRes = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(mn03Entity, "MN03-PLT-1", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/mn03.csv", validPlantCsv, ingestedAtUtc = farFuture),
        )
        assertTrue(!plantRes.watermarkStampedUtc.isAfter(Instant.now().plusSeconds(60)), "MN-03: Plant ingest must clamp future watermark")
    }

    @Test
    fun test10Round2BlindAuditBlocker2Blocker3Blocker5Minor1Minor2AdversarialRegressions() {
        val localSalt = "r2-local-salt-2026"
        val r2Entity = EntityId("ENT_R2_ADV_01")
        val at = "\u0040"
        val zwsp = "\u200B"

        // =========================================================================
        // BLOCKER-2 (All 18 SW00 zero-PII bypass payloads) + MINOR-2 ("연락처")
        // =========================================================================
        val zwRrn = "880101-${zwsp}1234567"
        val zwFrn = "900505-${zwsp}5123456"
        val zwBank = "110-${zwsp}123-456789"
        val zwBiz = "123-${zwsp}05-67890"
        val zwPhone = "010-${zwsp}1234-5678"
        val zwName = "김${zwsp}철수"
        val zwEmail = "hong${zwsp}${at}${zwsp}company.co.kr"
        val enDashBiz = "123\u201305\u201367890"
        val spaceBiz = "123 05 67890"
        val tabBiz = "123\t05\t67890"
        val nbspBiz = "123\u00A005\u00A067890"
        val nlBiz = "123\n05\n67890"
        val enDashPhone = "011\u2013234\u20135678"
        val nbspPhone = "011\u00A0234\u00A05678"
        val nlPhone = "011\n234\n5678"
        val dotPhone = "010.1234.5678"
        val tabName = "김\t철수"
        val nlName = "김\n철수"
        val fwEmail = "\uFF48\uFF4F\uFF4E\uFF47\uFF20\uFF43\uFF4F\uFF4D\uFF50\uFF41\uFF4E\uFF59\uFF0E\uFF43\uFF4F\uFF0E\uFF4B\uFF52"

        val all18BypassPayloads = listOf(
            zwRrn, zwFrn, zwBank, zwBiz, zwPhone, zwName, zwEmail,
            enDashBiz, spaceBiz, tabBiz, nbspBiz, nlBiz,
            enDashPhone, nbspPhone, nlPhone, dotPhone,
            tabName, nlName, fwEmail,
        )

        val bypassCsv = buildString {
            appendLine("회계일자,전표번호,계정코드,거래처코드,차변금액,대변금액,적요")
            all18BypassPayloads.forEachIndexed { idx, payload ->
                val vNo = "R2-PII-${idx + 1}"
                val quoted = "\"" + payload.replace("\"", "\"\"") + "\""
                appendLine("2026-11-15,$vNo,50100,V100,100000,0,$quoted")
                appendLine("2026-11-15,$vNo,25100,V100,0,100000,상대계정")
            }
            // MINOR-2: "연락처 011–234–5678" and "연락망 담당부 확인" must preserve nouns while redacting phone!
            appendLine("2026-11-15,R2-MN2-1,50100,V100,50000,0,\"연락처 $enDashPhone 연락망 담당부 확인\"")
            appendLine("2026-11-15,R2-MN2-1,25100,V100,0,50000,상대계정")
        }.toByteArray(StandardCharsets.UTF_8)

        val r2Scrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("r2_18_bypasses.csv", bypassCsv),
            localSalt = localSalt,
            entityId = r2Entity,
        )
        Sw00LocalPiiScrubber.assertAirLockZeroPii(r2Scrubbed)
        val r2Out = String(r2Scrubbed.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(r2Out.contains(zwsp), "BLOCKER-2: Zero-width space must be stripped from scrubbed output")
        for (raw in all18BypassPayloads) {
            assertFalse(r2Out.contains(raw), "BLOCKER-2: Raw bypass payload '$raw' leaked in scrubbedBytes")
        }
        for (fragment in listOf("880101", "900505", "1234567", "5123456", "456789", "67890", "5678", "김철수", "company.co.kr")) {
            assertFalse(r2Out.contains(fragment), "BLOCKER-2: Unredacted PII fragment '$fragment' leaked in scrubbedBytes")
        }
        // MINOR-2: Protected accounting/contact nouns must survive verbatim.
        assertTrue(r2Out.contains("연락처"), "MINOR-2: '연락처' must NOT be false-positively redacted")
        assertTrue(r2Out.contains("연락망"), "MINOR-2: '연락망' must NOT be false-positively redacted")
        assertTrue(r2Out.contains("담당부"), "MINOR-2: '담당부' must NOT be false-positively redacted")
        assertTrue(r2Out.contains("TOK_PHONE_"), "MINOR-2: Phone after '연락처' must still be redacted")

        // Prove assertAirLockZeroPii independently blocks EVERY SINGLE ONE of the 18+ raw payloads if injected into scrubbedBytes!
        val cleanBaseCsv = """
            회계일자,전표번호,계정코드,거래처코드,차변금액,대변금액,적요
            2026-11-15,CLEAN-1,50100,V100,100000,0,정상 전표
            2026-11-15,CLEAN-1,25100,V100,0,100000,정상 상대
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val cleanScrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("clean_base.csv", cleanBaseCsv),
            localSalt = localSalt,
            entityId = r2Entity,
        )
        assertEquals(0, cleanScrubbed.certificate.totalRedactions)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(cleanScrubbed)

        for (raw in all18BypassPayloads) {
            val injectedBytes = (String(cleanScrubbed.scrubbedBytes, StandardCharsets.UTF_8) +
                "\n2026-11-15,INJ-1,50100,V100,10000,0,\"${raw.replace("\"", "\"\"")}\"").toByteArray(StandardCharsets.UTF_8)
            val injSha = CanonicalJson.sha256Tagged(injectedBytes)
            val forgedSha = Sw00LocalPiiScrubber.computeCertificateSha256(
                certId = cleanScrubbed.certificate.certId,
                entityId = r2Entity,
                scanId = cleanScrubbed.certificate.scanId,
                inputFormat = Sw00InputFormat.CSV,
                erpProfile = cleanScrubbed.certificate.erpProfile,
                inputSha256 = cleanScrubbed.certificate.inputSha256,
                scrubbedOutputSha256 = injSha,
                redactionCountsByKind = emptyMap(),
                totalRedactions = 0,
                residualLeakCount = 0,
                pipaBasis = cleanScrubbed.certificate.pipaBasis,
                issuedAtUtc = cleanScrubbed.certificate.issuedAtUtc,
                discoveredProfileId = cleanScrubbed.certificate.discoveredProfileId,
                leakFingerprintsSealSha256 = cleanScrubbed.certificate.leakFingerprintsSealSha256,
            )
            val err = assertFailsWith<OnboardingError>("BLOCKER-2 air-lock must reject injected payload '$raw'") {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
                        cleanScrubbed.copy(
                            scrubbedBytes = injectedBytes,
                            certificate = cleanScrubbed.certificate.copy(
                                scrubbedOutputSha256 = injSha,
                                certificateSha256 = forgedSha,
                            ),
                        ),
                    ),
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }
            assertEquals("ERR_SW00_UNREDACTED_PII_LEAK", err.code, "Air-lock mismatch for injected payload '$raw'")
        }

        // =========================================================================
        // MINOR-1: Zero-redaction certificate with null leakFingerprintsSealSha256 or null key MUST fail closed!
        // =========================================================================
        val zeroRedactionNullSealSha = Sw00LocalPiiScrubber.computeCertificateSha256(
            certId = cleanScrubbed.certificate.certId,
            entityId = r2Entity,
            scanId = cleanScrubbed.certificate.scanId,
            inputFormat = Sw00InputFormat.CSV,
            erpProfile = cleanScrubbed.certificate.erpProfile,
            inputSha256 = cleanScrubbed.certificate.inputSha256,
            scrubbedOutputSha256 = cleanScrubbed.certificate.scrubbedOutputSha256,
            redactionCountsByKind = emptyMap(),
            totalRedactions = 0,
            residualLeakCount = 0,
            pipaBasis = cleanScrubbed.certificate.pipaBasis,
            issuedAtUtc = cleanScrubbed.certificate.issuedAtUtc,
            discoveredProfileId = cleanScrubbed.certificate.discoveredProfileId,
            leakFingerprintsSealSha256 = null,
        )
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    cleanScrubbed.copy(
                        certificate = cleanScrubbed.certificate.copy(
                            leakFingerprintsSealSha256 = null,
                            certificateSha256 = zeroRedactionNullSealSha,
                        ),
                    ),
                )
            }.code,
        )
        // CG4-OB-B04: Stripping verifierAuthMacSha256 OR smuggling an exported plaintext leakFingerprintKey both fail closed!
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    cleanScrubbed.copy(
                        certificate = cleanScrubbed.certificate.copy(
                            verifierAuthMacSha256 = null,
                        ),
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    cleanScrubbed.copy(
                        certificate = cleanScrubbed.certificate.copy(
                            leakFingerprintKey = "exported-plaintext-key-forbidden",
                        ),
                    ),
                )
            }.code,
        )

        // =========================================================================
        // BLOCKER-3: All 12 obfuscated IN07B EX-H04 write-control payloads blocked with 0 PG rows!
        // =========================================================================
        val plantService = PlantIngestService(writerPool, writeGate = writeGate)
        val bl03Entity = EntityId("ENT_R2_BL03_PLANT")
        val validJsonBytes = """
            {"records":[{"plant_code":"P1","work_order_no":"WO-1","lot_code":"LOT-1","item_code":"ITEM-1","posting_date":"2026-11-15","unit_cost_krw":1000,"qty_produced":1,"total_cost_krw":1000,"scrap_qty":0}]}
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val obfuscated12Requests = listOf(
            // 1. Full-width JSON verb POST
            PlantIngestRequest(bl03Entity, "BL3-01", PlantInputFormat.REST_JSON, "GET", "https://mes.local/ro/lots", """{"method":"\uFF30\uFF2F\uFF33\uFF34","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 2. Full-width JSON verb PUT
            PlantIngestRequest(bl03Entity, "BL3-02", PlantInputFormat.REST_JSON, "GET", "https://mes.local/ro/lots", """{"action":"\uFF30\uFF35\uFF34","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 3. Zero-width space in WriteSingleRegister
            PlantIngestRequest(bl03Entity, "BL3-03", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes.local/ro", """{"op":"W${zwsp}riteSingleRegister","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 4. JSON unicode escape \u200b in WriteSingleRegister
            PlantIngestRequest(bl03Entity, "BL3-04", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes.local/ro", """{"op":"W\u200briteSingleRegister","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 5. Zero-width space in CallMethod
            PlantIngestRequest(bl03Entity, "BL3-05", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes.local/ro", """{"op":"Call${zwsp}Method","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 6. Zero-width space in 설비제어
            PlantIngestRequest(bl03Entity, "BL3-06", PlantInputFormat.REST_JSON, "GET", "https://mes.local/ro/lots", """{"note":"설비${zwsp}제어","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 7. Zero-width space in 긴급정지
            PlantIngestRequest(bl03Entity, "BL3-07", PlantInputFormat.REST_JSON, "GET", "https://mes.local/ro/lots", """{"note":"긴급${zwsp}정지","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 8. Zero-width space in sourceUri
            PlantIngestRequest(bl03Entity, "BL3-08", PlantInputFormat.REST_JSON, "GET", "https://mes.local/W${zwsp}riteSingleRegister", validJsonBytes),
            // 9. Zero-width space in requestMetadata verb
            PlantIngestRequest(bl03Entity, "BL3-09", PlantInputFormat.REST_JSON, "GET", "https://mes.local/ro/lots", validJsonBytes, requestMetadata = mapOf("op" to "P${zwsp}OST")),
            // 10. Combining mark in writeSingleRegister
            PlantIngestRequest(bl03Entity, "BL3-10", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes.local/ro", """{"op":"w\u0301riteSingleRegister","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 11. En-dash separator in 설비–제어
            PlantIngestRequest(bl03Entity, "BL3-11", PlantInputFormat.REST_JSON, "GET", "https://mes.local/ro/lots", """{"note":"설비\u2013제어","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 12. Dot separator in Call.Method
            PlantIngestRequest(bl03Entity, "BL3-12", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes.local/ro", """{"op":"Call.Method","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
        )
        for (req in obfuscated12Requests) {
            val err = assertFailsWith<OnboardingError>("BLOCKER-3 must block ${req.batchId}") {
                plantService.ingestReadOnlyBatch(req)
            }
            assertEquals("ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN", err.code, "Wrong code for ${req.batchId}")
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, bl03Entity.value)
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.plant_ingest_batch WHERE entity_id = ?").use { ps ->
                ps.setString(1, bl03Entity.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "BLOCKER-3: Zero rows may stage for blocked EX-H04 requests")
                }
            }
            conn.commit()
        }

        // =========================================================================
        // BLOCKER-5: SBS reconcileAndStampWatermark enforces persisted onboarding.sbs_export_batch.outbox_id!
        // =========================================================================
        val sbsService = SbsErpTransferService(writerPool, writeGate)
        val bl05Entity = EntityId("ENT_R2_BL05_SBS")
        val bl05BizDate = LocalDate.of(2026, 11, 22)
        val bl05Master = SbsMasterSnapshot(
            entityId = bl05Entity,
            erpProfile = SbsErpProfile.DOUZONE,
            capturedAtUtc = Instant.parse("2026-11-22T00:00:00Z"),
            accountCodes = setOf("50100", "25100"),
            partnerCodes = setOf("V100"),
        )
        val sbsVouchersA = listOf(
            SbsVoucherInput(
                sourceEventId = UUID.randomUUID(),
                postingDate = bl05BizDate,
                headerMemo = "원재료 입고 A",
                lines = listOf(
                    SbsVoucherLine(1, "50100", "V100", 700_000L, 0L, "상품매입"),
                    SbsVoucherLine(2, "25100", "V100", 0L, 700_000L, "외상매입금"),
                ),
            ),
        )
        val sbsVouchersC = listOf(
            SbsVoucherInput(
                sourceEventId = UUID.randomUUID(),
                postingDate = bl05BizDate,
                headerMemo = "원재료 입고 C",
                lines = listOf(
                    SbsVoucherLine(1, "50100", "V100", 700_000L, 0L, "상품매입"),
                    SbsVoucherLine(2, "25100", "V100", 0L, 700_000L, "외상매입금"),
                ),
            ),
        )
        // Seed entity + open period via WriteGate submit for o1 (Batch A), o2 (Batch B), o3 (Batch C).
        seedTenant(bl05Entity)
        val bundleA = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-BL05-A",
            entityId = bl05Entity,
            businessDate = bl05BizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = sbsVouchersA,
            masterSnapshot = bl05Master,
        )
        val bundleC = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-BL05-C",
            entityId = bl05Entity,
            businessDate = bl05BizDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = sbsVouchersC,
            masterSnapshot = bl05Master,
        )
        val o1Id = assertNotNull(
            writeGate.submit(
                SubmitBundle(
                    entityId = bl05Entity,
                    actor = cfoActor,
                    packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                    moduleId = "SBS_TRANSFER",
                    recordType = "sbs.daily_batch_bl05_a",
                    occurredOn = bl05BizDate,
                    attributedPeriod = PeriodId("2026-11"),
                    compartmentId = "FINANCE",
                    payload = mapOf(
                        "batch_id" to "SBS-BL05-A",
                        "manifest_sha256" to bundleA.manifest.manifestSha256.removePrefix("sha256:"),
                    ),
                    queueOutboxExportKey = "SBS-BL05-A-OUTBOX",
                    queueOutboxChannel = "SBS_ERP_FILE",
                ),
            ).outboxId,
        )
        val o2Id = assertNotNull(
            writeGate.submit(
                SubmitBundle(
                    entityId = bl05Entity,
                    actor = cfoActor,
                    packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                    moduleId = "SBS_TRANSFER",
                    recordType = "sbs.daily_batch_bl05_b",
                    occurredOn = bl05BizDate,
                    attributedPeriod = PeriodId("2026-11"),
                    compartmentId = "FINANCE",
                    payload = mapOf("batch_id" to "SBS-BL05-B"),
                    queueOutboxExportKey = "SBS-BL05-B-OUTBOX",
                    queueOutboxChannel = "SBS_ERP_FILE",
                ),
            ).outboxId,
        )
        val o3Id = assertNotNull(
            writeGate.submit(
                SubmitBundle(
                    entityId = bl05Entity,
                    actor = cfoActor,
                    packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                    moduleId = "SBS_TRANSFER",
                    recordType = "sbs.daily_batch_bl05_c",
                    occurredOn = bl05BizDate,
                    attributedPeriod = PeriodId("2026-11"),
                    compartmentId = "FINANCE",
                    payload = mapOf(
                        "batch_id" to "SBS-BL05-C",
                        "manifest_sha256" to bundleC.manifest.manifestSha256.removePrefix("sha256:"),
                    ),
                    queueOutboxExportKey = "SBS-BL05-C-OUTBOX",
                    queueOutboxChannel = "SBS_ERP_FILE",
                ),
            ).outboxId,
        )
        sbsService.persistExportBundle(bundleA, outboxId = o1Id)
        sbsService.persistExportBundle(bundleC, outboxId = o3Id)

        // Claim all 3 outboxes, then freeze o1 via HOLD_UNWIND while keeping o2 and o3 active (DISPATCHING).
        val claims = (1..3).map { assertNotNull(writeGate.outboxClaim(bl05Entity, "worker-bl05-$it")) }.associateBy { it.outboxId }
        val claimO2 = claims.getValue(o2Id)
        assertTrue(writeGate.outboxHoldUnwind(o1Id))

        val vA = bundleA.manifest.vouchers.single()
        val logA = listOf(ErpPostingLogRow("ERP-BL05-A", vA.postingDate, ErpVoucherStatus.POSTED, vA.debitKrw, vA.creditKrw, vA.lineCount, vA.taggedMemo20ByteSafe))
        val tbA = bundleA.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) }

        // Exploit 5a: outboxClaim = null on HOLD_UNWIND-bound Batch A MUST fail closed!
        val errNullOnHold = assertFailsWith<OnboardingError> {
            sbsService.reconcileAndStampWatermark(bundleA.manifest, logA, erpTrialBalance = tbA, outboxClaim = null)
        }
        assertEquals("ERR_OUTBOX_HOLD_UNWIND_FROZEN", errNullOnHold.code)

        // Exploit 5b: Swapping active outbox o2 onto HOLD_UNWIND-bound Batch A MUST fail closed and leave o2 untouched!
        val errSwapOnHold = assertFailsWith<OnboardingError> {
            sbsService.reconcileAndStampWatermark(bundleA.manifest, logA, erpTrialBalance = tbA, outboxClaim = claimO2)
        }
        assertEquals("ERR_OUTBOX_HOLD_UNWIND_FROZEN", errSwapOnHold.code)

        // Exploit 5c: Active-bound Batch C with outboxClaim = null OR swapped claimO2 MUST fail with ERR_OUTBOX_LEASE_FENCE_LOST!
        val vC = bundleC.manifest.vouchers.single()
        val logC = listOf(ErpPostingLogRow("ERP-BL05-C", vC.postingDate, ErpVoucherStatus.POSTED, vC.debitKrw, vC.creditKrw, vC.lineCount, vC.taggedMemo20ByteSafe))
        val tbC = bundleC.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) }
        assertEquals(
            "ERR_OUTBOX_LEASE_FENCE_LOST",
            assertFailsWith<OnboardingError> {
                sbsService.reconcileAndStampWatermark(bundleC.manifest, logC, erpTrialBalance = tbC, outboxClaim = null)
            }.code,
        )
        assertEquals(
            "ERR_OUTBOX_LEASE_FENCE_LOST",
            assertFailsWith<OnboardingError> {
                sbsService.reconcileAndStampWatermark(bundleC.manifest, logC, erpTrialBalance = tbC, outboxClaim = claimO2)
            }.code,
        )

        // Verify 0 recon rows, 0 watermark rows, and o2/o3 remain DISPATCHING!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, bl05Entity.value)
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.sbs_reconciliation_run WHERE entity_id = ?").use { ps ->
                ps.setString(1, bl05Entity.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "BLOCKER-5: Zero reconciliation rows may commit on bound-outbox bypass attempts")
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM public.mirror_sync_watermark WHERE entity_id = ?").use { ps ->
                ps.setString(1, bl05Entity.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "BLOCKER-5: Mirror watermark must remain untouched")
                }
            }
            for (oid in listOf(o2Id, o3Id)) {
                conn.prepareStatement("SELECT status FROM public.outbound_dispatch_outbox WHERE outbox_id = ?").use { ps ->
                    ps.setObject(1, oid)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next())
                        assertEquals("DISPATCHING", rs.getString("status"), "BLOCKER-5: Unrelated outbox $oid must remain DISPATCHING")
                    }
                }
            }
            conn.commit()
        }
    }

    @Test
    fun test11Round3BlindAuditBlocker1PlantPercentFillerPunctAndBlocker2Sw00UnicodePii() {
        val localSalt = "r3-local-salt-2026"
        val at = "\u0040"
        val hf = "\u3164" // Hangul Filler

        // =========================================================================
        // BLOCKER-1 (R3): All 10 Plant EX-H04 percent-encoding / Hangul-filler / punctuation vectors
        // + positive verification that normal bare '%' ("99.5%") ingests cleanly!
        // =========================================================================
        val plantService = PlantIngestService(writerPool, writeGate = writeGate)
        val r3PlantEntity = EntityId("ENT_R3_BL01_PLANT")
        val validJsonBytes = """
            {"records":[{"plant_code":"P1","work_order_no":"WO-R3","lot_code":"LOT-R3","item_code":"ITEM-R3","posting_date":"2026-11-15","unit_cost_krw":1000,"qty_produced":1,"total_cost_krw":1000,"scrap_qty":0}]}
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val blocked9WriteControl = listOf(
            // 1. Percent-encoded sourceUri writeSingleRegister
            PlantIngestRequest(r3PlantEntity, "R3-B1-01", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/api/v1/%77riteSingleRegister", validJsonBytes),
            // 2. Percent-encoded sourceUri bare write
            PlantIngestRequest(r3PlantEntity, "R3-B1-02", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/api/%77rite", validJsonBytes),
            // 3. Percent-encoded sourceUri setpoint
            PlantIngestRequest(r3PlantEntity, "R3-B1-03", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/api/%73etpoint", validJsonBytes),
            // 4. Percent-encoded requestMetadata value
            PlantIngestRequest(r3PlantEntity, "R3-B1-04", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/ro/lots", validJsonBytes, requestMetadata = mapOf("target" to "/api/%77riteSingleRegister")),
            // 5. Hangul filler \u3164 in requestMetadata verb
            PlantIngestRequest(r3PlantEntity, "R3-B1-05", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/ro/lots", validJsonBytes, requestMetadata = mapOf("op" to "P${hf}OST")),
            // 6. Hangul filler \u3164 in JSON writeSingleRegister
            PlantIngestRequest(r3PlantEntity, "R3-B1-06", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes.internal/ro", """{"op":"w${hf}riteSingleRegister","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 7. Hangul filler \u3164 in Korean 설비제어
            PlantIngestRequest(r3PlantEntity, "R3-B1-07", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/ro/lots", """{"note":"설비${hf}제어","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 8. Semicolon separator set;point
            PlantIngestRequest(r3PlantEntity, "R3-B1-08", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/ro/lots", """{"note":"set;point","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
            // 9. Pipe separator call|method
            PlantIngestRequest(r3PlantEntity, "R3-B1-09", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://mes.internal/ro", """{"note":"call|method","records":[]}""".toByteArray(StandardCharsets.UTF_8)),
        )
        for (req in blocked9WriteControl) {
            val err = assertFailsWith<OnboardingError>("R3 BLOCKER-1 must block ${req.batchId}") {
                plantService.ingestReadOnlyBatch(req)
            }
            assertEquals("ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN", err.code, "Wrong error code for ${req.batchId}")
        }

        // 10. Percent-encoded path traversal %2e%2e in sourceUri -> ERR_PLANT_UNSAFE_SOURCE_URI!
        val traversalErr = assertFailsWith<OnboardingError>("R3 BLOCKER-1 must block %2e%2e path traversal") {
            plantService.ingestReadOnlyBatch(
                PlantIngestRequest(r3PlantEntity, "R3-B1-10", PlantInputFormat.REST_JSON, "GET", "https://mes.internal/api/%2e%2e/secret", validJsonBytes),
            )
        }
        assertEquals("ERR_PLANT_UNSAFE_SOURCE_URI", traversalErr.code)

        // Verify ZERO rows staged for all 10 blocked vectors!
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, r3PlantEntity.value)
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.plant_ingest_batch WHERE entity_id = ?").use { ps ->
                ps.setString(1, r3PlantEntity.value)
                ps.executeQuery().use { rs ->
                    rs.next()
                    assertEquals(0, rs.getInt(1), "R3 BLOCKER-1: Zero rows may stage for blocked EX-H04/traversal vectors")
                }
            }
            conn.commit()
        }

        // Positive control: normal bare '%' yield string ("99.5%") in read-only plant CSV MUST ingest cleanly!
        seedOpenPeriod(r3PlantEntity, "2026-11")
        val normalPercentCsv = """
            work_order_no,plant_code,line_code,occurred_on,item_id,lot_id,movement_kind,qty_minor,material_cost_krw,memo
            WO-PCT-1,P1,L1,2026-11-15,SKU-PCT,LOT-PCT-1,MATERIAL_ISSUE,10,50000,"수율 99.5% 정상 입고"
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val okPercentRes = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(r3PlantEntity, "R3-B1-OK-PCT", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/yield_99.5%.csv", normalPercentCsv),
        )
        assertEquals(PlantIngestStatus.STAGED, okPercentRes.status)
        assertEquals(1, okPercentRes.rows.size)

        // =========================================================================
        // BLOCKER-2 (R3): All 12 SW00 Unicode minus/horizontal-bar/paren-phone/thin-space/CGJ/VS15 PII bypasses!
        // =========================================================================
        val r3PiiEntity = EntityId("ENT_R3_BL02_SW00")
        val all12UnicodePayloads = listOf(
            "주민 880101\u22121234567",
            "전화 010\u22121234\u22125678",
            "사업자 123\u221245\u221267890",
            "주민 880101\u20151234567",
            "전화 (010) 1234-5678",
            "전화 010\u20091234\u20095678",
            "주민 880101\u20091234567",
            "주민 8801\u034F01-1234567",
            "전화 010\u034F-1234-5678",
            "메일 kim\u034F${at}company.co.kr",
            "담당자 김\u034F민수",
            "주민 8801\uFE0E01-1234567",
        )
        val r3PiiCsv = buildString {
            appendLine("회계일자,전표번호,계정코드,거래처코드,차변금액,대변금액,적요")
            all12UnicodePayloads.forEachIndexed { idx, payload ->
                val vNo = "R3-PII-${idx + 1}"
                appendLine("2026-11-15,$vNo,50100,V100,100000,0,\"$payload\"")
                appendLine("2026-11-15,$vNo,25100,V100,0,100000,상대계정")
            }
        }.toByteArray(StandardCharsets.UTF_8)

        val r3Scrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("r3_12_unicode_bypasses.csv", r3PiiCsv),
            localSalt = localSalt,
            entityId = r3PiiEntity,
        )
        Sw00LocalPiiScrubber.assertAirLockZeroPii(r3Scrubbed)
        val r3Out = String(r3Scrubbed.scrubbedBytes, StandardCharsets.UTF_8)
        for (raw in all12UnicodePayloads) {
            assertFalse(r3Out.contains(raw), "R3 BLOCKER-2: Raw payload '$raw' leaked into scrubbedBytes")
        }
        for (frag in listOf("880101", "1234567", "5678", "67890", "company.co.kr", "김민수", "\u034F", "\uFE0E")) {
            assertFalse(r3Out.contains(frag), "R3 BLOCKER-2: PII fragment '$frag' leaked into scrubbedBytes")
        }

        // Independently verify assertAirLockZeroPii rejects EVERY SINGLE ONE of the 12 raw payloads if injected into scrubbed output!
        val cleanCsv = """
            회계일자,전표번호,계정코드,거래처코드,차변금액,대변금액,적요
            2026-11-15,R3-CLEAN-1,50100,V100,100000,0,정상 전표
            2026-11-15,R3-CLEAN-1,25100,V100,0,100000,정상 상대
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val cleanArt = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("r3_clean.csv", cleanCsv),
            localSalt = localSalt,
            entityId = r3PiiEntity,
        )
        Sw00LocalPiiScrubber.assertAirLockZeroPii(cleanArt)
        for (raw in all12UnicodePayloads) {
            val injectedBytes = (String(cleanArt.scrubbedBytes, StandardCharsets.UTF_8) +
                "\n2026-11-15,R3-INJ,50100,V100,10000,0,\"$raw\"").toByteArray(StandardCharsets.UTF_8)
            val injSha = CanonicalJson.sha256Tagged(injectedBytes)
            val forgedSha = Sw00LocalPiiScrubber.computeCertificateSha256(
                certId = cleanArt.certificate.certId,
                entityId = r3PiiEntity,
                scanId = cleanArt.certificate.scanId,
                inputFormat = Sw00InputFormat.CSV,
                erpProfile = cleanArt.certificate.erpProfile,
                inputSha256 = cleanArt.certificate.inputSha256,
                scrubbedOutputSha256 = injSha,
                redactionCountsByKind = emptyMap(),
                totalRedactions = 0,
                residualLeakCount = 0,
                pipaBasis = cleanArt.certificate.pipaBasis,
                issuedAtUtc = cleanArt.certificate.issuedAtUtc,
                discoveredProfileId = cleanArt.certificate.discoveredProfileId,
                leakFingerprintsSealSha256 = cleanArt.certificate.leakFingerprintsSealSha256,
            )
            val err = assertFailsWith<OnboardingError>("R3 BLOCKER-2 air-lock must reject injected payload '$raw'") {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
                        cleanArt.copy(
                            scrubbedBytes = injectedBytes,
                            certificate = cleanArt.certificate.copy(
                                scrubbedOutputSha256 = injSha,
                                certificateSha256 = forgedSha,
                            ),
                        ),
                    ),
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }
            assertEquals("ERR_SW00_UNREDACTED_PII_LEAK", err.code, "Air-lock mismatch for '$raw'")
        }
    }
}
