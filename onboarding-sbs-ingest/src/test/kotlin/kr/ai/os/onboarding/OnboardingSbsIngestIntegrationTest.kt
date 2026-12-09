package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.sql.SQLException
import java.text.Normalizer
import java.time.Instant
import java.time.LocalDate
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class OnboardingSbsIngestIntegrationTest {
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var readerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var sw00Service: Sw00FreeScanService
    private lateinit var sbsService: SbsErpTransferService
    private lateinit var plantService: PlantIngestService

    private val entitySw00 = EntityId("ENT_ONB_SW00")
    private val entitySbs = EntityId("ENT_ONB_SBS")
    private val entityPlant = EntityId("ENT_ONB_PLANT")
    private val localSalt = "customer-pc-local-salt-2026-never-uploaded"

    private val cfoActor = ActorRef(ActorKind.HUMAN, "human:cfo_onb", "SEAT_CFO", "pers_cfo_onb", "pkey_cfo_onb", hw2faVerified = true)

    @BeforeClass
    fun setUp() {
        cfg = PgConfig()
        DatabasePool.bootstrapSchemaAndRoles(cfg, resetSchemas = true)
        DatabasePool.preProvisionPeriods(
            cfg,
            (1..12).map { PeriodId(String.format("2026-%02d", it)) } + PeriodId("2026-12-ADJ1"),
        )
        // Apply additive migration on reset and replay a second time to verify 100% idempotency.
        OnboardingDatabaseBootstrap.bootstrapOnboardingSchema(cfg, resetOnboardingSchema = true)
        OnboardingDatabaseBootstrap.bootstrapOnboardingSchema(cfg, resetOnboardingSchema = false)

        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "onb-writer-test", maxPoolSize = 8)
        readerPool = DatabasePool.createPool(cfg, cfg.readerRole, cfg.readerPassword, "onb-reader-test", maxPoolSize = 2, autoCommit = true)
        writeGate = WriteGate(writerPool)
        sw00Service = Sw00FreeScanService(writerPool, executionMode = Sw00ExecutionMode.NON_SHADOW_FREE_SCAN)
        sbsService = SbsErpTransferService(writerPool, writeGate)
        plantService = PlantIngestService(writerPool)

        seedTenant(entitySbs)
        seedTenant(entitySw00)
        seedOpenPeriod(entityPlant, "2026-11")
        seedOpenPeriod(EntityId("ENT_PLANT_QA_REG"), "2026-11")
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

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::readerPool.isInitialized) readerPool.close()
        if (::writerPool.isInitialized) writerPool.close()
    }

    private fun seedTenant(entityId: EntityId) {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?, 'default') ON CONFLICT DO NOTHING",
            ).use { ps ->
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
                "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?, 'SEAT_CFO', ?, 'CFO', 'INDIVIDUAL_SEAT', ARRAY['FINANCE'], 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?, 'hold_cfo', ?, 'SEAT_CFO', 'pers_cfo_onb', 'pkey_cfo_onb', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?, ?, 'pers_cfo_onb', 'pkey_cfo_onb', 'hw_cfo_onb', 'ACTIVE', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, entityId.value)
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

    // =========================================================================
    // 0. ADDITIVE SCHEMA ISOLATION, ROLE WALL & IMMUTABILITY
    // =========================================================================

    @Test
    fun test01AdditiveSchemaPreserves41CoreTablesAndEnforcesRoleIsolation() {
        assertEquals(":onboarding-sbs-ingest", OnboardingSbsIngestModule.MODULE_ID)
        val coreCounts = DatabasePool.countBaseTables(writerPool)
        assertEquals(2, coreCounts["t3"])
        assertEquals(6, coreCounts["pii_vault"])
        assertEquals(33, coreCounts["public"])
        assertEquals(41, coreCounts.values.sum(), "Additive schema_onboarding_v1.sql must never mutate the 41 Layer-0 base tables")

        // l0_pack_reader must have zero access to onboarding schema.
        readerPool.connection.use { rConn ->
            assertFailsWith<SQLException> {
                rConn.createStatement().use { it.executeQuery("SELECT COUNT(*) FROM onboarding.sw00_scan_run") }
            }
            assertFailsWith<SQLException> {
                rConn.createStatement().use { it.executeQuery("SELECT COUNT(*) FROM onboarding.sbs_export_batch") }
            }
            assertFailsWith<SQLException> {
                rConn.createStatement().use { it.executeQuery("SELECT COUNT(*) FROM onboarding.plant_cogs_lot_staging") }
            }
        }
    }

    // =========================================================================
    // 1. SW00 MULTI-ERP FREE SCAN ENGINE (CS-021 + WR-01 + E4)
    // =========================================================================

    @Test
    fun test02Sw00FlatFileOnlyWallAndWr01PrivacyRestrictionsFailClosed() {
        val sampleCsv = "회계일자,전표번호,계정코드,거래처코드,차변금액,대변금액,적요\n2026-11-05,V1,50100,C01,100000,0,매입\n"
            .toByteArray(StandardCharsets.UTF_8)

        // 1. Raw ERP DB connection blocked (both enum and metadata DSN).
        assertEquals(
            "ERR_SW00_RAW_DB_CONNECTION_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(
                    Sw00IntakeDescriptor("export.csv", sampleCsv, Sw00IntakeSourceType.RAW_ERP_DB_CONNECTION),
                )
            }.code,
        )
        assertEquals(
            "ERR_SW00_RAW_DB_CONNECTION_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(
                    Sw00IntakeDescriptor(
                        "export.csv",
                        sampleCsv,
                        connectionMetadata = mapOf("dsn" to "jdbc:sqlserver://10.0.0.5:1433;databaseName=ICUBE"),
                    ),
                )
            }.code,
        )

        // 2. Stored portal logins & live ASP API keys blocked.
        assertEquals(
            "ERR_SW00_PORTAL_LOGIN_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(
                    Sw00IntakeDescriptor("export.csv", sampleCsv, Sw00IntakeSourceType.STORED_PORTAL_LOGIN),
                )
            }.code,
        )
        assertEquals(
            "ERR_SW00_PORTAL_LOGIN_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(
                    Sw00IntakeDescriptor("export.csv", sampleCsv, Sw00IntakeSourceType.LIVE_ASP_API_KEY),
                )
            }.code,
        )
        assertEquals(
            "ERR_SW00_PORTAL_LOGIN_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(
                    Sw00IntakeDescriptor(
                        "export.csv",
                        sampleCsv,
                        connectionMetadata = mapOf("endpoint" to "https://erp.local/b1s/v1/Login"),
                    ),
                )
            }.code,
        )

        // 3. RPA / screen-scraping blocked.
        assertEquals(
            "ERR_SW00_RPA_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(
                    Sw00IntakeDescriptor("export.csv", sampleCsv, Sw00IntakeSourceType.RPA_SCRAPER),
                )
            }.code,
        )
        assertEquals(
            "ERR_SW00_RPA_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(
                    Sw00IntakeDescriptor("export.csv", sampleCsv, connectionMetadata = mapOf("tool" to "playwright_bot")),
                )
            }.code,
        )

        // 4. Non-allowlisted formats (.hwp, .xls, .pdf, .png, .py, disguised %PDF- in .csv) blocked.
        for (badName in listOf("doc.hwp", "old.xls", "scan.pdf", "img.png", "script.py", "dump.sql", "archive.zip")) {
            assertEquals(
                "ERR_SW00_FORMAT_NOT_ALLOWLISTED",
                assertFailsWith<OnboardingError> {
                    Sw00IntakeFirewall.enforceFlatFileOnly(Sw00IntakeDescriptor(badName, sampleCsv))
                }.code,
                "Expected rejection for $badName",
            )
        }
        assertEquals(
            "ERR_SW00_FORMAT_NOT_ALLOWLISTED",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(
                    Sw00IntakeDescriptor("disguised.csv", "%PDF-1.7\nfake".toByteArray(StandardCharsets.US_ASCII)),
                )
            }.code,
        )

        // 5. DRM wrappers (Fasoo / MarkAny / SoftCamp) & OLE2 EncryptedPackage blocked.
        assertEquals(
            "ERR_SW00_DRM_ENCRYPTED_FILE",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(
                    Sw00IntakeDescriptor("protected.csv", "FASOO_DRM_HEADER\u0000encrypted".toByteArray(StandardCharsets.UTF_8)),
                )
            }.code,
        )
        val ole2Bytes = byteArrayOf(0xD0.toByte(), 0xCF.toByte(), 0x11.toByte(), 0xE0.toByte(), 0xA1.toByte(), 0xB1.toByte(), 0x1A.toByte(), 0xE1.toByte(), 0x00)
        assertEquals(
            "ERR_SW00_DRM_ENCRYPTED_FILE",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(Sw00IntakeDescriptor("drm_locked.xlsx", ole2Bytes))
            }.code,
        )

        // 6. ZIP path traversal inside XLSX blocked.
        val evilZip = buildRawZip(mapOf("../evil.xml" to "<x/>", "xl/workbook.xml" to "<workbook/>"))
        assertEquals(
            "ERR_SW00_ZIP_PATH_TRAVERSAL",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(Sw00IntakeDescriptor("traversal.xlsx", evilZip))
            }.code,
        )

        // 7. WR-01 private CFO / 회계팀장 audience and zero public privacy-policy edit enforced.
        assertEquals(
            "ERR_SW00_PRIVATE_AUDIENCE_VIOLATION",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(
                    Sw00IntakeDescriptor(
                        "export.csv",
                        sampleCsv,
                        audienceRoles = setOf(Sw00AudienceRole.CFO, Sw00AudienceRole.UNINVITED_CEO),
                    ),
                )
            }.code,
        )
        assertEquals(
            "ERR_SW00_PUBLIC_PRIVACY_EDIT_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                Sw00IntakeFirewall.enforceFlatFileOnly(
                    Sw00IntakeDescriptor("export.csv", sampleCsv, requiresPublicPrivacyPolicyEdit = true),
                )
            }.code,
        )
    }

    @Test
    fun test03Sw00OfflinePiiScrubberZeroLeakAcrossCsvXlsxXmlAndRoom1AirLock() {
        val sampleEmail = "kim.minsu" + "\u0040" + "hanbit-test.example"
        val rrnKorean = "850412-1234567"
        val frnForeign = "900721-5678901"
        val fullWidthRrn = "８８０３１５－２３４５６７８"
        val phone = "010-4821-9934"
        val bankHyphen = "110-445-889911"
        val bankCompact = "110445889911"
        val solePropBiz = "214-09-55123"
        val corpBiz = "120-81-44556"
        val cp949Memo = "㈜가온정밀 출장비 정산 담당자 박은비 세무사 확인"
        val nfdMemo = Normalizer.normalize("출장비 정산 담당자 박은비 세무사 확인", Normalizer.Form.NFD)

        // A) CP949 CSV with NUL byte, RRN, FRN, full-width RRN, phone, email, hyphen+compact bank, sole-prop ID, personal name vs accounting nouns.
        val dirtyCsv = buildString {
            appendLine("회계일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요,담당자,입금계좌,사업자유형")
            appendLine("2026-11-05,V001,81200,출장비,C001,250000,0,\"$cp949Memo $rrnKorean $phone $sampleEmail 계좌 $bankCompact\",박은비,$bankHyphen,법인 $corpBiz")
            appendLine("2026-11-05,V001,10300,보통예금,C001,0,250000,\"외국인 $frnForeign 전각 $fullWidthRrn 개인사업자 $solePropBiz\",박은비,$bankCompact,개인사업자 $solePropBiz")
        }
        val cp949DirtyBytes = (dirtyCsv + "\u0000").toByteArray(Sw00LocalPiiScrubber.CP949)
        val csvScrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("douzone_dirty.csv", cp949DirtyBytes),
            localSalt = localSalt,
            entityId = entitySw00,
        )
        assertEquals("CP949", csvScrubbed.detectedEncoding)
        assertEquals(1, csvScrubbed.nulBytesStripped)
        assertEquals(0, csvScrubbed.certificate.residualLeakCount)
        assertTrue(csvScrubbed.certificate.totalRedactions >= 10)
        val scrubbedText = String(csvScrubbed.scrubbedBytes, StandardCharsets.UTF_8)
        for (secret in listOf(rrnKorean, frnForeign, "880315-2345678", phone, sampleEmail, bankHyphen, bankCompact, solePropBiz, "박은비")) {
            assertFalse(scrubbedText.contains(secret), "Plaintext PII '$secret' leaked into scrubbed CSV!")
        }
        // Accounting nouns & corporate BizNo must survive intact for financial diagnosis!
        assertTrue(scrubbedText.contains("출장비"))
        assertTrue(scrubbedText.contains("세무사"))
        assertTrue(scrubbedText.contains(corpBiz))
        assertTrue(Normalizer.isNormalized(scrubbedText, Normalizer.Form.NFC))
        // Verify Room-1 air-lock accepts valid scrubbed artifact and hard-blocks tampered / unredacted bypass.
        Sw00LocalPiiScrubber.assertAirLockZeroPii(csvScrubbed)

        // Verify UTF-8 NFD Hangul input is NFC-normalized while scrubbing personal names & keeping accounting nouns.
        val nfdUtf8Csv = "회계일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요,담당자\n2026-11-05,V002,81200,출장비,C001,100000,0,\"$nfdMemo $rrnKorean\",박은비\n"
            .toByteArray(StandardCharsets.UTF_8)
        val nfdScrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("utf8_nfd.csv", nfdUtf8Csv),
            localSalt = localSalt,
            entityId = entitySw00,
        )
        val nfdScrubbedText = String(nfdScrubbed.scrubbedBytes, StandardCharsets.UTF_8)
        assertTrue(Normalizer.isNormalized(nfdScrubbedText, Normalizer.Form.NFC))
        assertTrue(nfdScrubbedText.contains("세무사"))
        assertFalse(nfdScrubbedText.contains("박은비"))
        assertFalse(nfdScrubbedText.contains(rrnKorean))

        val tamperedBytes = (scrubbedText + "\n2026-11-06,V999,81200,출장비,C001,10000,0,유출 $rrnKorean,,,")
            .toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(csvScrubbed.copy(scrubbedBytes = tamperedBytes))
            }.code,
        )
        // Even with a forged matching SHA-256 certificate, Room-1 stateless air-lock scanner catches raw RRN!
        val forgedCertSha = Sw00LocalPiiScrubber.computeCertificateSha256(
            certId = csvScrubbed.certificate.certId,
            entityId = entitySw00,
            scanId = csvScrubbed.certificate.scanId,
            inputFormat = Sw00InputFormat.CSV,
            erpProfile = Sw00ErpProfile.DOUZONE,
            inputSha256 = csvScrubbed.certificate.inputSha256,
            scrubbedOutputSha256 = CanonicalJson.sha256Tagged(tamperedBytes),
            redactionCountsByKind = csvScrubbed.certificate.redactionCountsByKind,
            totalRedactions = csvScrubbed.certificate.totalRedactions,
            residualLeakCount = 0,
            pipaBasis = "PIPA_58_2_LOCAL_ZERO_PII",
            issuedAtUtc = csvScrubbed.certificate.issuedAtUtc,
            leakFingerprintsSealSha256 = csvScrubbed.certificate.leakFingerprintsSealSha256,
        )
        val forgedArtifact = Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
            csvScrubbed.copy(
                scrubbedBytes = tamperedBytes,
                certificate = csvScrubbed.certificate.copy(
                    scrubbedOutputSha256 = CanonicalJson.sha256Tagged(tamperedBytes),
                    certificateSha256 = forgedCertSha,
                ),
            ),
        )
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    forgedArtifact,
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }.code,
        )

        // B) Multi-sheet XLSX with rich-text split runs, float `.0` RRN, PII-bearing formula `<f>` + cached `t="str"`, sheet2 & comments1.xml.
        val xlsxBytes = buildSyntheticDirtyXlsx(rrnKorean, frnForeign, bankHyphen, bankCompact, sampleEmail)
        val xlsxScrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("ecount_dirty.xlsx", xlsxBytes),
            localSalt = localSalt,
            entityId = entitySw00,
        )
        assertEquals(0, xlsxScrubbed.certificate.residualLeakCount)
        assertTrue(xlsxScrubbed.certificate.totalRedactions >= 6)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(xlsxScrubbed)

        // C) Hometax XML with embedded RRN/phone/email scrubbed cleanly.
        val dirtyXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <TaxInvoices>
              <TaxInvoice>
                <IssueID>HTX-20261105-001</IssueID>
                <IssueDate>2026-11-05</IssueDate>
                <SupplyDate>2026-11-02</SupplyDate>
                <InvoicerPartyID>120-81-44556</InvoicerPartyID>
                <ChargeTotalAmount>1000000</ChargeTotalAmount>
                <TaxTotalAmount>100000</TaxTotalAmount>
                <GrandTotalAmount>1100000</GrandTotalAmount>
                <DescriptionText>원자재 납품 대표자 김철수 $rrnKorean $phone $sampleEmail</DescriptionText>
              </TaxInvoice>
            </TaxInvoices>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val xmlScrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("hometax_202611.xml", dirtyXml),
            localSalt = localSalt,
            entityId = entitySw00,
        )
        assertEquals(0, xmlScrubbed.certificate.residualLeakCount)
        val xmlOutStr = String(xmlScrubbed.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(xmlOutStr.contains(rrnKorean))
        assertFalse(xmlOutStr.contains(phone))
        assertFalse(xmlOutStr.contains(sampleEmail))
        assertFalse(xmlOutStr.contains("김철수"))
        Sw00LocalPiiScrubber.assertAirLockZeroPii(xmlScrubbed)
        val normXml = Sw00ErpNormalizer.normalizeScrubbedArtifact(xmlScrubbed)
        assertEquals(3, normXml.lines.size)
        assertEquals(0L, normXml.lines.sumOf { it.debitKrw - it.creditKrw })
    }

    @Test
    fun test04Sw00MultiErpProfilesJoinabilityBouncerTiersAndZeroFloatEnforcement() {
        // 1. DOUZONE CP949 CSV with shifted banner + 소계 row + CP949 full-width won sign (￦) -> GREEN
        val douzoneCsv = """
            주식회사 한빛물산 원장출력물 (출력일: 2026-12-01)
            =========================================
            회계일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요
            2026-11-01,DZ-001,50100,상품매입,V100,"￦1,000,000",0,원자재 매입
            2026-11-01,DZ-001,25100,외상매입금,V100,0,"￦1,000,000",원자재 매입
            소계,,,,,1000000,1000000,월계
        """.trimIndent().toByteArray(Sw00LocalPiiScrubber.CP949)
        val dzArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("douzone.csv", douzoneCsv), localSalt, entitySw00)
        val dzNorm = Sw00ErpNormalizer.normalizeScrubbedArtifact(dzArt)
        assertEquals(Sw00ErpProfile.DOUZONE, dzNorm.erpProfile)
        assertEquals(2, dzNorm.skippedPreambleLines)
        assertEquals(1, dzNorm.skippedSubtotalLines)
        assertEquals(2, dzNorm.lines.size)
        assertEquals(4, dzNorm.lines[0].sourceLineNo)
        assertEquals(BouncerTier.GREEN, Sw00FreeScanAnalyzer.evaluateBouncer(dzNorm).tier)

        // 2. YOUNGLIMWON UTF-8 TSV -> GREEN
        val ylTsv = """
            기표일자	결의번호	계정과목코드	계정명	거래처코드	차변	대변	적요내용	귀속부서
            2026/11/02	KS-001	10800	외상매출금	C200	2200000	0	매출채권 계상	SALES
            2026/11/02	KS-001	40100	상품매출	C200	0	2000000	매출 인식	SALES
            2026/11/02	KS-001	25500	부가세예수금	C200	0	200000	매출 부가세	SALES
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val ylArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("ksystem.tsv", ylTsv), localSalt, entitySw00)
        val ylNorm = Sw00ErpNormalizer.normalizeScrubbedArtifact(ylArt)
        assertEquals(Sw00ErpProfile.YOUNGLIMWON, ylNorm.erpProfile)
        assertEquals(3, ylNorm.lines.size)
        assertEquals(0L, ylNorm.lines.sumOf { it.debitKrw - it.creditKrw })

        // 3. ECOUNT XLSX (with Excel serial date 46331 -> 2026-11-05) -> GREEN
        val ecountXlsx = buildSimpleXlsx(
            listOf(
                listOf("일자", "순번", "계정코드", "거래처코드", "차변금액", "대변금액", "적요", "프로젝트", "부가세유형"),
                listOf("46331", "EC-01", "50100", "V300", "500000", "0", "부품매입", "PRJ-1", "과세매입"),
                listOf("46331", "EC-01", "25100", "V300", "0", "500000", "부품매입", "PRJ-1", "과세매입"),
            ),
        )
        val ecArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("ecount.xlsx", ecountXlsx), localSalt, entitySw00)
        val ecNorm = Sw00ErpNormalizer.normalizeScrubbedArtifact(ecArt)
        assertEquals(Sw00ErpProfile.ECOUNT, ecNorm.erpProfile)
        assertEquals(LocalDate.of(2026, 11, 5), ecNorm.lines[0].postingDate)

        // 4. SAP-KR UTF-8 BOM CSV -> GREEN
        val sapCsv = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) + """
            RefDate,TransId,Account,ShortName,Debit,Credit,LineMemo,ProfitCode
            20261105,9001,10300,C400,3300000,0,Customer Receipt,HQ
            20261105,9001,10800,C400,0,3300000,Customer Receipt,HQ
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val sapArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("sap_kr.csv", sapCsv), localSalt, entitySw00)
        assertEquals("UTF-8-BOM", sapArt.detectedEncoding)
        val sapNorm = Sw00ErpNormalizer.normalizeScrubbedArtifact(sapArt)
        assertEquals(Sw00ErpProfile.SAP_KR, sapNorm.erpProfile)
        assertEquals(LocalDate.of(2026, 11, 5), sapNorm.lines[0].postingDate)

        // 5. Float money hard-rejected (ERR_FLOAT_FORBIDDEN).
        val floatCsv = """
            회계일자,전표번호,계정코드,거래처코드,차변금액,대변금액,적요
            2026-11-05,FL-1,50100,V100,100000.50,0,소수점불가
            2026-11-05,FL-1,25100,V100,0,100000.50,소수점불가
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val flArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("float_bad.csv", floatCsv), localSalt, entitySw00)
        assertEquals(
            "ERR_FLOAT_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                Sw00ErpNormalizer.normalizeScrubbedArtifact(flArt)
            }.code,
        )

        // 6. Bouncer Tiers: YELLOW (90% joinable, 10% lumped) vs RED (30% lumped ABSTAIN) vs RED (₩3,500,000 TB break).
        fun buildVouchersCsv(total: Int, lumpedCount: Int, residualCount: Int, tbBreakKrw: Long = 0L): ByteArray {
            val sb = StringBuilder()
            sb.appendLine("회계일자,전표번호,계정코드,거래처코드,차변금액,대변금액,적요")
            for (i in 1..total) {
                val isLumped = i <= lumpedCount
                val isResidual = !isLumped && i <= lumpedCount + residualCount
                val cp = if (isResidual) "" else "V${String.format("%03d", i)}"
                val memo = if (isLumped) "세무사 일괄 월합계 기표" else "정상매입 #$i"
                val crAmt = if (i == total) 1_000_000L - tbBreakKrw else 1_000_000L
                sb.appendLine("2026-11-10,BV-$i,50100,$cp,1000000,0,$memo")
                sb.appendLine("2026-11-10,BV-$i,25100,$cp,0,$crAmt,$memo")
            }
            return sb.toString().toByteArray(StandardCharsets.UTF_8)
        }

        val yellowArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("yellow.csv", buildVouchersCsv(20, lumpedCount = 2, residualCount = 0)),
            localSalt,
            entitySw00,
        )
        val yellowRes = sw00Service.executeAndPersistScan(yellowArt, actor = cfoActor)
        assertEquals(BouncerTier.YELLOW, yellowRes.bouncer.tier)
        assertFalse(yellowRes.bouncer.abstainedForLumpedBooks)
        assertEquals(9000, yellowRes.bouncer.joinableRateBps)
        assertEquals(1000, yellowRes.bouncer.lumpedSummaryRateBps)

        val redLumpedArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("red_lumped.csv", buildVouchersCsv(20, lumpedCount = 6, residualCount = 0)),
            localSalt,
            entitySw00,
        )
        val redLumpedRes = sw00Service.executeAndPersistScan(redLumpedArt, actor = cfoActor)
        assertEquals(BouncerTier.RED, redLumpedRes.bouncer.tier)
        assertTrue(redLumpedRes.bouncer.abstainedForLumpedBooks)
        assertEquals(3000, redLumpedRes.bouncer.lumpedSummaryRateBps)

        val redTbBreakArt = Sw00LocalPiiScrubber.scrubOffline(
            Sw00IntakeDescriptor("red_tb_break.csv", buildVouchersCsv(10, lumpedCount = 0, residualCount = 0, tbBreakKrw = 3_500_000L)),
            localSalt,
            entitySw00,
        )
        val redTbRes = sw00Service.executeAndPersistScan(redTbBreakArt, actor = cfoActor)
        assertEquals(BouncerTier.RED, redTbRes.bouncer.tier)
        assertEquals(3_500_000L, redTbRes.financialBridge.trialBalanceDriftKrw)
        assertTrue(redTbRes.tier4StatementBridgeKrw >= 3_500_000L)
    }

    @Test
    fun test05Sw00All12Day1FinanceWorkflowsWithZeroWonTbConservationAndPersistedPg18Proof() {
        val sb = StringBuilder()
        sb.appendLine(
            "회계일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요,부서코드,증빙구분,세금계산서번호,은행거래번호," +
                "공급일자,만기일,수령일,지급일,공급가액,부가세,수정사유,가맹점업종,승인시각,하도급여부,의제매입여부,특수관계여부,이사회승인",
        )
        fun addBalanced(
            date: String,
            vNo: String,
            drAcct: String,
            drName: String,
            crAcct: String,
            crName: String,
            cp: String,
            amt: Long,
            memo: String,
            cc: String = "FIN",
            ev: String = "TAX_INVOICE",
            taxRef: String = "",
            bankRef: String = "",
            supplyDt: String = "",
            dueDt: String = "",
            rcptDt: String = "",
            paidDt: String = "",
            supplyAmt: String = "",
            vatAmt: String = "",
            amend: String = "",
            merch: String = "",
            time: String = "",
            sub: String = "N",
            deemed: String = "N",
            rel: String = "N",
            board: String = "Y",
        ) {
            sb.appendLine("$date,$vNo,$drAcct,$drName,$cp,$amt,0,$memo,$cc,$ev,$taxRef,$bankRef,$supplyDt,$dueDt,$rcptDt,$paidDt,$supplyAmt,$vatAmt,$amend,$merch,$time,$sub,$deemed,$rel,$board")
            sb.appendLine("$date,$vNo,$crAcct,$crName,$cp,0,$amt,$memo,$cc,$ev,$taxRef,$bankRef,$supplyDt,$dueDt,$rcptDt,$paidDt,$supplyAmt,$vatAmt,$amend,$merch,$time,$sub,$deemed,$rel,$board")
        }

        // Baseline clean Revenue (40100) + AR (10800) + Overdue AR (WF14)
        addBalanced("2026-10-01", "AR-OVERDUE-1", "10800", "외상매출금", "40100", "상품매출", "CUST-A", 20_000_000L, "매출채권", dueDt = "2026-10-31")
        // Clean Inventory (14600) purchase
        addBalanced("2026-11-01", "INV-1", "14600", "상품", "25100", "외상매입금", "VEND-1", 10_000_000L, "재고매입")

        // WF04: Duplicate AP payment (same counterparty + amount within 2 days)
        addBalanced("2026-11-04", "AP-PAY-1", "25100", "외상매입금", "10300", "보통예금", "VEND-DUP", 3_000_000L, "외상대 지급", bankRef = "BNK-001", paidDt = "2026-11-04")
        addBalanced("2026-11-06", "AP-PAY-2", "25100", "외상매입금", "10300", "보통예금", "VEND-DUP", 3_000_000L, "외상대 중복 지급", bankRef = "BNK-002", paidDt = "2026-11-06")

        // WF05: Overbill / VAT math variance (supply 1,000,000 -> expected VAT 100,000, stated VAT 150,000)
        sb.appendLine("2026-11-05,VAT-ERR-1,50100,상품매입,VEND-2,1000000,0,과다세액,FIN,TAX_INVOICE,TI-005,,,,2026-11-05,,1000000,150000,,,,,,,Y")
        sb.appendLine("2026-11-05,VAT-ERR-1,13500,부가세대급금,VEND-2,150000,0,과다세액,FIN,TAX_INVOICE,TI-005,,,,2026-11-05,,1000000,150000,,,,,,,Y")
        sb.appendLine("2026-11-05,VAT-ERR-1,25100,외상매입금,VEND-2,0,1150000,과다세액,FIN,TAX_INVOICE,TI-005,,,,2026-11-05,,1000000,150000,,,,,,,Y")

        // WF06: Late 10th-cliff trap (supply 2026-04-20 -> May 10 Sunday -> deadline May 11 -> issued May 12 LATE!)
        addBalanced("2026-05-12", "CLIFF-LATE", "50100", "상품매입", "25100", "외상매입금", "VEND-3", 2_000_000L, "지연발급", supplyDt = "2026-04-20", supplyAmt = "2000000", vatAmt = "200000")
        // WF06 Benign Control: supply 2026-04-25 -> May 10 Sunday -> holiday-adjusted deadline May 11 -> issued May 11 CLEAN (0 FP!)
        addBalanced("2026-05-11", "CLIFF-BENIGN", "50100", "상품매입", "25100", "외상매입금", "VEND-3", 1_500_000L, "휴일연장 정상발급", supplyDt = "2026-04-25", supplyAmt = "1500000", vatAmt = "150000")

        // WF13: Amended e-tax backdating trap (PRICE_CHANGE backdated to original supply date)
        addBalanced("2026-10-15", "AMEND-TRAP", "50100", "상품매입", "25100", "외상매입금", "VEND-4", 500_000L, "수정세금계산서 소급오류", supplyDt = "2026-10-15", supplyAmt = "500000", vatAmt = "50000", amend = "PRICE_CHANGE")

        // WF15: Early AP payout (paid 15 days before due date)
        addBalanced("2026-11-10", "AP-EARLY-1", "25100", "외상매입금", "10300", "보통예금", "VEND-5", 4_000_000L, "조기지급", bankRef = "BNK-003", dueDt = "2026-11-25", paidDt = "2026-11-10")

        // WF22: 법인세법 §116 >₩30,000 missing qualifying evidence
        addBalanced("2026-11-12", "NO-EVID-1", "83000", "소모품비", "10100", "현금", "VEND-6", 200_000L, "간이영수증 지출", ev = "간이영수증")

        // WF29: 하도급법 §13 >60 days subcontract payment breach (72 days)
        addBalanced("2026-11-20", "SUBCON-LATE", "50100", "외주가공비", "25100", "외상매입금", "VEND-SUB", 5_000_000L, "하도급 가공비", rcptDt = "2026-09-01", paidDt = "2026-11-12", sub = "Y")

        // WF32: Corporate card golf + Sunday spend + same-day split billing (2 x ₩300,000 = ₩600,000 > ₩500,000 cap)
        addBalanced("2026-11-08", "CARD-GOLF", "81300", "접대비", "25300", "미지급금", "MERCH-GOLF", 450_000L, "주말 골프장 결제", ev = "법인카드", merch = "골프장", time = "23:30")
        addBalanced("2026-11-13", "CARD-SPLIT-1", "81300", "접대비", "25300", "미지급금", "MERCH-SPLIT", 300_000L, "식대 1차", ev = "법인카드", merch = "일반음식점", time = "19:10")
        addBalanced("2026-11-13", "CARD-SPLIT-2", "81300", "접대비", "25300", "미지급금", "MERCH-SPLIT", 300_000L, "식대 2차", ev = "법인카드", merch = "일반음식점", time = "19:12")

        // WF36: 의제매입세액 (4/104 of 2,600,000 = 100,000 missed) + 상법 §398 unapproved related-party transaction
        addBalanced("2026-11-14", "DEEMED-VAT-1", "50100", "원재료매입", "25100", "외상매입금", "FARM-1", 2_600_000L, "농산물 의제매입", ev = "의제매입", deemed = "Y")
        addBalanced("2026-11-15", "REL-398-1", "82000", "임차료", "25300", "미지급금", "REL-CORP", 8_000_000L, "특수관계인 임차거래", rel = "Y", board = "N")

        // Brake B routine convention trigger: 12 SG&A expense lines missing cost center (should collapse into 1 cluster card).
        for (i in 1..12) {
            addBalanced("2026-11-18", "CONV-CC-$i", "83100", "통신비", "25300", "미지급금", "TELCO-1", 20_000L, "정기 통신비 #$i", cc = "", ev = "TAX_INVOICE")
        }

        val bankRows = listOf(
            Sw00BankStatementRow("BNK-001", LocalDate.of(2026, 11, 4), "VEND-DUP", 0L, 3_000_000L),
            Sw00BankStatementRow("BNK-002", LocalDate.of(2026, 11, 6), "VEND-DUP", 0L, 3_000_000L),
            Sw00BankStatementRow("BNK-003", LocalDate.of(2026, 11, 10), "VEND-5", 0L, 4_000_000L),
            // WF16 orphan bank outflow missing from GL
            Sw00BankStatementRow("BNK-ORPHAN-99", LocalDate.of(2026, 11, 19), "UNKNOWN", 0L, 600_000L, "미기표 출금"),
        )

        val artifact = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("full_12wf_diag.csv", sb.toString().toByteArray(StandardCharsets.UTF_8)),
            localSalt = localSalt,
            entityId = entitySw00,
        )
        val result = sw00Service.executeAndPersistScan(
            artifact = artifact,
            actor = cfoActor,
            bankStatements = bankRows,
            asOfDate = LocalDate.of(2026, 12, 5),
        )

        // Exact ₩0 Trial Balance conservation!
        assertEquals(0L, result.financialBridge.trialBalanceDriftKrw)
        assertEquals(result.financialBridge.totalDebitKrw, result.financialBridge.totalCreditKrw)
        assertEquals(BouncerTier.GREEN, result.bouncer.tier)
        assertEquals(12, result.workflowsExecuted.size)

        val foundCodes = result.findings.map { it.workflowCode }.toSet()
        assertTrue("WF04_DUPLICATE_PAYMENT" in foundCodes)
        assertTrue("WF05_OVERBILL_ALIAS_VARIANCE" in foundCodes)
        assertTrue("WF06_VAT_10TH_CLIFF_TRAP" in foundCodes)
        assertTrue("WF13_AMENDED_ETAX_DATING_TRAP" in foundCodes)
        assertTrue("WF14_OVERDUE_AR_AGING" in foundCodes)
        assertTrue("WF15_EARLY_AP_PAYOUT" in foundCodes)
        assertTrue("WF16_BANK_RECON_TIEOUT" in foundCodes)
        assertTrue("WF22_MISSING_QUALIFYING_EVIDENCE" in foundCodes)
        assertTrue("WF29_SUBCONTRACT_60D_CAP" in foundCodes)
        assertTrue("WF32_CORP_CARD_POLICY_ANOMALY" in foundCodes)
        assertTrue("WF36_DEEMED_INPUT_VAT_CHECK" in foundCodes)
        assertTrue("WF36_COMM_ACT_398_UNAPPROVED" in foundCodes)

        // Holiday-adjusted benign control CLIFF-BENIGN must have ZERO false positives!
        assertTrue(result.findings.none { it.sourceDocId == "CLIFF-BENIGN" })

        // Verify exact deemed VAT 4/104 calculation (2,600,000 * 4 / 104 = 100,000).
        assertEquals(100_000L, result.findings.first { it.workflowCode == "WF36_DEEMED_INPUT_VAT_CHECK" }.amountKrw)

        // Verify Brake B collapsed 12 routine missing-cost-center alerts into 1 cluster while keeping 100% of card/fraud visible!
        assertEquals(1, result.brakeBClusters.size)
        assertEquals("CONV_MISSING_COST_CENTER", result.brakeBClusters[0].clusterKey)
        assertEquals(12, result.brakeBClusters[0].collapsedCount)
        assertTrue(result.findings.filter { it.workflowCode == "WF32_CORP_CARD_POLICY_ANOMALY" }.all { !it.collapsedByBrakeB })

        // Verify exact unblended integer KRW sums across all 4 reporting tiers (zero cross-tier double-counting;
        // CG4 Major #8(d) reports statutory deemed-VAT gap WF36_deemed(100k) strictly in Tier 3, never Tier 1 settled cash).
        assertEquals(4_100_000L, result.tier1SettledHardWonKrw, "Tier 1 = WF04(3M) + WF05(50k) + WF32(450k+600k)")
        assertEquals(24_000_000L, result.tier2WorkingCapitalKrw, "Tier 2 = WF14(20M) + WF15(4M)")
        assertEquals(13_129_000L, result.tier3ControlExposureKrw, "Tier 3 = WF06(20k) + WF13(5k) + WF22(4k) + WF29(5M) + WF36_398(8M) + WF36_deemed(100k)")
        assertEquals(600_000L, result.financialBridge.bankReconVarianceKrw)
        assertEquals(600_000L, result.tier4StatementBridgeKrw, "Tier 4 = WF16 orphan bank outflow (600k)")

        // Verify Buyer-Safe copy guard catches internal code leaks.
        Sw00FreeScanAnalyzer.assertBuyerSafeCopy(result.buyerSafeSummaryKo)
        assertEquals(
            "ERR_BUYER_COPY_INTERNAL_CODE_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00FreeScanAnalyzer.assertBuyerSafeCopy("Internal leak: SW00 WF04_DUPLICATE_PAYMENT")
            }.code,
        )

        // Verify persisted PostgreSQL 18 rows + immutability trigger!
        writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entitySw00.value)
            conn.prepareStatement("SELECT bouncer_tier, trial_balance_drift_krw, workflows_executed_count FROM onboarding.sw00_scan_run WHERE scan_id = ?").use { ps ->
                ps.setObject(1, result.scanId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals("GREEN", rs.getString("bouncer_tier"))
                    assertEquals(0L, rs.getLong("trial_balance_drift_krw"))
                    assertEquals(12, rs.getShort("workflows_executed_count").toInt())
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.sw00_diagnostic_finding WHERE scan_id = ?").use { ps ->
                ps.setObject(1, result.scanId)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(result.findings.size, rs.getInt(1))
                }
            }
            assertFailsWith<SQLException> {
                conn.prepareStatement("DELETE FROM onboarding.sw00_scan_run WHERE scan_id = ?").use { ps ->
                    ps.setObject(1, result.scanId)
                    ps.executeUpdate()
                }
            }
        }
    }

    // =========================================================================
    // 2. DAILY SIDE-BY-SIDE (SBS) BALANCED ERP TRANSFER & 1-CLICK RECONCILER
    // =========================================================================

    private fun buildSampleMasterSnapshot(capturedAtUtc: Instant = Instant.parse("2026-12-04T00:00:00Z")): SbsMasterSnapshot =
        SbsMasterSnapshot(
            entityId = entitySbs,
            erpProfile = SbsErpProfile.DOUZONE,
            capturedAtUtc = capturedAtUtc,
            accountCodes = setOf("10300", "10800", "13500", "25100", "25500", "40100", "50100", "81200"),
            partnerCodes = setOf("P-100", "P-200", "P-300", "P-400"),
            costCenterCodes = setOf("CC-HQ", "CC-MFG"),
            vatCodes = setOf("TAX10", "ZERO", "NONE"),
        )

    private fun buildBalancedDailyVouchers(date: LocalDate, count: Int = 5): List<SbsVoucherInput> =
        (1..count).map { idx ->
            val supply = 1_000_000L * idx
            val vat = supply / 10L
            val total = supply + vat
            val partner = "P-${((idx - 1) % 4 + 1) * 100}"
            SbsVoucherInput(
                sourceEventId = UUID.nameUUIDFromBytes("SBS-EV-$date-$idx".toByteArray(StandardCharsets.UTF_8)),
                postingDate = date,
                voucherType = "AP_PURCHASE",
                headerMemo = "원자재 정기매입 정산 #$idx (㈜가온정밀)",
                lines = listOf(
                    SbsVoucherLine(1, "50100", partner, supply, 0L, "원자재 매입 #$idx", "CC-MFG", "TAX10"),
                    SbsVoucherLine(2, "13500", partner, vat, 0L, "매입부가세 #$idx", "CC-MFG", "TAX10"),
                    SbsVoucherLine(3, "25100", partner, 0L, total, "외상매입금 #$idx", "CC-MFG", "TAX10"),
                ),
            )
        }

    @Test
    fun test06SbsSecurityHardBlocksEncodingFormulaDefenseAndOutboxHoldUnwind() {
        val businessDate = LocalDate.of(2026, 12, 5)
        val master = buildSampleMasterSnapshot()
        sbsService.persistMasterSnapshot(master)
        val vouchers = buildBalancedDailyVouchers(businessDate, 2)

        // All 5 security hard blocks fail closed.
        assertEquals(
            "ERR_LEGACY_DB_ACCESS_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                SbsSecurityFirewall.enforceTransportSecurity(SbsTransportConfig(SbsTransportMode.LEGACY_DB_DIRECT))
            }.code,
        )
        assertEquals(
            "ERR_LEGACY_DB_ACCESS_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                SbsSecurityFirewall.enforceTransportSecurity(
                    SbsTransportConfig(SbsTransportMode.MODE2_OFFICIAL_TOKEN_API, authParams = mapOf("table" to "SAUTODOCUD")),
                )
            }.code,
        )
        assertEquals(
            "ERR_ERP_PORTAL_LOGIN_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                SbsSecurityFirewall.enforceTransportSecurity(
                    SbsTransportConfig(SbsTransportMode.MODE2_OFFICIAL_TOKEN_API, endpointUrl = "https://sap.local/b1s/v1/Login"),
                )
            }.code,
        )
        val pemMarker = "-----BEGIN " + "PRIVATE KEY-----"
        assertEquals(
            "ERR_CERT_CUSTODY_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                SbsSecurityFirewall.enforceTransportSecurity(
                    SbsTransportConfig(SbsTransportMode.MODE2_OFFICIAL_TOKEN_API, authParams = mapOf("cert" to pemMarker)),
                )
            }.code,
        )
        assertEquals(
            "ERR_RPA_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                SbsSecurityFirewall.enforceTransportSecurity(SbsTransportConfig(SbsTransportMode.RPA_SCREEN_SCRAPE))
            }.code,
        )
        // Mode 2 official ECOUNT API_CERT_KEY (zero password/cert) passes firewall cleanly.
        SbsSecurityFirewall.enforceTransportSecurity(
            SbsTransportConfig(
                mode = SbsTransportMode.MODE2_OFFICIAL_TOKEN_API,
                endpointUrl = "https://oapiCC.ecount.com/OAPI/V2/OAPILogin",
                authParams = mapOf("COM_CODE" to "123456", "API_CERT_KEY" to "CUSTOMER_ISSUED_TOKEN"),
            ),
        )

        // Raw RRN in memo hard-blocked (ERR_RAW_PII_IN_VOUCHER_MEMO).
        val piiVoucher = vouchers[0].copy(headerMemo = "담당자 주민번호 850101-1234567 확인")
        assertEquals(
            "ERR_RAW_PII_IN_VOUCHER_MEMO",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.exportDailyBatch(
                    "SBS-PII-FAIL", entitySbs, businessDate, SbsErpProfile.DOUZONE, SbsFileEncoding.UTF8_BOM, listOf(piiVoucher), master,
                )
            }.code,
        )

        // Unmapped master code blocked pre-export.
        val unmappedVoucher = vouchers[0].copy(
            lines = vouchers[0].lines.mapIndexed { i, l -> if (i == 0) l.copy(partnerCode = "UNKNOWN-999") else l },
        )
        assertEquals(
            "ERR_UNMAPPED_MASTER_CODE",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.exportDailyBatch(
                    "SBS-UNMAPPED", entitySbs, businessDate, SbsErpProfile.DOUZONE, SbsFileEncoding.UTF8_BOM, listOf(unmappedVoucher), master,
                )
            }.code,
        )

        // Unbalanced voucher blocked.
        val unbalanced = vouchers[0].copy(
            lines = listOf(vouchers[0].lines[0], vouchers[0].lines[2].copy(creditKrw = 999_999L)),
        )
        assertEquals(
            "ERR_VOUCHER_UNBALANCED",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.exportDailyBatch(
                    "SBS-UNBAL", entitySbs, businessDate, SbsErpProfile.DOUZONE, SbsFileEncoding.UTF8_BOM, listOf(unbalanced), master,
                )
            }.code,
        )

        // Strict CP949 rejects unmappable emoji instead of silent `?`.
        val emojiVoucher = vouchers[0].copy(headerMemo = "원자재 매입 \uD83D\uDE80")
        assertEquals(
            "ERR_CP949_ENCODING_LOSS",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.exportDailyBatch(
                    "SBS-CP949-LOSS", entitySbs, businessDate, SbsErpProfile.DOUZONE, SbsFileEncoding.CP949_STRICT, listOf(emojiVoucher), master,
                )
            }.code,
        )

        // Formula-injection neutralization on text cells only + stale >7d master warning.
        val staleMaster = buildSampleMasterSnapshot(capturedAtUtc = Instant.parse("2026-11-20T00:00:00Z"))
        val formulaVoucher = vouchers[0].copy(
            lines = vouchers[0].lines.map { it.copy(costCenterCode = "=CMD|calc") },
        )
        val formulaBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-FORMULA-1",
            entityId = entitySbs,
            businessDate = businessDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = listOf(formulaVoucher),
            masterSnapshot = staleMaster.copy(costCenterCodes = staleMaster.costCenterCodes + "=CMD|calc"),
            nowUtc = Instant.parse("2026-12-05T07:30:00Z"),
        )
        assertTrue(formulaBundle.manifest.masterSnapshotStaleWarning)
        val exportedCsv = String(formulaBundle.files[0].bytes, StandardCharsets.UTF_8)
        assertTrue(exportedCsv.contains("'=CMD|calc"))

        // Outbox HOLD_UNWIND aborts SBS persistence fail-closed.
        val submitRes = writeGate.submit(
            SubmitBundle(
                entityId = entitySbs,
                actor = cfoActor,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.daily_batch",
                occurredOn = businessDate,
                attributedPeriod = PeriodId("2026-12"),
                compartmentId = "FINANCE",
                payload = mapOf("batch_ref" to "SBS-HOLD-TEST"),
                queueOutboxExportKey = "SBS-HOLD-TEST-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        val outboxId = assertNotNull(submitRes.outboxId)
        assertTrue(writeGate.outboxHoldUnwind(outboxId))
        val holdBundle = SbsTransferProtocol.exportDailyBatch(
            "SBS-HOLD-1", entitySbs, businessDate, SbsErpProfile.DOUZONE, SbsFileEncoding.UTF8_BOM, vouchers, master,
        )
        assertEquals(
            "ERR_OUTBOX_HOLD_UNWIND_FROZEN",
            assertFailsWith<OnboardingError> {
                sbsService.persistExportBundle(holdBundle, outboxId = outboxId)
            }.code,
        )
    }

    @Test
    fun test07SbsSha256Integrity20ByteTruncationDefenseMultiErpAndWatermarkMonotonicity() {
        val businessDate = LocalDate.of(2026, 12, 5)
        val master = buildSampleMasterSnapshot()
        val vouchers = buildBalancedDailyVouchers(businessDate, 5)

        // 1. ECOUNT whole-voucher chunking (5 vouchers x 3 lines = 15 lines; maxLinesPerChunk=6 -> 3 chunks, zero split vouchers).
        val ecountBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-20261205-EC",
            entityId = entitySbs,
            businessDate = businessDate,
            erpProfile = SbsErpProfile.ECOUNT,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = vouchers,
            masterSnapshot = master.copy(erpProfile = SbsErpProfile.ECOUNT),
            maxLinesPerChunk = 6,
            nowUtc = Instant.parse("2026-12-05T07:30:00Z"),
        )
        assertEquals(3, ecountBundle.files.size)
        assertEquals(listOf(6, 6, 3), ecountBundle.files.map { it.lineCount })

        // 2. SAP B1 DTW paired OJDT + JDT1 TSV export & missing-file tamper detection.
        val sapBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-20261205-SAP",
            entityId = entitySbs,
            businessDate = businessDate,
            erpProfile = SbsErpProfile.SAP_B1_DTW,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = vouchers,
            masterSnapshot = master.copy(erpProfile = SbsErpProfile.SAP_B1_DTW),
        )
        assertEquals(2, sapBundle.files.size)
        assertTrue(sapBundle.files.any { it.fileName.startsWith("OJDT_") })
        assertTrue(sapBundle.files.any { it.fileName.startsWith("JDT1_") })
        // Dropping paired JDT1 fails seal verification.
        assertEquals(
            "ERR_BATCH_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.verifyBatchSeal(sapBundle.manifest, listOf(sapBundle.files[0]))
            }.code,
        )

        // 3. DOUZONE CP949_STRICT export + outbox claim + ₩1 tamper detection + 20-byte 적요 truncation clean reconcile + UTC watermark!
        val cleanBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-20261205-CLEAN",
            entityId = entitySbs,
            businessDate = businessDate,
            erpProfile = SbsErpProfile.DOUZONE,
            encoding = SbsFileEncoding.CP949_STRICT,
            vouchers = vouchers,
            masterSnapshot = master,
            nowUtc = Instant.parse("2026-12-05T07:30:00Z"),
        )
        val submitRes = writeGate.submit(
            SubmitBundle(
                entityId = entitySbs,
                actor = cfoActor,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.daily_batch",
                occurredOn = businessDate,
                attributedPeriod = PeriodId("2026-12"),
                compartmentId = "FINANCE",
                payload = mapOf(
                    "batch_ref" to "SBS-20261205-CLEAN",
                    "manifest_sha256" to cleanBundle.manifest.manifestSha256.removePrefix("sha256:"),
                ),
                queueOutboxExportKey = "SBS-20261205-CLEAN-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        val outboxClaim = assertNotNull(writeGate.outboxClaim(entitySbs, "r15-worker-1"))
        sbsService.persistExportBundle(cleanBundle, outboxId = submitRes.outboxId)

        // Verify 15-byte tag survives 20-byte CP949 truncation on EVERY voucher!
        for (v in cleanBundle.manifest.vouchers) {
            val cp949Len = v.taggedMemo20ByteSafe.toByteArray(SbsTransferProtocol.CP949).size
            assertTrue(cp949Len in 15..20, "Expected 15..20 CP949 bytes, got $cp949Len for '${v.taggedMemo20ByteSafe}'")
            assertEquals(v.shortRefTag, SbsTransferProtocol.extractShortRefTag(v.taggedMemo20ByteSafe))
        }

        // Tamper ₩1 in CSV payload -> ERR_BATCH_TAMPER_DETECTED!
        val origText = String(cleanBundle.files[0].bytes, SbsTransferProtocol.CP949)
        val tamperedCsvBytes = origText.replaceFirst("1000000", "1000001").toByteArray(SbsTransferProtocol.CP949)
        assertEquals(
            "ERR_BATCH_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.verifyBatchSeal(
                    cleanBundle.manifest,
                    listOf(cleanBundle.files[0].copy(bytes = tamperedCsvBytes)),
                )
            }.code,
        )
        // Tamper manifest field -> ERR_BATCH_TAMPER_DETECTED during reconciliation!
        assertEquals(
            "ERR_BATCH_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.reconcilePostingLog(
                    cleanBundle.manifest.copy(totalDebitKrw = cleanBundle.manifest.totalDebitKrw + 1L),
                    emptyList(),
                )
            }.code,
        )

        // Simulate legacy ERP posting log where 적요 was brutally truncated to <=20 CP949 bytes!
        val truncatedErpLog = cleanBundle.manifest.vouchers.mapIndexed { i, v ->
            ErpPostingLogRow(
                erpVoucherNo = "ERP-20261205-${String.format("%04d", i + 1)}",
                postingDate = v.postingDate,
                status = ErpVoucherStatus.POSTED,
                debitKrw = v.debitKrw,
                creditKrw = v.creditKrw,
                lineCount = v.lineCount,
                memo = v.taggedMemo20ByteSafe,
            )
        }
        val cleanTb = cleanBundle.manifest.trialBalanceVector.map { (acct, net) -> ErpTrialBalanceEntry(acct, net) }
        val t1Utc = Instant.parse("2026-12-05T08:05:00Z")
        val reconClean = sbsService.reconcileAndStampWatermark(
            originalManifest = cleanBundle.manifest,
            erpPostingLog = truncatedErpLog,
            erpTrialBalance = cleanTb,
            outboxClaim = outboxClaim,
            nowUtc = t1Utc,
        )
        assertEquals(SbsReconcileStatus.RECONCILED_CLEAN, reconClean.status)
        assertEquals(5, reconClean.matchedCount)
        assertEquals(0L, reconClean.netDebitDriftKrw)
        assertTrue(reconClean.tbAccountDrifts.isEmpty())
        assertEquals(t1Utc, reconClean.watermarkStampedUtc)

        // Verify public.mirror_sync_watermark in PostgreSQL 18 + monotonic UTC guard (older timestamp cannot regress it).
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement("SELECT synced_through_ts FROM public.mirror_sync_watermark WHERE entity_id = ? AND subledger_domain = 'SBS_ERP_GL'").use { ps ->
                ps.setString(1, entitySbs.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(t1Utc, rs.getTimestamp(1).toInstant())
                }
            }
            val earlierUtc = Instant.parse("2026-12-05T07:00:00Z")
            val keptUtc = OnboardingDatabaseBootstrap.upsertMirrorSyncWatermarkUtc(writeGate, entitySbs.value, OnboardingSbsIngestModule.SUBLEDGER_SBS_ERP_GL, earlierUtc)
            assertEquals(t1Utc, keptUtc, "UTC mirror_sync_watermark must never regress backwards")
            conn.commit()
        }
    }

    @Test
    fun test08SbsPartialFailureDeltaRetryAndHostileDoubleUploadContraReversalWithTbParity() {
        val businessDate = LocalDate.of(2026, 12, 6)
        val master = buildSampleMasterSnapshot().copy(erpProfile = SbsErpProfile.YOUNGLIMWON)
        val vouchers = buildBalancedDailyVouchers(businessDate, 5)
        val origBundle = SbsTransferProtocol.exportDailyBatch(
            batchId = "SBS-20261206-INIT",
            entityId = entitySbs,
            businessDate = businessDate,
            erpProfile = SbsErpProfile.YOUNGLIMWON,
            encoding = SbsFileEncoding.UTF8_BOM,
            vouchers = vouchers,
            masterSnapshot = master,
            nowUtc = Instant.parse("2026-12-06T07:30:00Z"),
        )
        sbsService.persistExportBundle(origBundle)

        // --- Scenario A: Partial Failure (3 posted, 2 dropped) -> Idempotent DELTA_RETRY ---
        val partialLog = origBundle.manifest.vouchers.take(3).mapIndexed { i, v ->
            ErpPostingLogRow("YL-P1-${i + 1}", v.postingDate, ErpVoucherStatus.POSTED, v.debitKrw, v.creditKrw, v.lineCount, v.taggedMemo20ByteSafe)
        }
        val reconPartial = sbsService.reconcileAndStampWatermark(
            originalManifest = origBundle.manifest,
            erpPostingLog = partialLog,
            nowUtc = Instant.parse("2026-12-06T07:40:00Z"),
        )
        assertEquals(SbsReconcileStatus.ACTION_REQUIRED, reconPartial.status)
        assertNull(reconPartial.watermarkStampedUtc)
        assertEquals(2, reconPartial.missingShortRefTags.size)

        val deltaRetryBundle = SbsTransferProtocol.generateDeltaRetryBatch(
            retryBatchId = "SBS-20261206-RETRY01",
            originalBundle = origBundle,
            missingShortRefTags = reconPartial.missingShortRefTags,
            masterSnapshot = master,
            nowUtc = Instant.parse("2026-12-06T07:45:00Z"),
        )
        sbsService.persistExportBundle(deltaRetryBundle)
        assertEquals(SbsBatchKind.DELTA_RETRY, deltaRetryBundle.manifest.batchKind)
        assertEquals(2, deltaRetryBundle.manifest.voucherCount)
        assertEquals(reconPartial.missingShortRefTags, deltaRetryBundle.manifest.vouchers.map { it.shortRefTag })

        // Post the 2 retried vouchers -> full 5/5 clean!
        val recoveredLog = partialLog + deltaRetryBundle.manifest.vouchers.mapIndexed { i, v ->
            ErpPostingLogRow("YL-P2-${i + 1}", v.postingDate, ErpVoucherStatus.POSTED, v.debitKrw, v.creditKrw, v.lineCount, v.taggedMemo20ByteSafe)
        }
        val reconRetryDone = sbsService.reconcileAndStampWatermark(
            originalManifest = origBundle.manifest,
            erpPostingLog = recoveredLog,
            erpTrialBalance = origBundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) },
            nowUtc = Instant.parse("2026-12-06T07:50:00Z"),
        )
        assertEquals(SbsReconcileStatus.RECONCILED_CLEAN, reconRetryDone.status)
        assertEquals(5, reconRetryDone.matchedCount)
        assertEquals(0L, reconRetryDone.netDebitDriftKrw)

        // --- Scenario B: Hostile 2x Double Upload -> Balanced 역분개 + Mandatory TB Polarity Proof ---
        val doubleUploadLog = origBundle.manifest.vouchers.flatMapIndexed { i, v ->
            listOf(
                ErpPostingLogRow("YL-DUP-A-${i + 1}", v.postingDate, ErpVoucherStatus.POSTED, v.debitKrw, v.creditKrw, v.lineCount, v.taggedMemo20ByteSafe),
                ErpPostingLogRow("YL-DUP-B-${i + 1}", v.postingDate, ErpVoucherStatus.POSTED, v.debitKrw, v.creditKrw, v.lineCount, v.taggedMemo20ByteSafe),
            )
        }
        val reconDup = sbsService.reconcileAndStampWatermark(
            originalManifest = origBundle.manifest,
            erpPostingLog = doubleUploadLog,
            nowUtc = Instant.parse("2026-12-06T08:00:00Z"),
        )
        assertEquals(SbsReconcileStatus.ACTION_REQUIRED, reconDup.status)
        assertEquals(5, reconDup.unresolvedDuplicateTags.size)
        assertEquals(origBundle.manifest.totalDebitKrw, reconDup.netDebitDriftKrw)

        // Auto-generate balanced CONTRA_REVERSAL (역분개) with [FR261206-0001..0005].
        val reversalBundle = SbsTransferProtocol.generateContraReversalBatch(
            reversalBatchId = "SBS-20261206-REV01",
            originalBundle = origBundle,
            duplicateDetails = reconDup.duplicateDetails,
            masterSnapshot = master,
            nowUtc = Instant.parse("2026-12-06T08:05:00Z"),
        )
        sbsService.persistExportBundle(reversalBundle)
        assertEquals(SbsBatchKind.CONTRA_REVERSAL, reversalBundle.manifest.batchKind)
        assertEquals(5, reversalBundle.manifest.voucherCount)
        assertTrue(reversalBundle.manifest.vouchers.all { it.shortRefTag.startsWith("[FR261206-") && it.isReversal })
        // Verify TB vector of reversal is exact negation of original batch.
        for ((acct, net) in origBundle.manifest.trialBalanceVector) {
            assertEquals(-net, reversalBundle.manifest.trialBalanceVector[acct])
        }

        // Post all 5 reversals in ERP log.
        val postReversalLog = doubleUploadLog + reversalBundle.manifest.vouchers.mapIndexed { i, r ->
            ErpPostingLogRow("YL-REV-${i + 1}", r.postingDate, ErpVoucherStatus.POSTED, r.debitKrw, r.creditKrw, r.lineCount, r.taggedMemo20ByteSafe)
        }

        // 1) Omitting ERP Trial Balance when reconciling reversals MUST fail closed!
        assertEquals(
            "ERR_REVERSAL_REQUIRES_TRIAL_BALANCE",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.reconcilePostingLog(
                    originalManifest = origBundle.manifest,
                    erpPostingLog = postReversalLog,
                    reversalManifests = listOf(reversalBundle.manifest),
                    erpTrialBalance = null,
                )
            }.code,
        )

        // 2) Unflipped reversal polarity in ERP (3x net balance instead of 1x) caught across ALL accounts!
        val unflippedTb = origBundle.manifest.trialBalanceVector.map { (acct, net) -> ErpTrialBalanceEntry(acct, net * 3L) }
        val reconUnflipped = SbsTransferProtocol.reconcilePostingLog(
            originalManifest = origBundle.manifest,
            erpPostingLog = postReversalLog,
            reversalManifests = listOf(reversalBundle.manifest),
            erpTrialBalance = unflippedTb,
        )
        assertEquals(SbsReconcileStatus.ACTION_REQUIRED, reconUnflipped.status)
        assertEquals(origBundle.manifest.trialBalanceVector.size, reconUnflipped.tbAccountDrifts.size)

        // 3) PENDING (미결전표) row blocks clean sign-off even when POSTED rows exist.
        val withPendingLog = postReversalLog + ErpPostingLogRow(
            "YL-PEND-99",
            businessDate,
            ErpVoucherStatus.PENDING,
            origBundle.manifest.vouchers[0].debitKrw,
            origBundle.manifest.vouchers[0].creditKrw,
            origBundle.manifest.vouchers[0].lineCount,
            origBundle.manifest.vouchers[0].taggedMemo20ByteSafe,
        )
        val cleanTb = origBundle.manifest.trialBalanceVector.map { (acct, net) -> ErpTrialBalanceEntry(acct, net) }
        val reconPending = SbsTransferProtocol.reconcilePostingLog(
            originalManifest = origBundle.manifest,
            erpPostingLog = withPendingLog,
            reversalManifests = listOf(reversalBundle.manifest),
            erpTrialBalance = cleanTb,
        )
        assertEquals(SbsReconcileStatus.ACTION_REQUIRED, reconPending.status)
        assertEquals(1, reconPending.pendingUnapprovedTags.size)

        // 4) Post-import ₩1,000 ERP amount edit caught cleanly.
        val editedLog = postReversalLog.mapIndexed { idx, row ->
            if (idx == 0) row.copy(debitKrw = row.debitKrw + 1_000L, creditKrw = row.creditKrw + 1_000L) else row
        }
        val reconEdited = SbsTransferProtocol.reconcilePostingLog(
            originalManifest = origBundle.manifest,
            erpPostingLog = editedLog,
            reversalManifests = listOf(reversalBundle.manifest),
            erpTrialBalance = cleanTb,
        )
        assertEquals(SbsReconcileStatus.ACTION_REQUIRED, reconEdited.status)
        assertTrue(reconEdited.fieldMismatches.any { it.debitVarianceKrw == 1_000L })

        // 5) Multi-round same-day reversals increment [FR261206-0006...] without collision, and colliding manifests fail closed.
        val round2Rev = SbsTransferProtocol.generateContraReversalBatch(
            reversalBatchId = "SBS-20261206-REV02",
            originalBundle = origBundle,
            duplicateDetails = reconDup.duplicateDetails.take(1),
            masterSnapshot = master,
            existingReversalManifests = listOf(reversalBundle.manifest),
            nowUtc = Instant.parse("2026-12-06T08:06:00Z"),
        )
        assertEquals("[FR261206-0006]", round2Rev.manifest.vouchers[0].shortRefTag)
        assertEquals(
            "ERR_REVERSAL_TAG_COLLISION",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.reconcilePostingLog(
                    originalManifest = origBundle.manifest,
                    erpPostingLog = postReversalLog,
                    reversalManifests = listOf(reversalBundle.manifest, reversalBundle.manifest),
                    erpTrialBalance = cleanTb,
                )
            }.code,
        )

        // 6) Clean balanced 역분개 + verified ₩0 TB parity -> RECONCILED_CLEAN + UTC watermark stamped!
        val finalWatermarkUtc = Instant.parse("2026-12-06T08:15:00Z")
        val reconFinal = sbsService.reconcileAndStampWatermark(
            originalManifest = origBundle.manifest,
            erpPostingLog = postReversalLog,
            reversalManifests = listOf(reversalBundle.manifest),
            erpTrialBalance = cleanTb,
            nowUtc = finalWatermarkUtc,
        )
        assertEquals(SbsReconcileStatus.RECONCILED_CLEAN, reconFinal.status)
        assertEquals(5, reconFinal.resolvedDuplicateCount)
        assertTrue(reconFinal.unresolvedDuplicateTags.isEmpty())
        assertEquals(0L, reconFinal.netDebitDriftKrw)
        assertTrue(reconFinal.tbVerified)
        assertTrue(reconFinal.tbAccountDrifts.isEmpty())
        assertEquals(finalWatermarkUtc, reconFinal.watermarkStampedUtc)
    }

    // =========================================================================
    // 3. GENERIC READ-ONLY PLANT-INGEST ADAPTER (CS-006 / IN07B + EX-H04)
    // =========================================================================

    @Test
    fun test09PlantIngestNormalizesAll4ReadOnlyFormatsIdempotentlyIntoPg18Staging() {
        val ts1 = Instant.parse("2026-12-06T01:00:00Z")
        val ts2 = Instant.parse("2026-12-06T02:00:00Z")
        val ts3 = Instant.parse("2026-12-06T03:00:00Z")
        val ts4 = Instant.parse("2026-12-06T04:00:00Z")

        // Format 1: CSV (CP949 flat file)
        val csvPayload = """
            work_order_no,plant_code,line_code,occurred_on,attributed_period,item_id,lot_id,parent_lot_id,movement_kind,qty_minor,unit_code,unit_scale,scrap_qty_minor,material_cost_krw,labor_cost_krw,overhead_cost_krw
            WO-2026-001,PLT-ANSAN,L1,2026-11-10,2026-11,SKU-BOLT-10,LOT-FG-001,LOT-RM-001,FINISHED_GOODS_RECEIPT,1000,EA,0,15,1200000,350000,150000
            WO-2026-001,PLT-ANSAN,L1,2026-11-10,2026-11,SKU-STEEL-1,LOT-RM-001,,MATERIAL_ISSUE,5000,KG,2,0,1200000,0,0
        """.trimIndent().toByteArray(Sw00LocalPiiScrubber.CP949)
        val csvRes = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(
                entityId = entityPlant,
                batchId = "PLT-BATCH-CSV-01",
                inputFormat = PlantInputFormat.CSV,
                transportVerb = "READ_ONLY_FILE",
                sourceUri = "plant/drops/ansan_20261110.csv",
                payloadBytes = csvPayload,
                ingestedAtUtc = ts1,
            ),
        )
        assertEquals(PlantIngestStatus.STAGED, csvRes.status)
        assertEquals(SourceChannel.EXTERNAL_SYSTEM_SNAPSHOT_READ, csvRes.sourceChannel)
        assertEquals(2, csvRes.rows.size)
        assertEquals(2_900_000L, csvRes.totalCogsKrw)

        // Format 2: SFTP_BATCH with SHA-256 drop verification + mismatch check
        val sftpPayload = """
            work_order_no,plant_code,line_code,occurred_on,item_id,lot_id,movement_kind,qty_minor,unit_code,unit_scale,material_cost_krw,labor_cost_krw,overhead_cost_krw
            WO-2026-002,PLT-HWASEONG,L2,2026-11-11,SKU-CAP-20,LOT-FG-002,FINISHED_GOODS_RECEIPT,2500,EA,0,800000,200000,100000
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val sftpSha = CanonicalJson.sha256Tagged(sftpPayload)
        assertEquals(
            "ERR_PLANT_DROP_CHECKSUM_MISMATCH",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(
                    PlantIngestRequest(
                        entityId = entityPlant,
                        batchId = "PLT-BATCH-SFTP-BAD",
                        inputFormat = PlantInputFormat.SFTP_BATCH,
                        transportVerb = "SFTP_PULL_READONLY",
                        sourceUri = "sftp://plant-edge/readonly/drop_02.csv",
                        payloadBytes = sftpPayload,
                        expectedDropSha256 = "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    ),
                )
            }.code,
        )
        val sftpRes = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(
                entityId = entityPlant,
                batchId = "PLT-BATCH-SFTP-01",
                inputFormat = PlantInputFormat.SFTP_BATCH,
                transportVerb = "SFTP_PULL_READONLY",
                sourceUri = "sftp://plant-edge/readonly/drop_02.csv",
                payloadBytes = sftpPayload,
                expectedDropSha256 = sftpSha,
                ingestedAtUtc = ts2,
            ),
        )
        assertEquals(PlantIngestStatus.STAGED, sftpRes.status)
        assertEquals(1_100_000L, sftpRes.totalCogsKrw)

        // Format 3: REST_JSON (HTTP GET read-only with exact ScaledDecimal {v, scale})
        val restJson = """
            {
              "plant_code": "PLT-PYEONGTAEK",
              "records": [
                {
                  "work_order_no": "WO-2026-003",
                  "line_code": "L3",
                  "occurred_on": "2026-11-12",
                  "item_id": "SKU-RESIN-05",
                  "lot_id": "LOT-FG-003",
                  "parent_lot_id": "LOT-RM-009",
                  "movement_kind": "WIP_CONSUME",
                  "qty_scaled": { "v": "12550", "scale": 2 },
                  "unit_code": "KG",
                  "scrap_qty_minor": 50,
                  "material_cost_krw": 4500000,
                  "labor_cost_krw": 750000,
                  "overhead_cost_krw": 250000,
                  "total_cogs_krw": 5500000
                }
              ]
            }
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val restRes = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(
                entityId = entityPlant,
                batchId = "PLT-BATCH-REST-01",
                inputFormat = PlantInputFormat.REST_JSON,
                transportVerb = "GET",
                sourceUri = "https://mes-readonly.internal/api/v1/lots/snapshot",
                payloadBytes = restJson,
                ingestedAtUtc = ts3,
            ),
        )
        assertEquals(PlantIngestStatus.STAGED, restRes.status)
        assertEquals(12_550L, restRes.rows[0].qtyMinor)
        assertEquals(2.toShort(), restRes.rows[0].unitScale)
        assertEquals(5_500_000L, restRes.totalCogsKrw)

        // Format 4: OPC_UA_JSON (ReadResponse with ns=2;s=... NodeIds)
        val opcUaJson = """
            {
              "messageType": "ReadResponse",
              "plantCode": "PLT-CHEONAN",
              "messages": [
                {
                  "payload": {
                    "ns=2;s=Line4.work_order_no": { "Value": "WO-2026-004" },
                    "ns=2;s=Line4.line_code": { "Value": "L4" },
                    "ns=2;s=Line4.occurred_on": { "Value": "2026-11-13" },
                    "ns=2;s=Line4.item_id": { "Value": "SKU-PACK-99" },
                    "ns=2;s=Line4.lot_id": { "Value": "LOT-FG-004" },
                    "ns=2;s=Line4.movement_kind": { "Value": "FINISHED_GOODS_RECEIPT" },
                    "ns=2;s=Line4.qty_minor": { "Value": { "v": "8000", "scale": 0 } },
                    "ns=2;s=Line4.unit_code": { "Value": "EA" },
                    "ns=2;s=Line4.material_cost_krw": { "Value": 2100000 },
                    "ns=2;s=Line4.labor_cost_krw": { "Value": 400000 },
                    "ns=2;s=Line4.overhead_cost_krw": { "Value": 200000 }
                  }
                }
              ]
            }
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val opcRes = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(
                entityId = entityPlant,
                batchId = "PLT-BATCH-OPCUA-01",
                inputFormat = PlantInputFormat.OPC_UA_JSON,
                transportVerb = "OPCUA_READ_ONLY",
                sourceUri = "opc.tcp://edge-gateway.internal:4840/readonly/snapshot",
                payloadBytes = opcUaJson,
                ingestedAtUtc = ts4,
            ),
        )
        assertEquals(PlantIngestStatus.STAGED, opcRes.status)
        assertEquals(2_700_000L, opcRes.totalCogsKrw)
        assertEquals("LOT-FG-004", opcRes.rows[0].lotId)
        assertEquals(ts4, opcRes.watermarkStampedUtc)

        // Idempotent replay of exact same batch returns IDEMPOTENT_REPLAY with zero duplicate rows.
        val replayRes = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(
                entityId = entityPlant,
                batchId = "PLT-BATCH-OPCUA-01",
                inputFormat = PlantInputFormat.OPC_UA_JSON,
                transportVerb = "OPCUA_READ_ONLY",
                sourceUri = "opc.tcp://edge-gateway.internal:4840/readonly/snapshot",
                payloadBytes = opcUaJson,
                ingestedAtUtc = ts4,
            ),
        )
        assertEquals(PlantIngestStatus.IDEMPOTENT_REPLAY, replayRes.status)
        assertEquals(opcRes.ingestUuid, replayRes.ingestUuid)

        // Conflicting payload on same batchId fails closed.
        val modifiedOpc = String(opcUaJson, StandardCharsets.UTF_8).replace("2100000", "2100001").toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_PLANT_BATCH_CONFLICT",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(
                    PlantIngestRequest(
                        entityId = entityPlant,
                        batchId = "PLT-BATCH-OPCUA-01",
                        inputFormat = PlantInputFormat.OPC_UA_JSON,
                        transportVerb = "OPCUA_READ_ONLY",
                        sourceUri = "opc.tcp://edge-gateway.internal:4840/readonly/snapshot",
                        payloadBytes = modifiedOpc,
                    ),
                )
            }.code,
        )

        // Floating-point quantity/cost fails closed (ERR_FLOAT_FORBIDDEN).
        val floatRest = """
            { "records": [{ "work_order_no": "WO-FL", "occurred_on": "2026-11-13", "item_id": "SKU-1", "lot_id": "L1", "qty_minor": 12.5, "material_cost_krw": 1000 }] }
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_FLOAT_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(
                    PlantIngestRequest(entityPlant, "PLT-FLOAT-1", PlantInputFormat.REST_JSON, "GET", "https://mes/r", floatRest),
                )
            }.code,
        )

        // Verify persisted PostgreSQL 18 counts (4 batches, 5 staging rows) & UTC watermark.
        writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entityPlant.value)
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.plant_ingest_batch WHERE entity_id = ?").use { ps ->
                ps.setString(1, entityPlant.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(4, rs.getInt(1))
                }
            }
            conn.prepareStatement("SELECT COUNT(*), SUM(total_cogs_krw) FROM onboarding.plant_cogs_lot_staging WHERE entity_id = ?").use { ps ->
                ps.setString(1, entityPlant.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(5, rs.getInt(1))
                    assertEquals(2_900_000L + 1_100_000L + 5_500_000L + 2_700_000L, rs.getLong(2))
                }
            }
            conn.prepareStatement("SELECT synced_through_ts FROM public.mirror_sync_watermark WHERE entity_id = ? AND subledger_domain = 'IN07B_PLANT_COGS'").use { ps ->
                ps.setString(1, entityPlant.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(ts4, rs.getTimestamp(1).toInstant())
                }
            }
        }
    }

    @Test
    fun test10PlantExH04HardBlocksAllMachineWriteControlAndPlcMesWritebackAttempts() {
        val blockedEntity = EntityId("ENT_PLANT_EXH04")
        val cleanCsv = "work_order_no,occurred_on,item_id,lot_id,movement_kind,qty_minor,material_cost_krw\nWO-1,2026-11-15,SKU-1,L1,MATERIAL_ISSUE,10,1000\n"
            .toByteArray(StandardCharsets.UTF_8)

        val hostileRequests = listOf(
            // 1. HTTP POST / PUT writeback
            PlantIngestRequest(blockedEntity, "H-1", PlantInputFormat.REST_JSON, "POST", "https://mes.internal/api/v1/lots", """{"records":[]}""".toByteArray()),
            PlantIngestRequest(blockedEntity, "H-2", PlantInputFormat.REST_JSON, "PUT", "https://mes.internal/api/v1/lots", """{"records":[]}""".toByteArray()),
            // 2. SFTP write/upload
            PlantIngestRequest(blockedEntity, "H-3", PlantInputFormat.SFTP_BATCH, "SFTP_PUT", "sftp://plant/inbound/cmd.csv", cleanCsv),
            // 3. OPC-UA WriteRequest / CallMethodRequest verb & messageType
            PlantIngestRequest(blockedEntity, "H-4", PlantInputFormat.OPC_UA_JSON, "OPCUA_WRITE", "opc.tcp://plc:4840/nodes", """{"messageType":"WriteRequest","nodes":[]}""".toByteArray()),
            PlantIngestRequest(
                blockedEntity,
                "H-5",
                PlantInputFormat.OPC_UA_JSON,
                "OPCUA_READ_ONLY",
                "opc.tcp://plc:4840/nodes",
                """{"messageType":"WriteRequest","messages":[{"nodeId":"ns=2;s=Line1.RPM","writeValue":1800}]}""".toByteArray(),
            ),
            PlantIngestRequest(
                blockedEntity,
                "H-6",
                PlantInputFormat.OPC_UA_JSON,
                "OPCUA_READ_ONLY",
                "opc.tcp://plc:4840/nodes",
                """{"messageType":"CallMethodRequest","messages":[{"method":"start_machine"}]}""".toByteArray(),
            ),
            // 4. Disguised REST GET carrying PLC setpoint / MES writeback / actuator command inside JSON
            PlantIngestRequest(
                blockedEntity,
                "H-7",
                PlantInputFormat.REST_JSON,
                "GET",
                "https://mes.internal/api/v1/snapshot",
                """{"records":[{"work_order_no":"WO-1","setpoint":220,"plc_write":true}]}""".toByteArray(),
            ),
            PlantIngestRequest(
                blockedEntity,
                "H-8",
                PlantInputFormat.REST_JSON,
                "GET",
                "https://mes.internal/api/v1/snapshot",
                """{"operation":"MES_WRITEBACK","records":[{"work_order_no":"WO-1"}]}""".toByteArray(),
            ),
            // 5. Disguised flat CSV containing PLC write / recipe_push command
            PlantIngestRequest(
                blockedEntity,
                "H-9",
                PlantInputFormat.CSV,
                "READ_ONLY_FILE",
                "plant/drop.csv",
                "work_order_no,command\nWO-1,recipe_push:oven_temp=240\n".toByteArray(),
            ),
            // 6. Request metadata carrying actuator / emergency_stop
            PlantIngestRequest(
                blockedEntity,
                "H-10",
                PlantInputFormat.REST_JSON,
                "GET",
                "https://mes.internal/api/v1/snapshot",
                """{"records":[]}""".toByteArray(),
                requestMetadata = mapOf("action" to "emergency_stop"),
            ),
        )

        for (req in hostileRequests) {
            val err = assertFailsWith<OnboardingError>("Expected EX-H04 hard block on ${req.batchId}") {
                plantService.ingestReadOnlyBatch(req)
            }
            assertEquals("ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN", err.code, "Wrong error code on ${req.batchId}")
        }

        // Prove ZERO rows entered PG18 staging tables for any blocked EX-H04 attempt.
        writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, blockedEntity.value)
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.plant_ingest_batch WHERE entity_id = ?").use { ps ->
                ps.setString(1, blockedEntity.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(0, rs.getInt(1))
                }
            }
            conn.prepareStatement("SELECT COUNT(*) FROM onboarding.plant_cogs_lot_staging WHERE entity_id = ?").use { ps ->
                ps.setString(1, blockedEntity.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertEquals(0, rs.getInt(1))
                }
            }
        }
    }

    // =========================================================================
    // 4. BLIND QA REGRESSION SUITE (PROVES ALL 5B / 10M / 4m REMEDIATIONS)
    // =========================================================================

    @Test
    fun test11BlindQaSw00RegressionsCoverXlsxXmlPiiAirLockCreditNotesAndWorkflows() {
        val qaEmail = "audit.qa" + "\u0040" + "hanbit-test.example"

        // B-1: Uppercase ZIP paths, docProps/core.xml, threadedComments split runs, persons.xml, pivotCache, secondary lookup sheet.
        val hostileXlsx = buildRawZip(
            mapOf(
                "XL/WORKBOOK.XML" to """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/><sheet name="Journal" sheetId="2" r:id="rId2"/><sheet name="StaffLookup" sheetId="3" r:id="rId3"/></sheets></workbook>""",
                "xl/_rels/workbook.xml.rels" to """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/></Relationships>""",
                "docProps/core.xml" to """<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>박은비</dc:creator><cp:lastModifiedBy>김철수 $qaEmail</cp:lastModifiedBy></cp:coreProperties>""",
                "xl/threadedComments/threadedComment1.xml" to """<?xml version="1.0" encoding="UTF-8"?><ThreadedComments xmlns="http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments"><threadedComment id="1"><text><r><t>850412-</t></r><r><t>1234567 확인</t></r></text></threadedComment></ThreadedComments>""",
                "xl/persons/person.xml" to """<?xml version="1.0" encoding="UTF-8"?><personList><person displayName="최영희"><displayName>최영희</displayName></person></personList>""",
                "xl/pivotCache/pivotCacheDefinition1.xml" to """<?xml version="1.0" encoding="UTF-8"?><pivotCacheDefinition><cacheFields><cacheField name="memo"><sharedItems><s v="지급자 박은비 010-9999-8888"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>""",
                // m-1: Sheet 1 is a summary cover sheet; Sheet 2 is the actual journal with omitted `r` cell attributes!
                "xl/worksheets/sheet1.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c t="inlineStr"><is><t>요약 표지 담당자 박은비</t></is></c></row></sheetData></worksheet>""",
                "xl/worksheets/sheet2.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
                    <row r="1"><c t="inlineStr"><is><t>일자</t></is></c><c t="inlineStr"><is><t>순번</t></is></c><c t="inlineStr"><is><t>계정코드</t></is></c><c t="inlineStr"><is><t>거래처코드</t></is></c><c t="inlineStr"><is><t>차변금액</t></is></c><c t="inlineStr"><is><t>대변금액</t></is></c><c t="inlineStr"><is><t>적요</t></is></c></row>
                    <row r="2"><c t="inlineStr"><is><t>46331.0</t></is></c><c t="inlineStr"><is><t>S2-01</t></is></c><c t="inlineStr"><is><t>50100</t></is></c><c t="inlineStr"><is><t>V100</t></is></c><c><v>1000000</v></c><c><v>0</v></c><c t="inlineStr"><is><t>매입 정상</t></is></c></row>
                    <row r="3"><c t="inlineStr"><is><t>46331.0</t></is></c><c t="inlineStr"><is><t>S2-01</t></is></c><c t="inlineStr"><is><t>25100</t></is></c><c t="inlineStr"><is><t>V100</t></is></c><c><v>0</v></c><c><v>1000000</v></c><c t="inlineStr"><is><t>매입 정상</t></is></c></row>
                </sheetData></worksheet>""",
                // B-1: Secondary lookup sheet with person & bank columns (no ledger headers).
                "xl/worksheets/sheet3.xml" to """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
                    <row r="1"><c r="A1" t="inlineStr"><is><t>담당자</t></is></c><c r="B1" t="inlineStr"><is><t>계좌번호</t></is></c></row>
                    <row r="2"><c r="A2" t="inlineStr"><is><t>이민호</t></is></c><c r="B2" t="inlineStr"><is><t>123456-01-123456</t></is></c></row>
                </sheetData></worksheet>""",
            ),
        )
        val scrubbedXlsx = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("hostile_multi.xlsx", hostileXlsx), localSalt, entitySw00)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(scrubbedXlsx)
        // Verify m-1: normalizer skips Sheet 1 cover page and parses Sheet 2 with omitted cell `r` attributes and `.0` Excel serial date.
        val normMultiSheet = Sw00ErpNormalizer.normalizeScrubbedArtifact(scrubbedXlsx)
        assertEquals(2, normMultiSheet.lines.size)
        assertEquals(LocalDate.of(2026, 11, 5), normMultiSheet.lines[0].postingDate)

        // B-1 / B-3: XML character-entity-encoded RRN bypass inside forged XML caught by DOM air-lock scanner!
        val entityEncodedXml = """<?xml version="1.0" encoding="UTF-8"?><TaxInvoices><TaxInvoice><DescriptionText>&#56;&#53;0412-1234567</DescriptionText></TaxInvoice></TaxInvoices>"""
            .toByteArray(StandardCharsets.UTF_8)
        val forgedXmlCertId = UUID.randomUUID()
        val forgedXmlScanId = UUID.randomUUID()
        val now = Instant.parse("2026-12-06T09:00:00Z")
        val forgedXmlSha = Sw00LocalPiiScrubber.computeCertificateSha256(
            forgedXmlCertId, entitySw00, forgedXmlScanId, Sw00InputFormat.XML, Sw00ErpProfile.DOUZONE,
            CanonicalJson.sha256Tagged(entityEncodedXml), CanonicalJson.sha256Tagged(entityEncodedXml),
            emptyMap(), 0, 0, "PIPA_58_2_LOCAL_ZERO_PII", now,
        )
        assertEquals(
            "ERR_SW00_UNREDACTED_PII_LEAK",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
                        Sw00ScrubbedArtifact(
                            fileName = "forged.xml",
                            inputFormat = Sw00InputFormat.XML,
                            detectedEncoding = "UTF-8",
                            nulBytesStripped = 0,
                            scrubbedBytes = entityEncodedXml,
                            certificate = Sw00ZeroPiiCertificate(
                                forgedXmlCertId, entitySw00, forgedXmlScanId, Sw00InputFormat.XML, Sw00ErpProfile.DOUZONE,
                                CanonicalJson.sha256Tagged(entityEncodedXml), CanonicalJson.sha256Tagged(entityEncodedXml),
                                emptyMap(), 0, 0, "PIPA_58_2_LOCAL_ZERO_PII", forgedXmlSha, now,
                            ),
                        ),
                    ),
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }.code,
        )

        // B-2: KB 6-2-6, IBK 3-6-2-3, space-separated RRN, inline 지급자, unhyphenated sole-prop, banner PII not hijacking header, corporate BizNo with bare "개인" preserved.
        val b2Csv = """
            주식회사 한빛 원장 (대표자 김철수 850412 1234567)
            회계일자,전표번호,계정코드,거래처코드,차변금액,대변금액,적요
            2026-11-05,B2-1,50100,V100,100000,0,"지급자 박은비 KB 123456-01-123456 IBK 010-123456-01-012 개인사업자 2140955123"
            2026-11-05,B2-1,25100,V100,0,100000,"개인경비 정산 법인사업자 120-81-44556"
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val b2Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("b2.csv", b2Csv), localSalt, entitySw00)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(b2Art)
        val b2Text = String(b2Art.scrubbedBytes, StandardCharsets.UTF_8)
        for (leaked in listOf("김철수", "850412 1234567", "박은비", "123456-01-123456", "010-123456-01-012", "2140955123")) {
            assertFalse(b2Text.contains(leaked), "B-2 PII '$leaked' leaked in scrubbed CSV")
        }
        assertTrue(b2Text.contains("120-81-44556"), "Corporate BizNo must survive bare '개인' word in memo")
        val b2Norm = Sw00ErpNormalizer.normalizeScrubbedArtifact(b2Art)
        assertEquals(2, b2Norm.lines.size)

        // B-3: Certificate metadata tampering (mismatched format / invalid pipaBasis / mismatched redaction sum) fails closed.
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(b2Art.copy(inputFormat = Sw00InputFormat.TSV))
            }.code,
        )
        val badBasisSha = Sw00LocalPiiScrubber.computeCertificateSha256(
            b2Art.certificate.certId, entitySw00, b2Art.certificate.scanId, Sw00InputFormat.CSV, b2Art.certificate.erpProfile,
            b2Art.certificate.inputSha256, b2Art.certificate.scrubbedOutputSha256,
            b2Art.certificate.redactionCountsByKind, b2Art.certificate.totalRedactions, 0, "INVALID_BASIS", b2Art.certificate.issuedAtUtc,
        )
        assertEquals(
            "ERR_SW00_CERT_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    b2Art.copy(certificate = b2Art.certificate.copy(pipaBasis = "INVALID_BASIS", certificateSha256 = badBasisSha)),
                )
            }.code,
        )

        // M-1: Negative amended Hometax XML credit note preserves VAT leg with non-negative opposite DR/CR & positive WF13 exposure; strict date rejects 2026-02-30.
        assertNull(Sw00ErpNormalizer.parseFlexibleDate("2026-02-30"))
        assertEquals(LocalDate.of(2026, 3, 5), Sw00ErpNormalizer.parseFlexibleDate("2026-3-5"))
        val negCreditXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <TaxInvoices>
              <TaxInvoice>
                <IssueID>HTX-NEG-001</IssueID>
                <IssueDate>2026-10-15</IssueDate>
                <SupplyDate>2026-10-15</SupplyDate>
                <InvoicerPartyID>120-81-44556</InvoicerPartyID>
                <AmendmentCode>02</AmendmentCode>
                <ChargeTotalAmount>-1000000</ChargeTotalAmount>
                <TaxTotalAmount>-100000</TaxTotalAmount>
                <GrandTotalAmount>-1100000</GrandTotalAmount>
                <DescriptionText>단가조정 마이너스 수정세금계산서</DescriptionText>
              </TaxInvoice>
            </TaxInvoices>
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val negArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("neg_credit.xml", negCreditXml), localSalt, entitySw00)
        val negNorm = Sw00ErpNormalizer.normalizeScrubbedArtifact(negArt)
        assertEquals(3, negNorm.lines.size, "Negative credit note must preserve AP, Supply, and VAT legs")
        assertTrue(negNorm.lines.all { it.debitKrw >= 0L && it.creditKrw >= 0L })
        assertEquals(0L, negNorm.lines.sumOf { it.debitKrw - it.creditKrw })
        val negRes = Sw00FreeScanAnalyzer.analyze(negArt)
        val wf13 = negRes.findings.first { it.workflowCode == "WF13_AMENDED_ETAX_DATING_TRAP" }
        assertEquals(10_000L, wf13.amountKrw)

        // M-2: Cross-tier dedup (Tier 1 excludes same doc from Tier 3) & offsetting per-voucher imbalances force BouncerTier.RED.
        val crossTierAndOffsetCsv = """
            회계일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요,증빙구분,가맹점업종,승인시각,특수관계여부,이사회승인
            2026-11-08,BOTH-T1-T3,81300,접대비,REL-GOLF,450000,0,특수관계 골프장 결제,법인카드,골프장,23:30,Y,N
            2026-11-08,BOTH-T1-T3,25300,미지급금,REL-GOLF,0,450000,특수관계 골프장 결제,법인카드,골프장,23:30,Y,N
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val crossArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("cross_tier.csv", crossTierAndOffsetCsv), localSalt, entitySw00)
        val crossRes = Sw00FreeScanAnalyzer.analyze(crossArt)
        assertEquals(450_000L, crossRes.tier1SettledHardWonKrw)
        assertEquals(0L, crossRes.tier3ControlExposureKrw, "Tier 1 document must not be double-counted in Tier 3")

        val offsettingImbalanceCsv = """
            회계일자,전표번호,계정코드,거래처코드,차변금액,대변금액,적요
            2026-11-10,OFF-1,50100,V100,200000,0,불균형1
            2026-11-10,OFF-1,25100,V100,0,100000,불균형1
            2026-11-10,OFF-2,50100,V100,100000,0,불균형2
            2026-11-10,OFF-2,25100,V100,0,200000,불균형2
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val offArt = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("offset_unbal.csv", offsettingImbalanceCsv), localSalt, entitySw00)
        val offBouncer = Sw00FreeScanAnalyzer.evaluateBouncer(Sw00ErpNormalizer.normalizeScrubbedArtifact(offArt))
        assertEquals(0L, offBouncer.trialBalanceDriftKrw)
        assertEquals(BouncerTier.RED, offBouncer.tier, "Offsetting per-voucher imbalances must force BouncerTier.RED")
        assertTrue(offBouncer.reasons.any { it.startsWith("UNBALANCED_VOUCHERS:2") })

        // M-3: WF16 groups shared bankTxRef & detects blank-ref GL cash row; WF32 emits SPLIT even when 1 tx is individually flagged.
        val m3Csv = """
            회계일자,전표번호,계정코드,계정과목,거래처코드,차변금액,대변금액,적요,증빙구분,은행거래번호,가맹점업종,승인시각
            2026-11-13,GL-GRP-1,25100,외상매입금,V1,300000,0,분할출금1,TAX_INVOICE,BNK-SHARED,,
            2026-11-13,GL-GRP-1,10300,보통예금,V1,0,300000,분할출금1,TAX_INVOICE,BNK-SHARED,,
            2026-11-13,GL-GRP-2,25100,외상매입금,V1,200000,0,분할출금2,TAX_INVOICE,BNK-SHARED,,
            2026-11-13,GL-GRP-2,10300,보통예금,V1,0,200000,분할출금2,TAX_INVOICE,BNK-SHARED,,
            2026-11-13,GL-UNREF,25100,외상매입금,V2,150000,0,은행참조누락,TAX_INVOICE,,,
            2026-11-13,GL-UNREF,10300,보통예금,V2,0,150000,은행참조누락,TAX_INVOICE,,,
            2026-11-13,CARD-LATE-1,81300,접대비,M-SPLIT,300000,0,심야1차,법인카드,,일반음식점,23:30
            2026-11-13,CARD-LATE-1,25300,미지급금,M-SPLIT,0,300000,심야1차,법인카드,,일반음식점,23:30
            2026-11-13,CARD-DAY-2,81300,접대비,M-SPLIT,300000,0,주간2차,법인카드,,일반음식점,14:00
            2026-11-13,CARD-DAY-2,25300,미지급금,M-SPLIT,0,300000,주간2차,법인카드,,일반음식점,14:00
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val m3Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("m3_wf16_wf32.csv", m3Csv), localSalt, entitySw00)
        val m3Res = Sw00FreeScanAnalyzer.analyze(
            artifact = m3Art,
            bankStatements = listOf(Sw00BankStatementRow("BNK-SHARED", LocalDate.of(2026, 11, 13), "V1", 0L, 500_000L)),
        )
        // BNK-SHARED (300k + 200k == 500k) ties out cleanly; ONLY blank-ref GL-UNREF (150k) triggers WF16!
        assertEquals(150_000L, m3Res.financialBridge.bankReconVarianceKrw)
        assertTrue(m3Res.findings.any { it.workflowCode == "WF16_BANK_RECON_TIEOUT" && it.sourceDocId == "UNREF_BANK:GL-UNREF" })
        // WF32 flags CARD-LATE-1 (300k) AND emits SPLIT:2026-11-13:M-SPLIT with incremental unflagged amount 300k (total 600k, zero double-count).
        val splitFinding = m3Res.findings.first { it.sourceDocId == "SPLIT:2026-11-13:M-SPLIT" }
        assertEquals(300_000L, splitFinding.amountKrw)
        assertEquals(600_000L, m3Res.tier1SettledHardWonKrw)
    }

    @Test
    fun test12BlindQaSbsRegressionsCoverSecurityReversalsTsvOutboxMasterAndCompositeFks() {
        val businessDate = LocalDate.of(2026, 12, 7)
        val master = buildSampleMasterSnapshot()
        val vouchers = buildBalancedDailyVouchers(businessDate, 2)

        // B-4: Compact token blocking, HTTPS enforcement on Mode-2 API, zero false-positive on "erpapi", and full-width/space memo PII detection.
        assertEquals(
            "ERR_ERP_PORTAL_LOGIN_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                SbsSecurityFirewall.enforceTransportSecurity(
                    SbsTransportConfig(SbsTransportMode.MODE2_OFFICIAL_TOKEN_API, "https://erp.example.com", mapOf("password" to "secret")),
                )
            }.code,
        )
        assertEquals(
            "ERR_CERT_CUSTODY_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                SbsSecurityFirewall.enforceTransportSecurity(
                    SbsTransportConfig(SbsTransportMode.MODE2_OFFICIAL_TOKEN_API, "https://erp.example.com", mapOf("file" to "corp_cert.p12")),
                )
            }.code,
        )
        assertEquals(
            "ERR_LEGACY_DB_ACCESS_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                SbsSecurityFirewall.enforceTransportSecurity(
                    SbsTransportConfig(SbsTransportMode.MODE2_OFFICIAL_TOKEN_API, "postgresql://db.local:5432/erp"),
                )
            }.code,
        )
        assertEquals(
            "ERR_SBS_INSECURE_TRANSPORT_TLS_REQUIRED",
            assertFailsWith<OnboardingError> {
                SbsSecurityFirewall.enforceTransportSecurity(
                    SbsTransportConfig(SbsTransportMode.MODE2_OFFICIAL_TOKEN_API, "http://erpapi.example.com/v1", mapOf("API_CERT_KEY" to "TOK")),
                )
            }.code,
        )
        // Legitimate HTTPS Mode-2 URL containing "erpapi" must NOT false-positive on RPA check!
        SbsSecurityFirewall.enforceTransportSecurity(
            SbsTransportConfig(SbsTransportMode.MODE2_OFFICIAL_TOKEN_API, "https://erpapi.example.com/v1", mapOf("API_CERT_KEY" to "TOK", "COM_CODE" to "1001")),
        )
        for (badMemo in listOf("전각 ８８０３１５－２３４５６７８", "공백 850412 1234567", "전화 ０１０－４８２１－９９３４")) {
            assertEquals(
                "ERR_RAW_PII_IN_VOUCHER_MEMO",
                assertFailsWith<OnboardingError> {
                    SbsSecurityFirewall.assertZeroRawPiiInMemo(badMemo, "qa")
                }.code,
            )
        }

        // M-5: Leading-whitespace formula neutralization, SAP B1 DTW TSV CR/LF/TAB sanitization, and GENERIC_KR_ERP coverage (m-4).
        assertEquals("'  =CMD|calc", SbsTransferProtocol.neutralizeFormulaInjection("  =CMD|calc"))
        val tsvControlVoucher = vouchers[0].copy(
            headerMemo = "헤더\t탭주입\r\n개행",
            lines = vouchers[0].lines.map { it.copy(lineMemo = "라인\t탭\n개행") },
        )
        val sapSanitized = SbsTransferProtocol.exportDailyBatch(
            "SBS-SAP-SANITIZE", entitySbs, businessDate, SbsErpProfile.SAP_B1_DTW, SbsFileEncoding.UTF8_BOM,
            listOf(tsvControlVoucher), master.copy(erpProfile = SbsErpProfile.SAP_B1_DTW),
        )
        val ojdtRows = String(sapSanitized.files[0].bytes, StandardCharsets.UTF_8).removePrefix("\uFEFF").trim().split("\r\n")
        val jdt1Rows = String(sapSanitized.files[1].bytes, StandardCharsets.UTF_8).removePrefix("\uFEFF").trim().split("\r\n")
        assertEquals(2, ojdtRows.size)
        assertTrue(ojdtRows.all { it.split("\t").size == 7 }, "OJDT TSV must preserve strictly 7 tab-delimited columns")
        assertEquals(4, jdt1Rows.size)
        assertTrue(jdt1Rows.all { it.split("\t").size == 9 }, "JDT1 TSV must preserve strictly 9 tab-delimited columns")

        val genericMaster = master.copy(erpProfile = SbsErpProfile.GENERIC_KR_ERP)
        val genericBundle = SbsTransferProtocol.exportDailyBatch(
            "SBS-GENERIC-01", entitySbs, businessDate, SbsErpProfile.GENERIC_KR_ERP, SbsFileEncoding.UTF8_BOM, vouchers, genericMaster,
        )
        SbsTransferProtocol.verifyBatchSeal(genericBundle.manifest, genericBundle.files)
        assertTrue(genericBundle.files[0].fileName.endsWith("_generic_kr_erp.csv"))

        // M-4: Multi-round same-day reversals for SAME tag have distinct idempotency keys & tampered existing reversal manifest fails seal check.
        val dupForFirst = listOf(SbsDuplicateDetail(genericBundle.manifest.vouchers[0].shortRefTag, 3, 2, 0, 1, listOf("E2"), genericBundle.manifest.vouchers[0].debitKrw))
        val revRound1 = SbsTransferProtocol.generateContraReversalBatch("SBS-M4-REV1", genericBundle, dupForFirst, genericMaster)
        val revRound2 = SbsTransferProtocol.generateContraReversalBatch("SBS-M4-REV2", genericBundle, dupForFirst, genericMaster, existingReversalManifests = listOf(revRound1.manifest))
        assertTrue(
            revRound1.manifest.vouchers[0].voucherIdempotencyKey != revRound2.manifest.vouchers[0].voucherIdempotencyKey,
            "Multi-round same-day reversals for same original tag must have distinct idempotency keys",
        )
        assertEquals(
            "ERR_BATCH_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.generateContraReversalBatch(
                    "SBS-M4-REV-TAMPER", genericBundle, dupForFirst, genericMaster,
                    existingReversalManifests = listOf(revRound1.manifest.copy(totalDebitKrw = revRound1.manifest.totalDebitKrw + 1L)),
                )
            }.code,
        )

        // M-7: Single-post OVER_REVERSED, duplicate TB account, duplicate filename in verifyBatchSeal, cross-tenant master, empty CC/VAT master sets.
        val singlePostedLog = genericBundle.manifest.vouchers.mapIndexed { i, v ->
            ErpPostingLogRow("ERP-S-$i", v.postingDate, ErpVoucherStatus.POSTED, v.debitKrw, v.creditKrw, v.lineCount, v.taggedMemo20ByteSafe)
        } + ErpPostingLogRow(
            "ERP-OVERREV-1", revRound1.manifest.vouchers[0].postingDate, ErpVoucherStatus.POSTED,
            revRound1.manifest.vouchers[0].debitKrw, revRound1.manifest.vouchers[0].creditKrw,
            revRound1.manifest.vouchers[0].lineCount, revRound1.manifest.vouchers[0].taggedMemo20ByteSafe,
        )
        val cleanTb = genericBundle.manifest.trialBalanceVector.map { (a, n) -> ErpTrialBalanceEntry(a, n) }
        val overRevReport = SbsTransferProtocol.reconcilePostingLog(
            genericBundle.manifest, singlePostedLog, listOf(revRound1.manifest), cleanTb,
        )
        assertEquals(SbsReconcileStatus.ACTION_REQUIRED, overRevReport.status)
        assertTrue(overRevReport.reversalIssues.any { it.startsWith("OVER_REVERSED:") })

        assertEquals(
            "ERR_SBS_DUPLICATE_TB_ACCOUNT",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.reconcilePostingLog(
                    genericBundle.manifest,
                    singlePostedLog.dropLast(1),
                    erpTrialBalance = cleanTb + cleanTb.first(),
                )
            }.code,
        )
        assertEquals(
            "ERR_BATCH_TAMPER_DETECTED",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.verifyBatchSeal(genericBundle.manifest, listOf(genericBundle.files[0], genericBundle.files[0]))
            }.code,
        )
        assertEquals(
            "ERR_MASTER_SNAPSHOT_TENANT_MISMATCH",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.exportDailyBatch(
                    "SBS-BAD-TENANT", entitySbs, businessDate, SbsErpProfile.DOUZONE, SbsFileEncoding.UTF8_BOM,
                    vouchers, master.copy(entityId = EntityId("ENT_OTHER")),
                )
            }.code,
        )
        assertEquals(
            "ERR_UNMAPPED_MASTER_CODE",
            assertFailsWith<OnboardingError> {
                SbsTransferProtocol.exportDailyBatch(
                    "SBS-EMPTY-CC", entitySbs, businessDate, SbsErpProfile.DOUZONE, SbsFileEncoding.UTF8_BOM,
                    vouchers, master.copy(costCenterCodes = emptySet()),
                )
            }.code,
        )

        // M-6: Cross-tenant outbox & HOLD_UNWIND applied after claim aborts reconcileAndStampWatermark BEFORE advancing watermark!
        val submitRes = writeGate.submit(
            SubmitBundle(
                entityId = entitySbs,
                actor = cfoActor,
                packId = OnboardingSbsIngestModule.PACK_ID_ONBOARDING,
                moduleId = "SBS_TRANSFER",
                recordType = "sbs.daily_batch",
                occurredOn = businessDate,
                attributedPeriod = PeriodId("2026-12"),
                compartmentId = "FINANCE",
                payload = mapOf(
                    "batch_ref" to "SBS-M6-HOLD",
                    "manifest_sha256" to genericBundle.manifest.manifestSha256.removePrefix("sha256:"),
                ),
                queueOutboxExportKey = "SBS-GENERIC-01-KEY",
                queueOutboxChannel = "SBS_ERP_FILE",
            ),
        )
        val claimedOutbox = assertNotNull(writeGate.outboxClaim(entitySbs, "r15-worker-m6"))
        assertEquals(submitRes.outboxId, claimedOutbox.outboxId)
        assertEquals(
            "ERR_OUTBOX_TENANT_MISMATCH",
            assertFailsWith<OnboardingError> {
                sbsService.reconcileAndStampWatermark(
                    originalManifest = genericBundle.manifest,
                    erpPostingLog = singlePostedLog.dropLast(1),
                    outboxClaim = claimedOutbox.copy(entityId = "ENT_WRONG"),
                )
            }.code,
        )
        // Persist genericBundle bound to claimedOutbox, freeze claimedOutbox via HOLD_UNWIND, verify reconcile aborts and watermark does NOT advance to 2026-12-07T23:00:00Z.
        sbsService.persistExportBundle(genericBundle, outboxId = submitRes.outboxId)
        assertTrue(writeGate.outboxHoldUnwind(claimedOutbox.outboxId))
        val futureTs = Instant.parse("2026-12-07T23:00:00Z")
        assertEquals(
            "ERR_OUTBOX_HOLD_UNWIND_FROZEN",
            assertFailsWith<OnboardingError> {
                sbsService.reconcileAndStampWatermark(
                    originalManifest = genericBundle.manifest,
                    erpPostingLog = singlePostedLog.dropLast(1),
                    erpTrialBalance = cleanTb,
                    outboxClaim = claimedOutbox,
                    nowUtc = futureTs,
                )
            }.code,
        )
        writerPool.connection.use { conn ->
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entitySbs.value)
            conn.prepareStatement("SELECT synced_through_ts FROM public.mirror_sync_watermark WHERE entity_id = ? AND subledger_domain = 'SBS_ERP_GL'").use { ps ->
                ps.setString(1, entitySbs.value)
                ps.executeQuery().use { rs ->
                    assertTrue(rs.next())
                    assertTrue(rs.getTimestamp(1).toInstant().isBefore(futureTs), "HOLD_UNWIND abort must never advance watermark")
                }
            }
            // M-10: Composite tenant FK blocks cross-tenant child insert & chk_sbs_parent_by_kind blocks DELTA_RETRY with NULL parent.
            assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sbs_export_voucher (
                        batch_id, entity_id, short_ref_tag, voucher_idempotency_key,
                        posting_date, debit_krw, credit_krw, line_count, is_reversal, tagged_memo_20b_safe
                    ) VALUES (?, 'ENT_CROSS_TENANT', '[FB261207-9999]', 'k', DATE '2026-12-07', 100, 100, 2, FALSE, '[FB261207-9999]')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, genericBundle.manifest.batchId)
                    ps.executeUpdate()
                }
            }
            assertFailsWith<SQLException> {
                conn.prepareStatement(
                    """
                    INSERT INTO onboarding.sbs_export_batch (
                        batch_id, entity_id, business_date, batch_kind, parent_batch_id,
                        erp_profile, encoding_name, voucher_count, line_count, total_debit_krw, total_credit_krw,
                        payload_sha256, manifest_sha256, manifest_json
                    ) VALUES ('SBS-BAD-PARENT', ?, DATE '2026-12-07', 'DELTA_RETRY', NULL,
                              'DOUZONE', 'UTF8_BOM', 1, 2, 100, 100, 'sha256:a', 'sha256:b', '{}'::jsonb)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entitySbs.value)
                    ps.executeUpdate()
                }
            }
        }
    }

    @Test
    fun test13BlindQaPlantRegressionsCoverCompactExH04UnitScaleWraparoundOpcUaCogsAndSftpJson() {
        val qaPlantEntity = EntityId("ENT_PLANT_QA_REG")

        // B-5: Compact separator bypasses (`write-value`, `set point`, `plc-write`, metadata verb `WRITE`, CSV `command` column header).
        val compactBypasses = listOf(
            PlantIngestRequest(qaPlantEntity, "QA-B5-1", PlantInputFormat.REST_JSON, "GET", "https://mes/r", """{"records":[{"work_order_no":"W1","write-value":99}]}""".toByteArray()),
            PlantIngestRequest(qaPlantEntity, "QA-B5-2", PlantInputFormat.REST_JSON, "GET", "https://mes/r", """{"records":[{"work_order_no":"W1","note":"set point 220"}]}""".toByteArray()),
            PlantIngestRequest(qaPlantEntity, "QA-B5-3", PlantInputFormat.REST_JSON, "GET", "https://mes/r", """{"records":[{"work_order_no":"W1"}]}""".toByteArray(), requestMetadata = mapOf("op" to "WRITE")),
            PlantIngestRequest(qaPlantEntity, "QA-B5-4", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/bad_hdr.csv", "work_order_no,command\nW1,START\n".toByteArray()),
        )
        for (req in compactBypasses) {
            assertEquals(
                "ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN",
                assertFailsWith<OnboardingError>("Expected B-5 EX-H04 block on ${req.batchId}") {
                    plantService.ingestReadOnlyBatch(req)
                }.code,
            )
        }

        // M-8: unit_scale = 65536 / 65538 must NOT wrap around via Short narrowing across CSV, REST JSON, and OPC-UA JSON!
        val wrapCsv = "work_order_no,occurred_on,item_id,lot_id,movement_kind,qty_minor,unit_scale,material_cost_krw\nW1,2026-11-15,SKU-1,L1,MATERIAL_ISSUE,10,65538,1000\n".toByteArray()
        assertEquals(
            "ERR_INVALID_UNIT_SCALE",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(PlantIngestRequest(qaPlantEntity, "QA-M8-CSV", PlantInputFormat.CSV, "READ_ONLY_FILE", "plant/w.csv", wrapCsv))
            }.code,
        )
        val wrapRest = """{"records":[{"work_order_no":"W1","occurred_on":"2026-11-15","item_id":"SKU-1","lot_id":"L1","qty_scaled":{"v":"100","scale":65536},"material_cost_krw":1000}]}""".toByteArray()
        assertEquals(
            "ERR_INVALID_UNIT_SCALE",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(PlantIngestRequest(qaPlantEntity, "QA-M8-REST", PlantInputFormat.REST_JSON, "GET", "https://mes/r", wrapRest))
            }.code,
        )
        val wrapOpc = """{"messageType":"ReadResponse","messages":[{"payload":{"work_order_no":"W1","occurred_on":"2026-11-15","item_id":"SKU-1","lot_id":"L1","qty_minor":{"Value":{"v":"10","scale":65536}},"material_cost_krw":1000}}]}""".toByteArray()
        assertEquals(
            "ERR_INVALID_UNIT_SCALE",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(PlantIngestRequest(qaPlantEntity, "QA-M8-OPC", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://plc/r", wrapOpc))
            }.code,
        )

        // M-9: OPC-UA total_cogs_krw mismatch rejected; REST blank qty_scaled.v rejected; OPC-UA `qty` alias parsed cleanly.
        val badOpcCogs = """{"messageType":"ReadResponse","messages":[{"payload":{"work_order_no":"W1","occurred_on":"2026-11-15","item_id":"SKU-1","lot_id":"L1","qty":50,"material_cost_krw":1000,"total_cogs_krw":9999}}]}""".toByteArray()
        assertEquals(
            "ERR_PLANT_COGS_SUM_MISMATCH",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(PlantIngestRequest(qaPlantEntity, "QA-M9-COGS", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://plc/r", badOpcCogs))
            }.code,
        )
        val blankQtyV = """{"records":[{"work_order_no":"W1","occurred_on":"2026-11-15","item_id":"SKU-1","lot_id":"L1","qty_scaled":{"v":"  ","scale":2},"material_cost_krw":1000}]}""".toByteArray()
        assertEquals(
            "ERR_PLANT_MISSING_FIELD",
            assertFailsWith<OnboardingError> {
                plantService.ingestReadOnlyBatch(PlantIngestRequest(qaPlantEntity, "QA-M9-V", PlantInputFormat.REST_JSON, "GET", "https://mes/r", blankQtyV))
            }.code,
        )

        val goodOpcQtyAlias = """{"messageType":"ReadResponse","messages":[{"payload":{"work_order_no":"W-QTY","occurred_on":"2026-11-15","item_id":"SKU-Q","lot_id":"LOT-Q","qty":{"Value":{"v":"250","scale":1}},"material_cost_krw":1000,"total_cogs_krw":1000}}]}""".toByteArray()
        val t1 = Instant.parse("2026-12-07T01:00:00Z")
        val opcAliasRes = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(qaPlantEntity, "QA-M9-ALIAS", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://plc/r", goodOpcQtyAlias, ingestedAtUtc = t1),
        )
        assertEquals(250L, opcAliasRes.rows[0].qtyMinor)
        assertEquals(1.toShort(), opcAliasRes.rows[0].unitScale)

        // m-2 & m-4: SFTP_BATCH JSON drop ingests cleanly, advances watermark to t2, and atomic replay of earlier batch returns current monotonic watermark t2!
        val t2 = Instant.parse("2026-12-07T02:00:00Z")
        val sftpJsonDrop = """{"plant_code":"PLT-SFTP-JSON","records":[{"work_order_no":"W-SJ","occurred_on":"2026-11-16","item_id":"SKU-SJ","lot_id":"LOT-SJ","qty_minor":40,"material_cost_krw":500000}]}""".toByteArray()
        val sftpJsonRes = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(qaPlantEntity, "QA-SFTP-JSON-1", PlantInputFormat.SFTP_BATCH, "SFTP_PULL_READONLY", "sftp://edge/drop.json", sftpJsonDrop, ingestedAtUtc = t2),
        )
        assertEquals(PlantIngestStatus.STAGED, sftpJsonRes.status)
        assertEquals(t2, sftpJsonRes.watermarkStampedUtc)

        val replayEarlier = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(qaPlantEntity, "QA-M9-ALIAS", PlantInputFormat.OPC_UA_JSON, "OPCUA_READ_ONLY", "opc.tcp://plc/r", goodOpcQtyAlias, ingestedAtUtc = t1),
        )
        assertEquals(PlantIngestStatus.IDEMPOTENT_REPLAY, replayEarlier.status)
        assertEquals(t2, replayEarlier.watermarkStampedUtc, "Idempotent replay must report current monotonic mirror_sync_watermark")
    }

    // =========================================================================
    // TEST FIXTURE HELPERS (PURE JDK OOXML / ZIP BUILDERS)
    // =========================================================================

    private fun buildRawZip(entries: Map<String, String>): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            for ((name, content) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(content.toByteArray(StandardCharsets.UTF_8))
                zos.closeEntry()
            }
        }
        return baos.toByteArray()
    }

    private fun buildSimpleXlsx(rows: List<List<String>>): ByteArray {
        val sheetXml = buildString {
            append("""<?xml version="1.0" encoding="UTF-8"?>""")
            append("""<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>""")
            rows.forEachIndexed { rIdx, cols ->
                val rNum = rIdx + 1
                append("""<row r="$rNum">""")
                cols.forEachIndexed { cIdx, v ->
                    val col = ('A'.code + cIdx).toChar()
                    val esc = v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                    append("""<c r="$col$rNum" t="inlineStr"><is><t>$esc</t></is></c>""")
                }
                append("</row>")
            }
            append("</sheetData></worksheet>")
        }
        val wbXml = """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Journal" sheetId="1" r:id="rId1"/></sheets></workbook>"""
        val relsXml = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"""
        return buildRawZip(
            mapOf(
                "xl/workbook.xml" to wbXml,
                "xl/_rels/workbook.xml.rels" to relsXml,
                "xl/worksheets/sheet1.xml" to sheetXml,
            ),
        )
    }

    private fun buildSyntheticDirtyXlsx(
        rrn: String,
        frn: String,
        bankHyphen: String,
        bankCompact: String,
        email: String,
    ): ByteArray {
        val sharedStringsXml = """<?xml version="1.0" encoding="UTF-8"?>
            <sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">
              <si><r><t>${rrn.substring(0, 7)}</t></r><r><t>${rrn.substring(7)} 담당자 김은사</t></r></si>
              <si><t>계좌 $bankHyphen 이메일 $email</t></si>
            </sst>
        """.trimIndent()
        val sheet1Xml = """<?xml version="1.0" encoding="UTF-8"?>
            <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
              <row r="1">
                <c r="A1" t="inlineStr"><is><t>일자</t></is></c>
                <c r="B1" t="inlineStr"><is><t>순번</t></is></c>
                <c r="C1" t="inlineStr"><is><t>계정코드</t></is></c>
                <c r="D1" t="inlineStr"><is><t>거래처코드</t></is></c>
                <c r="E1" t="inlineStr"><is><t>차변금액</t></is></c>
                <c r="F1" t="inlineStr"><is><t>대변금액</t></is></c>
                <c r="G1" t="inlineStr"><is><t>적요</t></is></c>
                <c r="H1" t="inlineStr"><is><t>입금계좌</t></is></c>
              </row>
              <row r="2">
                <c r="A2" t="inlineStr"><is><t>2026-11-05</t></is></c>
                <c r="B2" t="inlineStr"><is><t>1</t></is></c>
                <c r="C2" t="inlineStr"><is><t>50100</t></is></c>
                <c r="D2" t="inlineStr"><is><t>V100</t></is></c>
                <c r="E2"><v>500000</v></c>
                <c r="F2"><v>0</v></c>
                <c r="G2" t="s"><v>0</v></c>
                <c r="H2"><v>$bankCompact.0</v></c>
              </row>
              <row r="3">
                <c r="A3" t="inlineStr"><is><t>2026-11-05</t></is></c>
                <c r="B3" t="inlineStr"><is><t>1</t></is></c>
                <c r="C3" t="inlineStr"><is><t>25100</t></is></c>
                <c r="D3" t="inlineStr"><is><t>V100</t></is></c>
                <c r="E3"><v>0</v></c>
                <c r="F3"><v>500000</v></c>
                <c r="G3" t="str"><f>"외국인 " &amp; "$frn"</f><v>외국인 $frn</v></c>
                <c r="H3" t="s"><v>1</v></c>
              </row>
            </sheetData></worksheet>
        """.trimIndent()
        val sheet2Xml = """<?xml version="1.0" encoding="UTF-8"?>
            <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
              <row r="1"><c r="A1"><v>8504121234567.0</v></c><c r="B1" t="inlineStr"><is><t>숨김시트 김은사 $bankCompact</t></is></c></row>
            </sheetData></worksheet>
        """.trimIndent()
        val comments1Xml = """<?xml version="1.0" encoding="UTF-8"?>
            <comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
              <commentList><comment ref="G2"><text><t>메모 확인: $rrn / $email</t></text></comment></commentList>
            </comments>
        """.trimIndent()
        val wbXml = """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Journal" sheetId="1" r:id="rId1"/><sheet name="HiddenNotes" sheetId="2" r:id="rId2"/></sheets></workbook>"""
        val relsXml = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/></Relationships>"""
        return buildRawZip(
            mapOf(
                "xl/workbook.xml" to wbXml,
                "xl/_rels/workbook.xml.rels" to relsXml,
                "xl/sharedStrings.xml" to sharedStringsXml,
                "xl/worksheets/sheet1.xml" to sheet1Xml,
                "xl/worksheets/sheet2.xml" to sheet2Xml,
                "xl/comments1.xml" to comments1Xml,
            ),
        )
    }
}
