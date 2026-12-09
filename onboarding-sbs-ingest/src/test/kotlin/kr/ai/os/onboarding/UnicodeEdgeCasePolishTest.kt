package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Live PostgreSQL 18.7 regression tests closing PR #15 Round-3 Minors:
 * - `MN-R3-01`: Full-width parentheses `\uFF08` / `\uFF09` in `Sw00LocalPiiScrubber.foldFullWidthAscii`.
 * - `MN-R3-02`: Fold-then-percent-decode variant in `PlantExH04WriteControlFirewall.rawAndPercentDecoded`.
 */
class UnicodeEdgeCasePolishTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate
    private lateinit var plantService: PlantIngestService

    private val localSalt = "mn-r3-unicode-polish-salt-2026"
    private val sw00Entity = EntityId("ENT_MN_R3_01_SW00")
    private val plantEntity = EntityId("ENT_MN_R3_02_PLANT")

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        dbName = "os_g4_mn_r3_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        testCfg = baseCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(testCfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(testCfg, listOf(PeriodId("2026-11"), PeriodId("2026-12")))
        OnboardingDatabaseBootstrap.applyForwardMigrations(testCfg)
        DriverManager.getConnection(testCfg.jdbcUrl(), testCfg.superUser, testCfg.superPassword).use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO public.period (row_id, entity_id, book_id, period_id, start_on, end_on, state, valid_from_seq) VALUES (?, ?, 'STATUTORY', '2026-11', DATE '2026-11-01', DATE '2026-11-30', 'OPEN', 0)",
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, plantEntity.value)
                ps.executeUpdate()
            }
            conn.commit()
        }
        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "g4-mn-r3-writer", maxPoolSize = 4)
        writeGate = WriteGate(writerPool)
        plantService = PlantIngestService(writerPool, writeGate = writeGate)
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::baseCfg.isInitialized && ::dbName.isInitialized) {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                    }
                }
            }
        }
    }

    @Test
    fun test01MnR301FullWidthParenPhoneScrubbedAndAirLockVerified() {
        val fullWidthParenPhones = listOf(
            "전화 \uFF08010\uFF09 1234-5678",
            "연락처 \uFF08\uFF10\uFF11\uFF10\uFF09 \uFF19\uFF18\uFF17\uFF16\uFF0D\uFF15\uFF14\uFF13\uFF12",
            "휴대폰 +82 \uFF08010\uFF09 2222-3333",
        )
        assertEquals("전화 (010) 1234-5678", Sw00LocalPiiScrubber.foldFullWidthAscii(fullWidthParenPhones[0]))

        val piiCsv = buildString {
            appendLine("회계일자,전표번호,계정코드,거래처코드,차변금액,대변금액,적요")
            fullWidthParenPhones.forEachIndexed { idx, memo ->
                val vNo = "MN-R3-01-${idx + 1}"
                appendLine("2026-11-15,$vNo,50100,V100,100000,0,\"$memo\"")
                appendLine("2026-11-15,$vNo,25100,V100,0,100000,상대계정")
            }
        }.toByteArray(StandardCharsets.UTF_8)

        val scrubbed = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("mn_r3_01_fw_parens.csv", piiCsv),
            localSalt = localSalt,
            entityId = sw00Entity,
        )
        Sw00LocalPiiScrubber.assertAirLockZeroPii(scrubbed)
        assertTrue((scrubbed.certificate.redactionCountsByKind["PHONE"] ?: 0) >= 3)

        val outText = String(scrubbed.scrubbedBytes, StandardCharsets.UTF_8)
        for (frag in listOf("1234-5678", "5678", "9876", "5432", "2222-3333", "\uFF08010\uFF09")) {
            assertFalse(outText.contains(frag), "MN-R3-01: Phone fragment '$frag' leaked into scrubbed output")
        }

        val cleanCsv = """
            회계일자,전표번호,계정코드,거래처코드,차변금액,대변금액,적요
            2026-11-15,MN-CLEAN-1,50100,V100,100000,0,정상 매입
            2026-11-15,MN-CLEAN-1,25100,V100,0,100000,정상 외상매입
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val cleanArt = Sw00LocalPiiScrubber.scrubOffline(
            descriptor = Sw00IntakeDescriptor("mn_r3_01_clean.csv", cleanCsv),
            localSalt = localSalt,
            entityId = sw00Entity,
        )
        Sw00LocalPiiScrubber.assertAirLockZeroPii(cleanArt)

        for (raw in fullWidthParenPhones) {
            val injectedBytes = (String(cleanArt.scrubbedBytes, StandardCharsets.UTF_8) +
                "\n2026-11-15,MN-INJ,50100,V100,10000,0,\"$raw\"").toByteArray(StandardCharsets.UTF_8)
            val injSha = CanonicalJson.sha256Tagged(injectedBytes)
            val forgedCertSha = Sw00LocalPiiScrubber.computeCertificateSha256(
                certId = cleanArt.certificate.certId,
                entityId = sw00Entity,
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
            val err = assertFailsWith<OnboardingError>("MN-R3-01 air-lock must catch raw payload '$raw'") {
                Sw00LocalPiiScrubber.assertAirLockZeroPii(
                    Sw00AirLockTestSigner.sealArtifactWithTestVerifierKey(
                        cleanArt.copy(
                            scrubbedBytes = injectedBytes,
                            certificate = cleanArt.certificate.copy(
                                scrubbedOutputSha256 = injSha,
                                certificateSha256 = forgedCertSha,
                            ),
                        ),
                    ),
                    verifierKey = Sw00AirLockTestSigner.TEST_AIRLOCK_VERIFIER_KEY,
                )
            }
            assertEquals("ERR_SW00_UNREDACTED_PII_LEAK", err.code)
        }
    }

    @Test
    fun test02MnR302PlantFullWidthPercentAndFillerSplitUriAndMetadataBlockedZeroRowsLivePg18() {
        val validJsonBytes = """
            {"records":[{"work_order_no":"WO-MNR3","plant_code":"P1","line_code":"L1","occurred_on":"2026-11-15","item_id":"SKU-MNR3","lot_id":"LOT-MNR3","movement_kind":"MATERIAL_ISSUE","qty_minor":10,"material_cost_krw":50000}]}
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val traversalRequests = listOf(
            PlantIngestRequest(
                entityId = plantEntity,
                batchId = "MN-R3-02-FW-TRAV",
                inputFormat = PlantInputFormat.REST_JSON,
                transportVerb = "GET",
                sourceUri = "https://mes.internal/api/\uFF052e\uFF052e/secret",
                payloadBytes = validJsonBytes,
            ),
            PlantIngestRequest(
                entityId = plantEntity,
                batchId = "MN-R3-02-HF-TRAV",
                inputFormat = PlantInputFormat.REST_JSON,
                transportVerb = "GET",
                sourceUri = "https://mes.internal/api/%\u31642e%\u31642e/secret",
                payloadBytes = validJsonBytes,
            ),
            PlantIngestRequest(
                entityId = plantEntity,
                batchId = "MN-R3-02-HF-BARE-TRAV",
                inputFormat = PlantInputFormat.REST_JSON,
                transportVerb = "GET",
                sourceUri = "%\u31642e%\u31642e",
                payloadBytes = validJsonBytes,
            ),
        )
        for (req in traversalRequests) {
            val err = assertFailsWith<OnboardingError>("MN-R3-02 must block traversal in ${req.batchId}") {
                plantService.ingestReadOnlyBatch(req)
            }
            assertEquals("ERR_PLANT_UNSAFE_SOURCE_URI", err.code)
        }

        val writeControlRequests = listOf(
            PlantIngestRequest(
                entityId = plantEntity,
                batchId = "MN-R3-02-META-FW-POST",
                inputFormat = PlantInputFormat.REST_JSON,
                transportVerb = "GET",
                sourceUri = "https://mes.internal/ro/lots",
                payloadBytes = validJsonBytes,
                requestMetadata = mapOf("op" to "\uFF0550OST"),
            ),
            PlantIngestRequest(
                entityId = plantEntity,
                batchId = "MN-R3-02-META-HF-POST",
                inputFormat = PlantInputFormat.REST_JSON,
                transportVerb = "GET",
                sourceUri = "https://mes.internal/ro/lots",
                payloadBytes = validJsonBytes,
                requestMetadata = mapOf("op" to "%\u316450OST"),
            ),
            PlantIngestRequest(
                entityId = plantEntity,
                batchId = "MN-R3-02-URI-FW-WRITE",
                inputFormat = PlantInputFormat.REST_JSON,
                transportVerb = "GET",
                sourceUri = "https://mes.internal/api/\uFF0577riteSingleRegister",
                payloadBytes = validJsonBytes,
            ),
        )
        for (req in writeControlRequests) {
            val err = assertFailsWith<OnboardingError>("MN-R3-02 must block EX-H04 in ${req.batchId}") {
                plantService.ingestReadOnlyBatch(req)
            }
            assertEquals("ERR_EX_H04_PLANT_WRITE_CONTROL_FORBIDDEN", err.code)
        }

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, plantEntity.value)
            val batchCount = conn.prepareStatement(
                "SELECT COUNT(*) FROM onboarding.plant_ingest_batch WHERE entity_id = ?",
            ).use { ps ->
                ps.setString(1, plantEntity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            val lotCount = conn.prepareStatement(
                "SELECT COUNT(*) FROM onboarding.plant_cogs_lot_staging WHERE entity_id = ?",
            ).use { ps ->
                ps.setString(1, plantEntity.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            assertEquals(0, batchCount, "MN-R3-02: Zero plant_ingest_batch rows may stage on blocked vectors")
            assertEquals(0, lotCount, "MN-R3-02: Zero plant_cogs_lot_staging rows may stage on blocked vectors")
            conn.commit()
        }

        // Positive control: benign bare percent in read-only plant CSV still ingests cleanly.
        val okCsv = """
            work_order_no,plant_code,line_code,occurred_on,item_id,lot_id,movement_kind,qty_minor,material_cost_krw,memo
            WO-MNR3-OK,P1,L1,2026-11-15,SKU-MNR3,LOT-MNR3-OK,MATERIAL_ISSUE,10,50000,"양품률 99.5% 정상"
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val okRes = plantService.ingestReadOnlyBatch(
            PlantIngestRequest(
                entityId = plantEntity,
                batchId = "MN-R3-02-OK",
                inputFormat = PlantInputFormat.CSV,
                transportVerb = "READ_ONLY_FILE",
                sourceUri = "plant/yield_99.5%.csv",
                payloadBytes = okCsv,
            ),
        )
        assertEquals(PlantIngestStatus.STAGED, okRes.status)
        assertEquals(1, okRes.rows.size)
    }
}
