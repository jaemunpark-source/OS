package kr.ai.os.onboarding

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Brand-new `status A` regression suite reproducing all 18 unseen Korean ERP schemas (`S01..S18`)
 * from Core Gate CG3 (`DEF-01`, `DEF-02`, `DEF-06`, `DEF-07`, `DEF-08`) + `CG4-OB-B03` against live PG 18.7:
 * - Zero hardcoded vendor adapters for unseen ERPs.
 * - Consistent delimiter sniffing (`;`, `|`, `\t`, `,`) across scrubber, air-lock, normalizer, and BT-17 (`DEF-01`).
 * - Vendor-agnostic multi-sheet XLSX selection over cover `표지` + quarantine-on-unparseable (`DEF-02`).
 * - Unseen Korean accounting header protection against false `TOK_PERSON_` redaction (`DEF-06`).
 * - 4-cell metadata banner rejection in favor of data-backed table header (`DEF-07`).
 * - Explicit `Sw00ErpProfile.UNSEEN_DISCOVERED` labeling instead of `DOUZONE` (`DEF-08`).
 * - 100-voucher `cold_start` tie-out + `0` AI discovery calls on deterministic replay.
 */
class Bt17EighteenSchemaRegressionTest {
    private lateinit var baseCfg: PgConfig
    private lateinit var cfg: PgConfig
    private lateinit var writerPool: HikariDataSource
    private lateinit var bt17Service: Bt17UnseenSchemaService

    private val testDbName = "os_cg3_bt17_18schema_test"
    private val entity = EntityId("ENT_CG3_BT17_18SCHEMA")
    private val localSalt = "cg3-bt17-18schema-local-salt-2026"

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
        writerPool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "cg3-bt17-writer", maxPoolSize = 4)
        bt17Service = Bt17UnseenSchemaService(writerPool)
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

    private fun countQuarantineRows(reasonCode: String? = null): Int {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            OnboardingDatabaseBootstrap.setLocalEntityContext(conn, entity.value)
            val sql = if (reasonCode == null) {
                "SELECT COUNT(*) FROM onboarding.bt17_quarantine_log WHERE entity_id = ?"
            } else {
                "SELECT COUNT(*) FROM onboarding.bt17_quarantine_log WHERE entity_id = ? AND reason_code = ?"
            }
            val count = conn.prepareStatement(sql).use { ps ->
                ps.setString(1, entity.value)
                if (reasonCode != null) ps.setString(2, reasonCode)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            conn.commit()
            return count
        }
    }

    private fun mapWithFixture(
        profileId: String,
        scrubbed: Sw00ScrubbedArtifact,
        columnMap: Map<String, Int>,
        calls: AtomicInteger = AtomicInteger(0),
    ): Bt17MappingExecutionResult {
        val hygienic = Bt17UnseenSchemaMapper.extractHygienicTabularData(scrubbed)
        val provider = RecordedFixtureSchemaDiscoveryProvider(
            providerId = "CG3_18SCHEMA_FIXTURE_V1",
            fixturesByHeaderFingerprint = mapOf(
                hygienic.headerFingerprintSha256 to Bt17SchemaDiscoveryProposal(
                    providerId = "CG3_18SCHEMA_FIXTURE_V1",
                    discoveredProfileId = ErpProfileId(profileId),
                    canonicalToColumnIndex = columnMap,
                ),
            ),
            onDiscoveryInvocation = { calls.incrementAndGet() },
        )
        return bt17Service.discoverFreezeAndMap(entity, scrubbed, provider)
    }

    @Test
    fun test01S01ToS05SemicolonCp949PipeBomTsvTriangleNegativesAndFourCellBanner() {
        // S01 (DEF-01, DEF-06, DEF-08): Semicolon CP949 with 2-char name `이수`, comma amounts `1,250,000`, unseen headers.
        val s01Csv = """
            기록일;문서키;과목코드;과목명;상대처;차금액;대금액;담당자;비고란
            2026-11-10;S01-01;50100;상품매입;V-S01;1,250,000;0;이수;원자재 입고
            2026-11-10;S01-01;25100;외상매입금;V-S01;0;1,250,000;이수;원자재 외상
        """.trimIndent().toByteArray(Sw00LocalPiiScrubber.CP949)
        val s01Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s01_semi_cp949.csv", s01Csv), localSalt, entity)
        val s01Text = String(s01Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertFalse(s01Text.contains("이수"), "DEF-01: 2-char Korean name in semicolon CSV 담당자 column must be scrubbed")
        assertTrue(s01Text.contains("1,250,000"), "DEF-01: Comma-formatted KRW amount must remain intact inside semicolon CSV")
        for (hdr in listOf("기록일", "문서키", "차금액", "대금액", "비고란")) {
            assertTrue(s01Text.contains(hdr), "DEF-06: Unseen accounting header '$hdr' must NEVER be rewritten to TOK_PERSON_")
        }
        assertEquals(Sw00ErpProfile.UNSEEN_DISCOVERED, s01Art.certificate.erpProfile)
        val s01Calls = AtomicInteger(0)
        val s01Res = mapWithFixture(
            "BT17_S01_SEMI_CP949",
            s01Art,
            mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 8),
            s01Calls,
        )
        assertEquals(0L, s01Res.trialBalanceDriftKrw)
        assertEquals(1_250_000L, s01Res.totalDebitKrw)
        assertEquals(Sw00ErpProfile.UNSEEN_DISCOVERED, s01Res.ledger.erpProfile, "DEF-08: Must label unseen ledger UNSEEN_DISCOVERED, not DOUZONE")
        assertTrue(s01Res.ledger.lines.all { it.erpProfile == Sw00ErpProfile.UNSEEN_DISCOVERED })
        // Replay uses cached frozen mapper with 0 AI calls!
        val s01Replay = mapWithFixture(
            "BT17_S01_SEMI_CP949",
            s01Art,
            mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 8),
            s01Calls,
        )
        assertTrue(s01Replay.usedCachedFrozenMapper)
        assertEquals(1, s01Calls.get())

        // S02: Pipe-delimited UTF-8-BOM with unseen Korean headers + RRN/phone scrubbed.
        val bom = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())
        val s02Body = """
            기장일|전표키|과목코드|과목명|상대처|차금액|대금액|적요란
            20261111|S02-01|50100|상품매입|V-S02|800,000|0|납품 850412-1234561 010-2222-3333
            20261111|S02-01|25100|외상매입금|V-S02|0|800,000|납품 외상
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val s02Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s02_pipe_bom.csv", bom + s02Body), localSalt, entity)
        val s02Text = String(s02Art.scrubbedBytes, StandardCharsets.UTF_8)
        assertTrue(s02Text.contains("기장일") && s02Text.contains("전표키"))
        assertFalse(s02Text.contains("850412-1234561") || s02Text.contains("010-2222-3333"))
        val s02Res = mapWithFixture(
            "BT17_S02_PIPE_BOM",
            s02Art,
            mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7),
        )
        assertEquals(800_000L, s02Res.totalDebitKrw)
        assertEquals(0L, s02Res.trialBalanceDriftKrw)

        // S03: Custom TSV unseen schema.
        val s03Tsv = listOf(
            "DocDate\tTransKey\tAcctNo\tAcctLabel\tPartner\tDrKrw\tCrKrw\tNote",
            "2026-11-12\tS03-01\t50100\t상품매입\tV-S03\t2,500,000\t0\tTSV unseen buy",
            "2026-11-12\tS03-01\t25100\t외상매입금\tV-S03\t0\t2,500,000\tTSV unseen ap",
        ).joinToString("\n").toByteArray(StandardCharsets.UTF_8)
        val s03Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s03_unseen.tsv", s03Tsv), localSalt, entity)
        val s03Res = mapWithFixture(
            "BT17_S03_CUSTOM_TSV",
            s03Art,
            mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7),
        )
        assertEquals(2_500_000L, s03Res.totalDebitKrw)

        // S04: Single amount column + D/C flag + Korean triangle/parenthesis negatives.
        val s04Csv = """
            거래일,문서번호,계정키,계정라벨,상대처,방향코드,발생액,비고란
            2026-11-13,S04-01,50100,상품매입,V-S04,차,1000000,정산 매입
            2026-11-13,S04-01,25100,외상매입금,V-S04,대,1000000,정산 외상
            2026-11-13,S04-02,50100,상품매입,V-S04,DR,△200000,반품 차감
            2026-11-13,S04-02,25100,외상매입금,V-S04,CR,(200000),반품 외상차감
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val s04Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s04_dc_triangle.csv", s04Csv), localSalt, entity)
        val s04Res = mapWithFixture(
            "BT17_S04_DC_TRIANGLE",
            s04Art,
            mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "dc_flag" to 5, "amount" to 6, "memo" to 7),
        )
        assertEquals(800_000L, s04Res.totalDebitKrw)
        assertEquals(0L, s04Res.trialBalanceDriftKrw)

        // S05 (DEF-07): 4-cell metadata banner ABOVE true 8-column header + RFC-4180 multiline quoted cell!
        val s05Csv = (
            "회사명,(주)한빛,출력일,관리자\r\n" +
                "결표일,결표번호,과목코드,과목명,상대처,차변원화,대변원화,적요란\r\n" +
                "2026-11-14,S05-01,50100,상품매입,V-S05,\"1,100,000\",0,\"라인1\r\n라인2 멀티라인 적요\"\r\n" +
                "2026-11-14,S05-01,25100,외상매입금,V-S05,0,\"1,100,000\",외상매입\r\n"
            ).toByteArray(StandardCharsets.UTF_8)
        val s05Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s05_banner_multiline.csv", s05Csv), localSalt, entity)
        val s05Hyg = Bt17UnseenSchemaMapper.extractHygienicTabularData(s05Art)
        assertEquals(2, s05Hyg.headerLineNo, "DEF-07: Must skip 4-cell metadata banner and select row 2 real header")
        assertEquals(8, s05Hyg.headers.size)
        val s05Res = mapWithFixture(
            "BT17_S05_BANNER_MULTILINE",
            s05Art,
            mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7),
        )
        assertEquals(1_100_000L, s05Res.totalDebitKrw)
        assertEquals(2, s05Res.ledger.lines.size)
    }

    @Test
    fun test02S06ToS14MultiSheetXlsxUnparseableQuarantineCoaSerialHeavyPiiSubtotalsCurrencyAndContra() {
        // S06 (DEF-02 + CG4 Major #6 12-digit sharedString money): 2-sheet XLSX (Sheet 1 cover `표지`, Sheet 2 unseen ledger).
        val s06Xlsx = buildTwoSheetSharedStringsXlsx(
            sheet1Rows = listOf(
                listOf("표지", "주식회사 한빛물산 원장"),
                listOf("작성기준", "2026년 11월"),
            ),
            sheet2Rows = listOf(
                listOf("결표일", "문서키", "과목코드", "과목명", "상대처", "차금액", "대금액", "비고란"),
                listOf("46336", "S06-01", "50100", "상품매입", "V-S06", "100000000000", "0", "대규모 원자재 매입"),
                listOf("46336.0", "S06-01", "25100", "외상매입금", "V-S06", "0", "100000000000", "대규모 외상매입"),
            ),
        )
        val s06Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s06_2sheet.xlsx", s06Xlsx), localSalt, entity)
        Sw00LocalPiiScrubber.assertAirLockZeroPii(s06Art)
        val s06Res = mapWithFixture(
            "BT17_S06_2SHEET_XLSX",
            s06Art,
            mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7),
        )
        assertEquals(100_000_000_000L, s06Res.totalDebitKrw, "DEF-02 & Major #6: Sheet 2 unseen ledger with 12-digit KRW must map cleanly")
        assertEquals(0L, s06Res.trialBalanceDriftKrw)
        assertEquals(Sw00ErpProfile.UNSEEN_DISCOVERED, s06Res.ledger.erpProfile)

        // S07 (DEF-02): Truly unparseable XLSX (cover-only 2-col metadata, no tabular header) writes quarantine row & 0 unhandled crashes!
        val beforeQ = countQuarantineRows("ERR_BT17_HEADER_NOT_DETECTED")
        val s07CoverOnlyXlsx = buildTwoSheetSharedStringsXlsx(
            sheet1Rows = listOf(listOf("표지", "빈 원장"), listOf("작성일", "2026-11-30")),
            sheet2Rows = listOf(listOf("메모", "데이터 없음")),
        )
        val s07Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s07_cover_only.xlsx", s07CoverOnlyXlsx), localSalt, entity)
        val s07Err = assertFailsWith<OnboardingError> {
            bt17Service.discoverFreezeAndMap(
                entity,
                s07Art,
                RecordedFixtureSchemaDiscoveryProvider(fixturesByHeaderFingerprint = emptyMap()),
            )
        }
        assertEquals("ERR_BT17_HEADER_NOT_DETECTED", s07Err.code)
        assertEquals(beforeQ + 1, countQuarantineRows("ERR_BT17_HEADER_NOT_DETECTED"), "DEF-02: Unparseable workbook must log quarantine row")

        // S08 + S09: 4-digit & 6-digit custom CoA + abbreviated headers + KoreanAccountClassifier check (`1020 외상매입금` vs `1099 정기예금`).
        val s08Csv = """
            원장일,장부키,계정키,과목명,상대처,차변원화,대변원화,비고메모
            2026-11-15,S08-01,1099,정기예금,BANK-KB,3000000,0,정기예금 입금
            2026-11-15,S08-01,1020,외상매입금,V-S08,0,3000000,커스텀 1020 외상매입금
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val s08Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s08_4digit_coa.csv", s08Csv), localSalt, entity)
        val s08Res = mapWithFixture(
            "BT17_S08_4DIGIT_COA",
            s08Art,
            mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7),
        )
        assertTrue(KoreanAccountClassifier.isBankDepositAccount(s08Res.ledger.lines[0]), "정기예금 must classify as bank deposit")
        assertFalse(KoreanAccountClassifier.isBankDepositAccount(s08Res.ledger.lines[1]), "Custom 1020 외상매입금 must NOT classify as bank deposit")

        val s09Csv = """
            기표일,전표코드,과목코드,계정라벨,상대처,차변원화,대변원화,적요란
            2026-11-15,S09-01,501001,원재료매입,V-S09,4500000,0,6자리 커스텀 계정
            2026-11-15,S09-01,251001,외상매입금,V-S09,0,4500000,6자리 외상매입
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val s09Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s09_6digit_coa.csv", s09Csv), localSalt, entity)
        val s09Res = mapWithFixture(
            "BT17_S09_6DIGIT_COA",
            s09Art,
            mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7),
        )
        assertEquals(4_500_000L, s09Res.totalDebitKrw)

        // S10 + S11: Heavy PII XLSX with Excel serial date, formula `<f>`, oddHeader/oddFooter PII, 2-group bank, 2+1 & 2+2 spaced names.
        val at = "\u0040"
        val s11Xlsx = buildHeavyPiiFormulaXlsx(at)
        val s11Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("홍길동_s11_heavy_pii.xlsx", s11Xlsx), localSalt, entity)
        assertFalse(s11Art.fileName.contains("홍길동"), "CG4-OB-B05(c): Filename PII must be sanitized to opaque name")
        Sw00LocalPiiScrubber.assertAirLockZeroPii(s11Art)
        val s11Res = mapWithFixture(
            "BT17_S11_HEAVY_PII_XLSX",
            s11Art,
            mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7),
        )
        assertEquals(500_000L, s11Res.totalDebitKrw)
        assertEquals(0L, s11Res.trialBalanceDriftKrw)

        // S12 + S13 + S14: Subtotals stripped, currency quirks (`₩`, `￦`, `KRW`, `원`, full-width digits/commas), contra red-ink!
        val s12Csv = """
            발생일;문서키;과목코드;과목명;상대처;차금액;대금액;비고란
            2026-11-16;S12-01;50100;상품매입;V-S12;₩1,000,000;0;원화 기호
            2026-11-16;S12-01;25100;외상매입금;V-S12;0;1,000,000원;원 접미사
            소계;;;;;1,000,000;1,000,000;중간소계
            2026-11-17;S12-02;50100;상품매입;V-S12;KRW 500,000;0;KRW 접두사
            2026-11-17;S12-02;25100;외상매입금;V-S12;0;５００，０００원;전각 숫자 쉼표
            2026-11-18;S12-03;50100;상품매입;V-S12;▲100,000;0;적자 역분개 차변
            2026-11-18;S12-03;25100;외상매입금;V-S12;0;(￦100,000);적자 역분개 대변
            [합계];;;;;1,400,000;1,400,000;총계
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val s12Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s12_13_14_quirks.csv", s12Csv), localSalt, entity)
        val s12Res = mapWithFixture(
            "BT17_S12_13_14_QUIRKS",
            s12Art,
            mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7),
        )
        assertEquals(2, s12Res.ledger.skippedSubtotalLines)
        assertEquals(6, s12Res.ledger.lines.size)
        assertEquals(1_400_000L, s12Res.totalDebitKrw)
        assertEquals(0L, s12Res.trialBalanceDriftKrw)
    }

    @Test
    fun test03S15ColdStart100VouchersAndS16ToS18QuarantineTraps() {
        // S15: 100-voucher cold_start unseen ledger (200 lines) ties out to ₩0 with 1 discovery call on cold start, 0 on replay.
        val s15Csv = buildString {
            appendLine("기록날짜|전표아이디|계정키|과목라벨|거래처아이디|차변원화|대변원화|비고메모")
            for (i in 1..100) {
                val day = 1 + (i % 28)
                val amt = 100_000L + i * 1_000L
                appendLine("2026-11-%02d|COLD-%03d|50100|상품매입|V-%03d|%d|0|콜드스타트 매입 #%d".format(day, i, i, amt, i))
                appendLine("2026-11-%02d|COLD-%03d|25100|외상매입금|V-%03d|0|%d|콜드스타트 외상 #%d".format(day, i, i, amt, i))
            }
        }.toByteArray(StandardCharsets.UTF_8)
        val s15Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s15_cold_100v.csv", s15Csv), localSalt, entity)
        val coldCalls = AtomicInteger(0)
        val colMap = mapOf("date" to 0, "voucher_no" to 1, "account_code" to 2, "account_name" to 3, "counterparty" to 4, "debit" to 5, "credit" to 6, "memo" to 7)
        val coldRun = mapWithFixture("BT17_S15_COLD_100V", s15Art, colMap, coldCalls)
        assertFalse(coldRun.usedCachedFrozenMapper)
        assertEquals(1, coldCalls.get())
        assertEquals(200, coldRun.ledger.lines.size)
        assertEquals(0L, coldRun.trialBalanceDriftKrw)
        assertEquals(Sw00ErpProfile.UNSEEN_DISCOVERED, coldRun.ledger.erpProfile)

        val replayRun = mapWithFixture("BT17_S15_COLD_100V", s15Art, colMap, coldCalls)
        assertTrue(replayRun.usedCachedFrozenMapper)
        assertEquals(1, coldCalls.get(), "Replay of 100-voucher frozen mapper must make 0 additional discovery calls")

        // S16: Unmappable columns trap -> quarantined with row in bt17_quarantine_log.
        val s16Csv = "미확인열1,미확인열2,미확인열3,미확인열4\nA,B,C,D\n".toByteArray(StandardCharsets.UTF_8)
        val s16Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s16_unmappable.csv", s16Csv), localSalt, entity)
        val q16Before = countQuarantineRows("ERR_BT17_UNMAPPABLE_SCHEMA_QUARANTINED")
        assertEquals(
            "ERR_BT17_UNMAPPABLE_SCHEMA_QUARANTINED",
            assertFailsWith<OnboardingError> {
                bt17Service.discoverFreezeAndMap(entity, s16Art, RecordedFixtureSchemaDiscoveryProvider(fixturesByHeaderFingerprint = emptyMap()))
            }.code,
        )
        assertEquals(q16Before + 1, countQuarantineRows("ERR_BT17_UNMAPPABLE_SCHEMA_QUARANTINED"))

        // S17: Floating-point amount trap -> quarantined (`ERR_FLOAT_FORBIDDEN`) with row in bt17_quarantine_log!
        val s17Csv = """
            결표일,문서키,과목코드,과목명,상대처,차금액,대금액,비고란
            2026-11-20,S17-01,50100,상품매입,V-17,100000.50,0,소수점 금지
            2026-11-20,S17-01,25100,외상매입금,V-17,0,100000.50,소수점 금지
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val s17Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s17_float_trap.csv", s17Csv), localSalt, entity)
        val q17Before = countQuarantineRows("ERR_FLOAT_FORBIDDEN")
        assertEquals(
            "ERR_FLOAT_FORBIDDEN",
            assertFailsWith<OnboardingError> {
                mapWithFixture("BT17_S17_FLOAT_TRAP", s17Art, colMap)
            }.code,
        )
        assertEquals(q17Before + 1, countQuarantineRows("ERR_FLOAT_FORBIDDEN"))

        // S18 (CG4-OB-B03): Offsetting per-voucher imbalances (aggregate drift = ₩0, voucher drift != ₩0) unconditionally quarantined!
        val s18Csv = """
            기장일,결표번호,계정키,과목명,상대처,차변원화,대변원화,비고메모
            2026-11-21,S18-A,50100,상품매입,V-18,200000,0,상계전표A
            2026-11-21,S18-A,25100,외상매입금,V-18,0,100000,상계전표A 불일치
            2026-11-21,S18-B,50100,상품매입,V-18,100000,0,상계전표B
            2026-11-21,S18-B,25100,외상매입금,V-18,0,200000,상계전표B 반대불일치
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val s18Art = Sw00LocalPiiScrubber.scrubOffline(Sw00IntakeDescriptor("s18_offset_drift.csv", s18Csv), localSalt, entity)
        val q18Before = countQuarantineRows("ERR_BT17_TIEOUT_BREAK_QUARANTINED")
        assertEquals(
            "ERR_BT17_TIEOUT_BREAK_QUARANTINED",
            assertFailsWith<OnboardingError> {
                mapWithFixture("BT17_S18_OFFSET_DRIFT", s18Art, colMap)
            }.code,
        )
        assertEquals(q18Before + 1, countQuarantineRows("ERR_BT17_TIEOUT_BREAK_QUARANTINED"))
    }

    private fun buildTwoSheetSharedStringsXlsx(
        sheet1Rows: List<List<String>>,
        sheet2Rows: List<List<String>>,
    ): ByteArray {
        val strings = linkedMapOf<String, Int>()
        fun intern(s: String): Int = strings.getOrPut(s) { strings.size }
        fun buildSheetXml(rows: List<List<String>>): String = buildString {
            append("""<?xml version="1.0" encoding="UTF-8"?>""")
            append("""<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>""")
            rows.forEachIndexed { rIdx, cols ->
                append("""<row r="${rIdx + 1}">""")
                cols.forEachIndexed { cIdx, v ->
                    val colLetter = ('A'.code + cIdx).toChar()
                    val idx = intern(v)
                    append("""<c r="$colLetter${rIdx + 1}" t="s"><v>$idx</v></c>""")
                }
                append("</row>")
            }
            append("</sheetData></worksheet>")
        }
        val s1Xml = buildSheetXml(sheet1Rows)
        val s2Xml = buildSheetXml(sheet2Rows)
        val ssXml = buildString {
            append("""<?xml version="1.0" encoding="UTF-8"?>""")
            append("""<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="${strings.size}" uniqueCount="${strings.size}">""")
            for (s in strings.keys) {
                append("<si><t>${xmlEsc(s)}</t></si>")
            }
            append("</sst>")
        }
        val wbXml = """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="표지" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/><sheet name="원장데이터" sheetId="2" r:id="rId2" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>"""
        return zipEntries(
            mapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""",
                "xl/workbook.xml" to wbXml,
                "xl/sharedStrings.xml" to ssXml,
                "xl/worksheets/sheet1.xml" to s1Xml,
                "xl/worksheets/sheet2.xml" to s2Xml,
            ),
        )
    }

    private fun buildHeavyPiiFormulaXlsx(at: String): ByteArray {
        val sheet1 = """<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="inlineStr"><is><t>결표일</t></is></c>
      <c r="B1" t="inlineStr"><is><t>문서키</t></is></c>
      <c r="C1" t="inlineStr"><is><t>과목코드</t></is></c>
      <c r="D1" t="inlineStr"><is><t>과목명</t></is></c>
      <c r="E1" t="inlineStr"><is><t>상대처</t></is></c>
      <c r="F1" t="inlineStr"><is><t>차금액</t></is></c>
      <c r="G1" t="inlineStr"><is><t>대금액</t></is></c>
      <c r="H1" t="inlineStr"><is><t>비고란</t></is></c>
    </row>
    <row r="2">
      <c r="A2"><v>46337</v></c>
      <c r="B2" t="inlineStr"><is><t>S11-01</t></is></c>
      <c r="C2" t="inlineStr"><is><t>50100</t></is></c>
      <c r="D2" t="inlineStr"><is><t>상품매입</t></is></c>
      <c r="E2" t="inlineStr"><is><t>V-S11</t></is></c>
      <c r="F2"><f>250000+250000</f><v>500000</v></c>
      <c r="G2"><v>0</v></c>
      <c r="H2" t="inlineStr"><is><t>김철 수 남궁 민수 110-123456789 user${at}example.co.kr 850412-1234561</t></is></c>
    </row>
    <row r="3">
      <c r="A3"><v>46337</v></c>
      <c r="B3" t="inlineStr"><is><t>S11-01</t></is></c>
      <c r="C3" t="inlineStr"><is><t>25100</t></is></c>
      <c r="D3" t="inlineStr"><is><t>외상매입금</t></is></c>
      <c r="E3" t="inlineStr"><is><t>V-S11</t></is></c>
      <c r="F3"><v>0</v></c>
      <c r="G3"><v>500000</v></c>
      <c r="H3" t="inlineStr"><is><t>외상 정산 110123 456789 (010) 9999-8888</t></is></c>
    </row>
  </sheetData>
  <headerFooter>
    <oddHeader>작성자 홍길동 010-1111-2222</oddHeader>
    <oddFooter>문의 help${at}example.co.kr 850412-1234561</oddFooter>
  </headerFooter>
</worksheet>""".trimIndent()
        val wbXml = """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>"""
        return zipEntries(
            mapOf(
                "[Content_Types].xml" to """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>""",
                "xl/workbook.xml" to wbXml,
                "xl/worksheets/sheet1.xml" to sheet1,
            ),
        )
    }

    private fun xmlEsc(s: String): String =
        s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    private fun zipEntries(entries: Map<String, String>): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            for ((name, body) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(body.toByteArray(StandardCharsets.UTF_8))
                zos.closeEntry()
            }
        }
        return baos.toByteArray()
    }
}
