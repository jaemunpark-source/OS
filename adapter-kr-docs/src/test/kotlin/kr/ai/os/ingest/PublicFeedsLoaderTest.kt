package kr.ai.os.ingest

import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.ScaledDecimal
import kr.ai.os.core.SourceChannel
import kr.ai.os.ingest.publicfeeds.BlockedFeedSourceGuard
import kr.ai.os.ingest.publicfeeds.PublicFeedCatalog
import kr.ai.os.ingest.publicfeeds.PublicFeedLoaders
import kr.ai.os.ingest.publicfeeds.PublicFeedPiiSanitizer
import kr.ai.os.ingest.publicfeeds.PublicFeedSampleBundles
import kr.ai.os.ingest.publicfeeds.PublicFeedSourceId
import org.testng.annotations.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PublicFeedsLoaderTest {
    @Test
    fun `test01 all 13 zero-key commercial-safe korean public feeds load deterministically and tag staged unverified`() {
        assertEquals(13, PublicFeedCatalog.ALL_13_FEEDS.size)
        assertEquals(PublicFeedSourceId.entries.toSet(), PublicFeedCatalog.BY_ID.keys)

        val workDir = Files.createTempDirectory("os-public-feeds-all13").toFile()
        try {
            val summary = PublicFeedSampleBundles.loadAll13ZeroKeyFeeds(workDir)
            assertEquals(13, summary.loadedFeedCount)
            assertEquals(PublicFeedSourceId.entries.toSet(), summary.feedItemCounts.keys)
            for ((src, cnt) in summary.feedItemCounts) {
                assertTrue(cnt > 0, "Expected non-empty load for feed ${src.code}")
            }
            assertTrue(summary.allFeedsTaggedStagedUnverified, "Every public feed MUST enter as STAGED_UNVERIFIED")
            assertTrue(summary.seoulSanitizedRedactions >= 4, "Expected Seoul official name/tel redactions")
            assertTrue(summary.institutionalSanitizedRedactions >= 10, "Expected C1-02 redactions across 5 datasets")
            assertTrue(summary.provincialSanitizedRedactions >= 8, "Expected S2-08 redactions across 4 datasets")
            assertEquals(1, summary.precedentsSkippedNtsStubs)
            assertEquals(28, summary.ftcSubcontractIndustriesLoaded)
            assertEquals(9, summary.osiSchemaReposLoaded)
        } finally {
            workDir.deleteRecursively()
        }
    }

    @Test
    fun `test02 mandatory pii sanitizer drops writer target_nm telno and strips officials names across c1-01 c1-02 and s2-08`() {
        // C1-01 Seoul OA-22156 zero-key sample JSON
        val c101 = PublicFeedLoaders.loadC101SeoulOdExpense(
            PublicFeedSampleBundles.sampleC101SeoulOdExpenseJson(),
            mode = "sample",
        )
        assertEquals(SourceChannel.PUBLIC_WEB_CRAWL_FEED, c101.sourceChannel)
        assertEquals(OriginTaint.EXTERNAL_UNTRUSTED, c101.originTaint)
        assertEquals(2, c101.value.size)

        val seoulForbiddenTokens = listOf(
            "홍길동", "김가온", "박서준", "이도현", "최동욱", "정수진", "박민지",
            "02-2133-0101", "010-2222-3333",
        )
        for (row in c101.value) {
            assertTrue("WRITER" in row.droppedFieldKeys)
            assertTrue("TARGET_NM" in row.droppedFieldKeys)
            assertTrue("TELNO" in row.droppedFieldKeys)
            for (leak in seoulForbiddenTokens) {
                assertFalse(row.sanitizedTitle.contains(leak), "Leaked '$leak' in Seoul TITLE: ${row.sanitizedTitle}")
                assertFalse(row.sanitizedExecPurpose.contains(leak), "Leaked '$leak' in Seoul EXEC_PURPOSE: ${row.sanitizedExecPurpose}")
            }
        }
        // Verify exact KRW amount parsing including Korean △ reversal negative
        assertEquals(240_000L, c101.value[0].amountKrw)
        assertEquals(-120_000L, c101.value[1].amountKrw)

        // Full-dump mode without free OA-22156 key fails closed
        assertEquals(
            "ERR_FEED_API_KEY_REQUIRED",
            assertFailsWith<Layer0Error> {
                PublicFeedLoaders.loadC101SeoulOdExpense(
                    PublicFeedSampleBundles.sampleC101SeoulOdExpenseJson(),
                    mode = "full",
                    seoulApiKey = null,
                )
            }.code,
        )

        // C1-02 all 5 institutional datasets
        for (ds in listOf("15090703", "15112240", "15067879", "15110987", "15110985")) {
            val loaded = PublicFeedLoaders.loadC102DataGoKrInstitutionalExpense(
                ds,
                PublicFeedSampleBundles.sampleC102InstitutionalCsv(ds),
            )
            assertEquals(2, loaded.value.size)
            assertEquals(185_000L, loaded.value[0].amountKrw)
            assertEquals(-45_000L, loaded.value[1].amountKrw)
            for (r in loaded.value) {
                for (tok in listOf("김서연", "한지훈", "윤재호", "박하준", "010-4444-5555", "02-3456-7890")) {
                    assertFalse(r.sanitizedTitle.contains(tok))
                    assertFalse(r.sanitizedExecPurpose.contains(tok))
                }
            }
        }

        // S2-08 all 4 provincial CP949 datasets
        for (ds in listOf("15119865", "15104633", "15137260", "15130255")) {
            val loaded = PublicFeedLoaders.loadS208ProvincialExpense(
                ds,
                PublicFeedSampleBundles.sampleS208ProvincialCp949Csv(ds),
            )
            assertEquals(2, loaded.value.size)
            assertEquals(320_000L, loaded.value[0].amountKrw)
            assertEquals(-60_000L, loaded.value[1].amountKrw)
            for (r in loaded.value) {
                assertTrue("WRITER" in r.droppedFieldKeys && "TARGET_NM" in r.droppedFieldKeys && "TELNO" in r.droppedFieldKeys)
                for (tok in listOf("정민호", "강태우", "송지아", "임도윤", "031-8008-1234", "010-7777-8888")) {
                    assertFalse(r.sanitizedTitle.contains(tok))
                    assertFalse(r.sanitizedExecPurpose.contains(tok))
                }
            }
        }

        // Dynamically constructed email/RRN/phone probe is also scrubbed completely.
        val dynamicEmail = "official.contact" + "@" + "seoul.example.invalid"
        val (cleanText, redactions) = PublicFeedPiiSanitizer.sanitizeFreeText(
            "담당자: 김민수 ($dynamicEmail, 010-9999-0000, 880101-1234567)",
        )
        assertTrue(redactions >= 4)
        assertFalse(cleanText.contains("김민수"))
        assertFalse(cleanText.contains(dynamicEmail))
        assertFalse(cleanText.contains("010-9999-0000"))
        assertFalse(cleanText.contains("880101-1234567"))
    }

    @Test
    fun `test03 commercial license wall blocks smbs krx fss sminfo bai smes pis noassertion and unbadged kisa pdfs`() {
        val forbiddenSources = listOf(
            "SMBS_DAILY_FX",
            "KRX_MARKET_FEED",
            "FSS_DART_SCRAPE",
            "SMINFO_CORP_DB",
            "BAI_AUDIT_ARCHIVE",
            "https://smes.go.kr/pis/export",
        )
        for (src in forbiddenSources) {
            assertEquals(
                "ERR_FEED_LICENSE_BLOCKED",
                assertFailsWith<Layer0Error>("Expected license block for '$src'") {
                    BlockedFeedSourceGuard.assertCommercialSafeSource(src)
                }.code,
            )
        }

        // C6-03 rejects NOASSERTION and copyleft repos fail-closed
        val badRepoManifest = """
            {"repositories": [{"repo_full_name": "bad/unlicensed-repo", "spdx_license": "NOASSERTION", "schema_family": "X", "usage_scope": "SCHEMA_SPEC_AND_TEST_PARITY_ONLY", "runtime_language": "KOTLIN_JVM_ONLY", "pinned_spec_version": "1.0"}]}
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            "ERR_FEED_LICENSE_BLOCKED",
            assertFailsWith<Layer0Error> { PublicFeedLoaders.loadC603PermissiveOsiSchemaRepos(badRepoManifest) }.code,
        )

        // S3-05 rejects unbadged KISA PDF fail-closed
        assertEquals(
            "ERR_FEED_LICENSE_BLOCKED",
            assertFailsWith<Layer0Error> {
                PublicFeedLoaders.loadS305MsitElectronicDocsRetention(
                    PublicFeedSampleBundles.sampleS305RetentionJson(),
                    candidateAttachmentNames = listOf("KISA_electronic_doc_manual_unbadged.pdf" to false),
                )
            }.code,
        )
    }

    @Test
    fun `test04 c2-02 stub skip c5-03 csv-only s3-01 api gate and bt02 pdf refusal and s3-03 zero worker pii`() {
        val dir = Files.createTempDirectory("os-public-feeds-gates").toFile()
        try {
            // C2-02 skips NTS stubs where 본문조회: 불가
            val c202 = PublicFeedLoaders.loadC202SupremeCourtPrecedents(PublicFeedSampleBundles.sampleC202PrecedentsJson())
            assertEquals(1, c202.value.loadedPrecedents.size)
            assertEquals(1, c202.value.skippedStubCount)
            assertEquals(listOf("NTS-STUB-9901"), c202.value.skippedStubIds)

            // C5-03 rejects non-CSV format and non-allowlisted dataset IDs
            assertEquals(
                "ERR_C503_CSV_ONLY",
                assertFailsWith<Layer0Error> {
                    PublicFeedLoaders.loadC503NtsPublicInterestStatsCsv("15121136", "nts.xlsx", "a,b".toByteArray())
                }.code,
            )
            assertEquals(
                "ERR_FEED_UNAPPROVED_DATASET",
                assertFailsWith<Layer0Error> {
                    PublicFeedLoaders.loadC503NtsPublicInterestStatsCsv("99999999", "nts.csv", "a,b".toByteArray())
                }.code,
            )

            // S3-01: 15081808 live API requires minted data.go.kr key; .pdf refused under BT-02 DISABLED_VERIFIED
            val s301Xlsx = PublicFeedSampleBundles.buildMinimalS301Xlsx(File(dir, "nts_15050748.xlsx"))
            val ratios = PublicFeedLoaders.loadS301NtsExpenseRatios("15050748", s301Xlsx)
            assertEquals(2, ratios.value.size)
            assertEquals(ScaledDecimal(1480L, 2), ratios.value[0].basicExpenseRatePct)
            assertEquals(ScaledDecimal(8820L, 2), ratios.value[0].simpleExpenseRatePct)

            assertEquals(
                "ERR_FEED_API_KEY_REQUIRED",
                assertFailsWith<Layer0Error> {
                    PublicFeedLoaders.loadS301NtsExpenseRatios("15081808", s301Xlsx, apiKeyForLive15081808 = null)
                }.code,
            )
            val s301Pdf = File(dir, "nts_15050748.pdf").apply {
                writeBytes("%PDF-1.7\n%%EOF\n".toByteArray(Charsets.US_ASCII))
            }
            assertEquals(
                Bt02OcrIntakeGateway.ERR_DISABLED_VERIFIED,
                assertFailsWith<Layer0Error> {
                    PublicFeedLoaders.loadS301NtsExpenseRatios("15050748", s301Pdf)
                }.code,
            )

            // S3-03 MOEL minimum wage rejects worker PII columns fail-closed
            val dirtyMoelCsv = "적용연도,근로자명,시간급_원,월환산액_209시간_원,적용시작일\n2026,김근로,10320,2156880,2026-01-01"
                .toByteArray(StandardCharsets.UTF_8)
            assertEquals(
                "ERR_S303_WORKER_PII_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    PublicFeedLoaders.loadS303MoelMinimumWage(dirtyMoelCsv, null)
                }.code,
            )

            // S3-10 LSW XML endpoint enforces strict XXE defense
            val xxeXml = "<?xml version=\"1.0\"?><!DOCTYPE a><lawHierarchy/>".toByteArray(StandardCharsets.UTF_8)
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> {
                    PublicFeedLoaders.loadS310OrdinancesAndAdminRuleHierarchy(
                        PublicFeedSampleBundles.sampleS310OrdinanceJson(),
                        xxeXml,
                    )
                }.code,
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test05 clean room pii sanitizer and feed regressions close masked rrn particles compound titles phones kisa korean name and s301 shared strings`() {
        val dir = Files.createTempDirectory("os-public-feeds-cleanroom").toFile()
        try {
            // 1. Adversarial PII sanitizer vectors (particles, compound titles, glued/spaced/multi-name, masked RRN, phone variants)
            val hostileRow = linkedMapOf(
                "WRITER" to "김가온주무관",
                "TARGET_NM" to "박서준외 5명",
                "대상인원성명" to "윤재호",
                "TELNO" to "(02) 2133-0101",
                "TITLE" to "과장 김가온의 협의, 김가온 세무과장, 과장박서준, 과장 이도현, 최동욱, 정수진 및 [홍길동 과장] 홍길동 팀장님",
                "EXEC_PURPOSE" to "참석자(윤재호, 강민수) 과장 김 가 온 (02) 2133-0101 TEL02-3333-4444 HP010-1234-**** +82-10-5555-6666 02 - 2133 - 0101 010-XXXX-9999 내선 123402-9876-5432 880101-1******",
            )
            val (sanitized, dropped) = PublicFeedPiiSanitizer.sanitizeRecordMap(hostileRow)
            assertTrue(setOf("WRITER", "TARGET_NM", "대상인원성명", "TELNO").all { it in dropped })
            PublicFeedPiiSanitizer.assertZeroPiiLeak(sanitized, setOf("김가온", "박서준", "윤재호"))

            val combined = "${sanitized["TITLE"]} | ${sanitized["EXEC_PURPOSE"]}"
            val forbiddenLeaks = listOf(
                "김가온", "박서준", "윤재호", "이도현", "최동욱", "정수진", "홍길동", "강민수", "김 가 온",
                "2133-0101", "3333-4444", "1234-****", "5555-6666", "XXXX-9999", "9876-5432", "880101-1******",
            )
            for (leak in forbiddenLeaks) {
                assertFalse(combined.contains(leak), "PII leak '$leak' survived in: $combined")
            }

            // 2. S3-05 blocks Korean-named unbadged KISA PDF
            assertEquals(
                "ERR_FEED_LICENSE_BLOCKED",
                assertFailsWith<Layer0Error> {
                    PublicFeedLoaders.loadS305MsitElectronicDocsRetention(
                        PublicFeedSampleBundles.sampleS305RetentionJson(),
                        candidateAttachmentNames = listOf("한국인터넷진흥원_전자문서안내서.pdf" to false),
                    )
                }.code,
            )

            // 3. BlockedFeedSourceGuard blocks BAI token without false-positiving on benign substrings like 'dubai'
            BlockedFeedSourceGuard.assertCommercialSafeSource("customs_dubai_tariff_info")
            assertEquals(
                "ERR_FEED_LICENSE_BLOCKED",
                assertFailsWith<Layer0Error> { BlockedFeedSourceGuard.assertCommercialSafeSource("BAI_AUDIT") }.code,
            )

            // 4. S3-01 XLSX using sharedStrings.xml (t="s") resolves industry code & name cleanly
            val sstXlsx = File(dir, "nts_15050748_sst.xlsx")
            val ct = """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>""".toByteArray()
            val wb = """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="경비율" sheetId="1" r:id="rId1"/></sheets></workbook>""".toByteArray()
            val wbRels = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""".toByteArray()
            val sst = """<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>722000</t></si><si><t>소프트웨어공급업</t></si><si><t>19.40</t></si><si><t>64.10</t></si></sst>""".toByteArray()
            val sheet = """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>연도</t></is></c></row><row r="2"><c r="A2"><v>2025</v></c><c r="B2" t="s"><v>0</v></c><c r="C2" t="s"><v>1</v></c><c r="D2" t="s"><v>2</v></c><c r="E2" t="s"><v>3</v></c></row></sheetData></worksheet>""".toByteArray()
            java.util.zip.ZipOutputStream(java.io.FileOutputStream(sstXlsx)).use { zout ->
                for ((n, b) in listOf(
                    "[Content_Types].xml" to ct,
                    "xl/workbook.xml" to wb,
                    "xl/_rels/workbook.xml.rels" to wbRels,
                    "xl/sharedStrings.xml" to sst,
                    "xl/worksheets/sheet1.xml" to sheet,
                )) {
                    zout.putNextEntry(java.util.zip.ZipEntry(n))
                    zout.write(b)
                    zout.closeEntry()
                }
            }
            val loadedSst = PublicFeedLoaders.loadS301NtsExpenseRatios("15050748", sstXlsx)
            assertEquals(1, loadedSst.value.size)
            assertEquals("722000", loadedSst.value[0].industryCode)
            assertEquals("소프트웨어공급업", loadedSst.value[0].industryName)
            assertEquals(ScaledDecimal(1940L, 2), loadedSst.value[0].basicExpenseRatePct)
            assertEquals(ScaledDecimal(6410L, 2), loadedSst.value[0].simpleExpenseRatePct)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test06 clean room pass 2 regressions verify linear phone regex exec_dt neutralization maxcell boundary spaced dropped names and loader bounds`() {
        // 1. M1: PHONE_RX linear-time on 60,000 spaces (zero quadratic ReDoS)
        val phoneStress = "(02)1234" + " ".repeat(60_000) + "X"
        val t0 = System.nanoTime()
        val (cleanStress, _) = PublicFeedPiiSanitizer.sanitizeFreeText(phoneStress)
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
        assertTrue(elapsedMs < 1_000L, "PHONE_RX took ${elapsedMs}ms (expected <1000ms)")
        assertTrue(cleanStress.startsWith("(02)1234"))

        // 2. L2 + EMAIL_RX ReDoS regression: Cell at exact maxCellChars starting with '=' AND pathological
        //    email-like domain runs must both finish in <1000ms (linear time, zero quadratic backtracking).
        val exactCapFormula = "=" + "A".repeat(ArchiveSecurityLimits.DEFAULT.maxCellChars - 1)
        val t1 = System.nanoTime()
        val (cleanExact, _) = PublicFeedPiiSanitizer.sanitizeFreeText(exactCapFormula)
        val exactElapsedMs = (System.nanoTime() - t1) / 1_000_000L
        assertTrue(exactElapsedMs < 1_000L, "exactCapFormula sanitize took ${exactElapsedMs}ms (expected <1000ms)")
        assertTrue(cleanExact.startsWith("'="))

        val emailRedosStress = "a@" + "a.".repeat(30_000) + "!"
        val t2 = System.nanoTime()
        PublicFeedPiiSanitizer.sanitizeFreeText(emailRedosStress)
        val emailElapsedMs = (System.nanoTime() - t2) / 1_000_000L
        assertTrue(emailElapsedMs < 1_000L, "EMAIL_RX stress took ${emailElapsedMs}ms (expected <1000ms)")

        assertEquals(
            "ERR_CSV_CELL_TOO_LARGE",
            assertFailsWith<Layer0Error> {
                PublicFeedPiiSanitizer.sanitizeFreeText("A".repeat(ArchiveSecurityLimits.DEFAULT.maxCellChars + 1))
            }.code,
        )

        // 3. M2: EXEC_DT / 집행일시 CSV formula injection is neutralized across C1-01 and C1-02
        val hostileC101 = """{"odExpense":{"row":[{"ORG_NM":"서울특별시","DEPT_NM":"재무과","EXEC_DT":"=CMD|'/C calc'!A0","TITLE":"정상간담회","EXEC_PURPOSE":"시책협의","EXEC_AMOUNT":"100000","WRITER":"홍 길 동"}]}}""".toByteArray()
        val loadedC101 = PublicFeedLoaders.loadC101SeoulOdExpense(hostileC101)
        assertTrue(loadedC101.value[0].executedOn.startsWith("'="), "Expected EXEC_DT neutralized: ${loadedC101.value[0].executedOn}")

        val hostileC102Csv = "기관명,부서명,집행일시,제목,집행목적,집행금액,작성자\n국세청,징세과,\"=1+1\",\"홍길동 회의\",\"홍 길 동 협의\",100000,\"홍 길 동\"\n".toByteArray()
        val loadedC102 = PublicFeedLoaders.loadC102DataGoKrInstitutionalExpense("15090703", hostileC102Csv)
        assertTrue(loadedC102.value[0].executedOn.startsWith("'="))
        // L4: Spaced name in dropped column ('홍 길 동') scrubs BOTH spaced and compact occurrences!
        assertFalse(loadedC102.value[0].sanitizedTitle.contains("홍길동"))
        assertFalse(loadedC102.value[0].sanitizedExecPurpose.contains("홍 길 동"))

        // 4. L4: assertZeroPiiLeak catches residual labeled official name if bypass ever attempted
        assertEquals(
            "ERR_PII_NAME_LEAK",
            assertFailsWith<Layer0Error> {
                PublicFeedPiiSanitizer.assertZeroPiiLeak(mapOf("TITLE" to "참석자: 김가온, 박서준"))
            }.code,
        )

        // 5. L4/L5: CSV & JSON byte caps and BT-02 PDF magic refusal on C1-02/C5-03/S3-03/C1-01
        val tinyLimits = ArchiveSecurityLimits(
            maxEntryUncompressedBytes = 32L,
            maxTotalUncompressedBytes = 32L,
            maxCsvBytes = 32L,
        )
        assertEquals(
            "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
            assertFailsWith<Layer0Error> {
                PublicFeedLoaders.loadC503NtsPublicInterestStatsCsv("15121136", "big.csv", "a,b,c,d,e\n".repeat(10).toByteArray(), limits = tinyLimits)
            }.code,
        )
        assertEquals(
            "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
            assertFailsWith<Layer0Error> {
                PublicFeedLoaders.loadS303MoelMinimumWage("a,b,c,d,e\n".repeat(10).toByteArray(), null, limits = tinyLimits)
            }.code,
        )
        assertEquals(
            "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
            assertFailsWith<Layer0Error> {
                PublicFeedLoaders.loadC101SeoulOdExpense(hostileC101, limits = tinyLimits)
            }.code,
        )
        val fakePdfBytes = "%PDF-1.7\n1 0 obj\n".toByteArray()
        assertEquals(
            "ERR_BT02_OCR_INTAKE_DISABLED_VERIFIED",
            assertFailsWith<Layer0Error> {
                PublicFeedLoaders.loadS303MoelMinimumWage(fakePdfBytes, null)
            }.code,
        )
        assertEquals(
            "ERR_BT02_OCR_INTAKE_DISABLED_VERIFIED",
            assertFailsWith<Layer0Error> {
                PublicFeedLoaders.loadC102DataGoKrInstitutionalExpense("15090703", fakePdfBytes)
            }.code,
        )
    }

    @Test
    fun `test07 blind audit d01 and d06 regressions scrub all spaced paren multi-name phone rrn vectors end-to-end while preserving corporate action nouns`() {
        val payload = """
            {
              "odExpense": {
                "list_total_count": 2,
                "row": [
                  {
                    "ORG_NM": "서울특별시",
                    "DEPT_NM": "재무국 세무과",
                    "EXEC_DT": "2026-11-01 12:00",
                    "TITLE": "이 산 외 3명, 남궁 민수 과장, 남 궁 민 수 외 다수, 홍길동(팀장), 김철수(재무과장), 과장(이도현), 팀장(최동욱, 정수진), 김민수, 강태우 과장, 윤재호 등",
                    "EXEC_PURPOSE": "홍길동 주무관 업무협의 및 재무과장 간담회, 세무과장 시책추진, 팀장 정산 (박 영 희, 남 궁 민 수, 010 1234 5678, 02 2133 0101, 02)2133-0101, 02) 2133-0101, 07012345678, 880101 - 1234567, 880101-1●●●●●●, 880101-1xxxxxx, 880101-1XXXXXX)",
                    "EXEC_AMOUNT": "350,000",
                    "ATTENDEE_CNT": "8",
                    "WRITER": "박영희",
                    "TARGET_NM": "남궁민수",
                    "TELNO": "02) 2133-0101"
                  },
                  {
                    "ORG_NM": "서울특별시",
                    "DEPT_NM": "기획조정실",
                    "EXEC_DT": "2026-11-02 18:00",
                    "TITLE": "이 산 등 참석자 협의 김 철수 팀장",
                    "EXEC_PURPOSE": "재무과장 업무협의 오찬 정산 (0701234567)",
                    "EXEC_AMOUNT": "150,000",
                    "ATTENDEE_CNT": "3",
                    "WRITER": "이산",
                    "TARGET_NM": "김철수",
                    "TELNO": "010 1234 5678"
                  }
                ]
              }
            }
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val loaded = PublicFeedLoaders.loadC101SeoulOdExpense(payload, mode = "sample")
        assertEquals(2, loaded.value.size)

        val r0 = loaded.value[0]
        val r1 = loaded.value[1]
        val combined0 = "${r0.sanitizedTitle} | ${r0.sanitizedExecPurpose}"
        val combined1 = "${r1.sanitizedTitle} | ${r1.sanitizedExecPurpose}"

        val forbiddenRow0 = listOf(
            "이 산", "남궁 민수", "남 궁 민 수", "남궁민수", "홍길동", "김철수", "이도현",
            "최동욱", "정수진", "김민수", "강태우", "윤재호", "박 영 희", "박영희",
            "010 1234 5678", "02 2133 0101", "02)2133-0101", "02) 2133-0101", "07012345678",
            "880101 - 1234567", "880101-1●●●●●●", "880101-1xxxxxx", "880101-1XXXXXX",
        )
        for (leak in forbiddenRow0) {
            assertFalse(combined0.contains(leak), "D-01 leak '$leak' survived in row0: $combined0")
        }
        for (leak in listOf("이 산", "이산", "김 철수", "김철수", "0701234567")) {
            assertFalse(combined1.contains(leak), "D-01 leak '$leak' survived in row1: $combined1")
        }

        // D-06: benign corporate action nouns after titles MUST survive intact (never corrupted to [REDACTED_OFFICIAL]).
        assertTrue(r0.sanitizedExecPurpose.contains("업무협의"), "D-06 corrupted '업무협의': ${r0.sanitizedExecPurpose}")
        assertTrue(r0.sanitizedExecPurpose.contains("간담회"), "D-06 corrupted '간담회': ${r0.sanitizedExecPurpose}")
        assertTrue(r0.sanitizedExecPurpose.contains("시책추진"), "D-06 corrupted '시책추진': ${r0.sanitizedExecPurpose}")
        assertTrue(r0.sanitizedExecPurpose.contains("정산"), "D-06 corrupted '정산': ${r0.sanitizedExecPurpose}")
        assertTrue(r1.sanitizedExecPurpose.contains("업무협의"), "D-06 corrupted '업무협의' in row1: ${r1.sanitizedExecPurpose}")

        // D-01: assertZeroPiiLeak MUST enforce ALL official-name regexes & flexible-space dropped names.
        val leakProbes = listOf(
            "홍길동(팀장)",
            "김철수(재무과장)",
            "과장(김철수)",
            "팀장(홍길동, 박영희)",
            "김철수, 박영희 과장",
            "과장 김철수",
            "김가온주무관",
            "남궁 민수 외 다수",
            "이 산 등",
        )
        for (probe in leakProbes) {
            assertEquals(
                "ERR_PII_NAME_LEAK",
                assertFailsWith<Layer0Error>("Expected assertZeroPiiLeak to reject '$probe'") {
                    PublicFeedPiiSanitizer.assertZeroPiiLeak(mapOf("TITLE" to probe))
                }.code,
            )
        }
        assertEquals(
            "ERR_PII_NAME_LEAK",
            assertFailsWith<Layer0Error>("Expected assertZeroPiiLeak to reject spaced variant of explicit dropped name") {
                PublicFeedPiiSanitizer.assertZeroPiiLeak(mapOf("TITLE" to "박 영 희 업무협의"), setOf("박영희"))
            }.code,
        )
        // Benign corporate action nouns after titles must pass assertZeroPiiLeak cleanly.
        PublicFeedPiiSanitizer.assertZeroPiiLeak(
            mapOf("EXEC_PURPOSE" to "[REDACTED_OFFICIAL] 주무관 업무협의 재무과장 간담회 세무과장 시책추진 팀장 정산"),
        )
    }
}
