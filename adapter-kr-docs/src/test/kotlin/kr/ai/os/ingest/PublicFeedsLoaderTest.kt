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
}
