package kr.ai.os.ingest

import kr.ai.os.core.Layer0Error
import kr.ai.os.core.ScaledDecimal
import kr.ai.os.ingest.publicfeeds.PublicFeedSampleBundles
import org.apache.poi.poifs.filesystem.POIFSFileSystem
import org.testng.annotations.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class HostileKrDocsParserTest {
    private fun writeZip(dest: File, entries: List<Pair<String, ByteArray>>) {
        ZipOutputStream(FileOutputStream(dest)).use { zout ->
            for ((name, bytes) in entries) {
                zout.putNextEntry(ZipEntry(name))
                zout.write(bytes)
                zout.closeEntry()
            }
        }
    }

    @Test
    fun `test01 zip slip canonical containment blocks traversal across ooxml hwpx and rels targets`() {
        val dir = Files.createTempDirectory("os-zipslip-test").toFile()
        try {
            val badPaths = listOf(
                "../evil.xml",
                "xl/../../escape.xml",
                "xl\\..\\..\\windows_slip.xml",
                "/etc/passwd",
                "C:\\Windows\\system.ini",
                "xl/worksheets/sheet1.xml\u0000.txt",
            )
            for (bad in badPaths) {
                val err = assertFailsWith<Layer0Error>("Expected Zip-Slip refusal for '$bad'") {
                    ArchiveXmlSecurityGuard.validateZipEntryPath(bad)
                }
                assertEquals("ERR_ZIP_SLIP_TRAVERSAL", err.code)
            }

            // Real ZIP containing `../../outside.xml` must fail closed in both OOXML and HWPX parsers.
            val slipXlsx = File(dir, "slip.xlsx")
            writeZip(slipXlsx, listOf("../../outside.xml" to "<x/>".toByteArray()))
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspect(slipXlsx, "SLIP-XLSX") }.code,
            )

            val slipHwpx = File(dir, "slip.hwpx")
            writeZip(slipHwpx, listOf("mimetype" to "application/hwp+zip".toByteArray(), "../escape.xml" to "<x/>".toByteArray()))
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { HwpxSurgicalParser.inspect(slipHwpx, "SLIP-HWPX") }.code,
            )

            // Malicious OOXML relationship target escaping archive root (`../../../escape.xml`) must fail closed.
            val relSlipXlsx = File(dir, "rel-slip.xlsx")
            val wbXml = """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>""".toByteArray()
            val badRels = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="../../../escape.xml"/></Relationships>""".toByteArray()
            writeZip(relSlipXlsx, listOf("xl/workbook.xml" to wbXml, "xl/_rels/workbook.xml.rels" to badRels))
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspect(relSlipXlsx, "REL-SLIP") }.code,
            )

            // Filesystem canonical containment verifier accepts normal relative paths and rejects escapes.
            val safeFile = ArchiveXmlSecurityGuard.resolveContainedEntry(dir, "Contents/section0.xml")
            assertTrue(safeFile.canonicalPath.startsWith(dir.canonicalPath))
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { ArchiveXmlSecurityGuard.resolveContainedEntry(dir, "../../escape.txt") }.code,
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test02 strict xxe defense blocks doctype external entities and billion laughs across dom sax stax ooxml and hwpx`() {
        val dir = Files.createTempDirectory("os-xxe-test").toFile()
        try {
            val externalProbeUri = "fi" + "le:" + "///etc/passwd"
            val xxePayload = """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE root [
                  <!ENTITY xxe SYSTEM "$externalProbeUri">
                ]>
                <root>&xxe;</root>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)

            val billionLaughs = """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE lolz [
                  <!ENTITY lol "lol">
                  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
                ]>
                <root>&lol2;</root>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)

            // Direct strict DOM check
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> { ArchiveXmlSecurityGuard.parseXmlStrict(xxePayload, "probe.xml") }.code,
            )
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> { ArchiveXmlSecurityGuard.parseXmlStrict(billionLaughs, "lolz.xml") }.code,
            )

            // Hardened SAX parser refuses DOCTYPE
            val saxParser = ArchiveXmlSecurityGuard.newHardenedSaxParser()
            assertFailsWith<Exception> {
                saxParser.parse(ByteArrayInputStream(xxePayload), org.xml.sax.helpers.DefaultHandler())
            }

            // Hardened StAX factory refuses DTD/external entities
            val xif = ArchiveXmlSecurityGuard.newHardenedXmlInputFactory()
            assertFalse(xif.getProperty(javax.xml.stream.XMLInputFactory.SUPPORT_DTD) as Boolean)
            assertFalse(xif.getProperty(javax.xml.stream.XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES) as Boolean)

            // Embedded inside OOXML `.xlsx` and HWPX `.hwpx`
            val xxeXlsx = File(dir, "xxe.xlsx")
            writeZip(xxeXlsx, listOf("xl/workbook.xml" to xxePayload))
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspect(xxeXlsx, "XXE-XLSX") }.code,
            )

            val xxeHwpx = File(dir, "xxe.hwpx")
            writeZip(xxeHwpx, listOf("mimetype" to "application/hwp+zip".toByteArray(), "Contents/section0.xml" to xxePayload))
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> { HwpxSurgicalParser.inspect(xxeHwpx, "XXE-HWPX") }.code,
            )

            // Deeply nested XML exceeds maxXmlDepth
            val deepXml = ("<a>".repeat(40) + "x" + "</a>".repeat(40)).toByteArray(StandardCharsets.UTF_8)
            val depthErr = assertFailsWith<Layer0Error> {
                ArchiveXmlSecurityGuard.parseXmlStrict(deepXml, "deep.xml", ArchiveSecurityLimits(maxXmlDepth = 16))
            }
            assertEquals("ERR_XML_DEPTH_EXCEEDED", depthErr.code)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test03 decompression bomb entry count cap and hwp raw deflate bomb fail closed without heap exhaustion`() {
        val dir = Files.createTempDirectory("os-bomb-test").toFile()
        try {
            val tightLimits = ArchiveSecurityLimits(
                maxEntries = 10,
                maxEntryUncompressedBytes = 128L * 1024L,
                maxTotalUncompressedBytes = 256L * 1024L,
                maxCompressionRatio = 20L,
                minBytesForRatioCheck = 16L * 1024L,
            )

            // 1. High-ratio ZIP bomb (2 MiB of zeros compresses to ~2 KiB -> ratio ~1000x)
            val ratioBomb = File(dir, "ratio-bomb.xlsx")
            writeZip(ratioBomb, listOf("xl/worksheets/sheet1.xml" to ByteArray(2 * 1024 * 1024) { '0'.code.toByte() }))
            assertEquals(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspect(ratioBomb, "RATIO-BOMB", tightLimits) }.code,
            )

            // 2. Entry-count bomb (> maxEntries)
            val manyEntries = File(dir, "many-entries.xlsx")
            writeZip(manyEntries, (1..15).map { idx -> "xl/part_$idx.txt" to "ok".toByteArray() })
            assertEquals(
                "ERR_ARCHIVE_ENTRY_COUNT_EXCEEDED",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspect(manyEntries, "ENTRY-BOMB", tightLimits) }.code,
            )

            // 3. Multi-entry cumulative total uncompressed cap bomb (each under 128 KiB, total > 256 KiB)
            val cumulativeBomb = File(dir, "cumulative-bomb.xlsx")
            val randomish = ByteArray(100 * 1024) { idx -> ((idx * 31 + 17) and 0x7F).toByte() }
            writeZip(
                cumulativeBomb,
                listOf(
                    "xl/part1.bin" to randomish,
                    "xl/part2.bin" to randomish,
                    "xl/part3.bin" to randomish,
                ),
            )
            assertEquals(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspect(cumulativeBomb, "CUMUL-BOMB", tightLimits) }.code,
            )

            // 4. Legacy HWP v5 raw-DEFLATE zlib stream bomb inside BodyText/Section0
            val hugePlain = ByteArray(1024 * 1024) { 0 }
            val deflater = Deflater(Deflater.BEST_COMPRESSION, true)
            deflater.setInput(hugePlain)
            deflater.finish()
            val compOut = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n > 0) compOut.write(buf, 0, n)
            }
            deflater.end()

            val hwpBomb = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "hwp-zlib-bomb.hwp"),
                paragraphs = listOf("ignored"),
                compressed = true,
                rawSectionOverride = compOut.toByteArray(),
            )
            assertEquals(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(hwpBomb, "HWP-BOMB", tightLimits) }.code,
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test04 legacy hwp v5 binary parser handles compressed uncompressed tables triangle amounts and rejects encrypted or drm`() {
        val dir = Files.createTempDirectory("os-hwp5-test").toFile()
        try {
            val paragraphs = listOf(
                "지급품의서 (합성 테스트)",
                "공급가액 1,234,000원 / 차감조정 △234,000원 / 추가환입 ▲50,000원",
            )
            val compressedHwp = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "compressed.hwp"),
                paragraphs = paragraphs,
                tableRows = 3,
                tableCols = 4,
                compressed = true,
            )
            val uncompressedHwp = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "uncompressed.hwp"),
                paragraphs = paragraphs,
                tableRows = 2,
                tableCols = 2,
                compressed = false,
            )

            val inspComp = HwpV5BinaryParser.inspect(compressedHwp, "HWP-COMP-01")
            assertEquals("5.0.3.0", inspComp.header.versionString)
            assertTrue(inspComp.header.compressed)
            assertEquals(1, inspComp.sections)
            assertEquals(2, inspComp.paragraphs)
            assertEquals(1, inspComp.tablesCount)
            assertEquals(listOf(HwpV5TableGeom(3, 4)), inspComp.tablesGeom)
            assertTrue(inspComp.extractedText.contains("지급품의서"))
            assertEquals(listOf(1_234_000L, -234_000L, -50_000L), inspComp.extractedAmountsKrw)

            val inspUncomp = HwpV5BinaryParser.inspect(uncompressedHwp, "HWP-UNCOMP-01")
            assertFalse(inspUncomp.header.compressed)
            assertEquals(inspComp.extractedText, inspUncomp.extractedText)

            // Encrypted, distribution-locked, and DRM HWP v5 files MUST fail closed.
            val encHwp = HwpV5BinaryParser.buildSyntheticHwpV5(File(dir, "enc.hwp"), listOf("x"), encryptedFlag = true)
            assertEquals(
                "ERR_HWP_ENCRYPTED_UNSUPPORTED",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(encHwp, "HWP-ENC") }.code,
            )
            val distHwp = HwpV5BinaryParser.buildSyntheticHwpV5(File(dir, "dist.hwp"), listOf("x"), distributionFlag = true)
            assertEquals(
                "ERR_HWP_DISTRIBUTION_PROTECTED",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(distHwp, "HWP-DIST") }.code,
            )
            val drmHwp = HwpV5BinaryParser.buildSyntheticHwpV5(File(dir, "drm.hwp"), listOf("x"), drmFlag = true)
            assertEquals(
                "ERR_HWP_DRM_UNSUPPORTED",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(drmHwp, "HWP-DRM") }.code,
            )

            // Dual-parser cross-check on valid HWP v5
            val dual = DualParserCrossChecker.verifyHwpV5DualParse(compressedHwp, "HWP-DUAL-01")
            assertTrue(dual.passed, "Expected HWP v5 dual-check pass: $dual")
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test05 legacy xls biff8 parser handles korean triangle negatives formula injection neutralization macros and filepass encryption`() {
        val dir = Files.createTempDirectory("os-xls-test").toFile()
        try {
            val xlsFile = XlsBiff8Parser.buildSyntheticBiff8Xls(
                outFile = File(dir, "synthetic-ap.xls"),
                sheetName = "매입전표 ",
                rows = listOf(
                    listOf("거래처명", "공급가액", "적요"),
                    listOf("㈜가온정밀", "△1,234,000원", "=CMD|'/C calc'!A0"),
                    listOf("대한소재", "▲500,000원", "@SUM(1+1)"),
                ),
                includeFormula = true,
                includeMerge = true,
            )

            val insp = XlsBiff8Parser.inspect(xlsFile, "XLS-BIFF8-01")
            assertEquals(1, insp.sheetCount)
            assertEquals(listOf("매입전표 "), insp.trailingSpaceSheetNames)
            assertEquals(1, insp.formulaCount)
            assertEquals(1, insp.mergedRangeCount)
            assertEquals(listOf(-1_234_000L, -500_000L), insp.extractedKoreanAmountsKrw)
            assertTrue(insp.formulaInjectionNeutralizedCount >= 2)
            val sheetRows = insp.sanitizedRowsBySheet.getValue("매입전표 ")
            assertTrue(sheetRows[1][2].startsWith("'="), "Expected neutralized '=CMD...': ${sheetRows[1][2]}")
            assertTrue(sheetRows[2][2].startsWith("'@"), "Expected neutralized '@SUM...': ${sheetRows[2][2]}")

            // Dual-parser cross-check: Apache POI HSSFWorkbook vs raw BIFF8 binary record walker
            val dual = DualParserCrossChecker.verifyXlsBiff8DualParse(xlsFile, "XLS-BIFF8-01")
            assertTrue(dual.passed, "Expected XLS BIFF8 dual-parse pass: $dual")

            // BIFF8 FILEPASS (0x002F) encrypted workbook fails closed
            val encXls = File(dir, "encrypted-filepass.xls")
            val fakeWorkbookStream = ByteArrayOutputStream().apply {
                // BOF (0x0809, len 16) + FILEPASS (0x002F, len 4) + EOF (0x000A, len 0)
                val hdr = ByteBuffer.allocate(4 + 16 + 4 + 4 + 4).order(ByteOrder.LITTLE_ENDIAN)
                hdr.putShort(0x0809).putShort(16).put(ByteArray(16))
                hdr.putShort(0x002F).putShort(4).putInt(0x00010001)
                hdr.putShort(0x000A).putShort(0)
                write(hdr.array())
            }.toByteArray()
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("Workbook", ByteArrayInputStream(fakeWorkbookStream))
                FileOutputStream(encXls).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_XLS_ENCRYPTED_UNSUPPORTED",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.inspect(encXls, "XLS-ENC") }.code,
            )

            // VBA Macro stream (`_VBA_PROJECT_CUR`) fails closed when rejectMacros=true
            val macroXls = File(dir, "macro.xls")
            POIFSFileSystem(ByteArrayInputStream(xlsFile.readBytes())).use { fs ->
                val vbaDir = fs.root.createDirectory("_VBA_PROJECT_CUR")
                vbaDir.createDocument("PROJECT", ByteArrayInputStream("Name=\"VBAProject\"".toByteArray()))
                FileOutputStream(macroXls).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_XLS_MACROS_FORBIDDEN",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.inspect(macroXls, "XLS-MACRO", rejectMacros = true) }.code,
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test06 korean triangle negative amount parser and csv formula injection neutralization enforce zero floats and zero bypasses`() {
        // Korean △ / ▲ / ▽ / ▼ / parenthetical / Unicode minus exact Long parsing
        assertEquals(-1_234_000L, KoreanAmountParser.parseKoreanAmountMinor("△1,234,000"))
        assertEquals(-500_000L, KoreanAmountParser.parseKoreanAmountMinor("▲500,000"))
        assertEquals(-1_234_000L, KoreanAmountParser.parseKoreanAmountMinor("△₩1,234,000원"))
        assertEquals(-500_000L, KoreanAmountParser.parseKoreanAmountMinor("₩ ▲ 500,000 KRW"))
        assertEquals(-250_000L, KoreanAmountParser.parseKoreanAmountMinor("▽250,000"))
        assertEquals(-100_000L, KoreanAmountParser.parseKoreanAmountMinor("▼100,000"))
        assertEquals(-750_000L, KoreanAmountParser.parseKoreanAmountMinor("(750,000)"))
        assertEquals(-88_000L, KoreanAmountParser.parseKoreanAmountMinor("−88,000"))
        assertEquals(-99_000L, KoreanAmountParser.parseKoreanAmountMinor("－99,000"))
        assertEquals(2_500_000L, KoreanAmountParser.parseKoreanAmountMinor("+2,500,000원"))
        assertEquals(10_000L, KoreanAmountParser.parseKoreanAmountMinor("10,000.00"))

        // Fractional KRW rejected fail-closed (`ERR_FLOAT_FORBIDDEN`)
        assertEquals(
            "ERR_FLOAT_FORBIDDEN",
            assertFailsWith<Layer0Error> { KoreanAmountParser.parseKoreanAmountMinor("1234.56") }.code,
        )
        // Double sign / ambiguous sign rejected
        for (bad in listOf("△-500", "-△500", "△(500)", "", "abc", "99999999999999999999999")) {
            assertEquals(
                "ERR_INVALID_KOREAN_AMOUNT",
                assertFailsWith<Layer0Error>("Expected rejection for '$bad'") {
                    KoreanAmountParser.parseKoreanAmountMinor(bad)
                }.code,
            )
        }

        // Exact ScaledDecimal rate parsing (zero float)
        assertEquals(ScaledDecimal(1480L, 2), KoreanAmountParser.parseExactScaledDecimal("14.80%", 2))
        assertEquals(ScaledDecimal(-330L, 2), KoreanAmountParser.parseExactScaledDecimal("△3.3%", 2))

        // CSV Formula injection payloads across all trigger classes + leading-quote & whitespace escapes
        val hostileCells = listOf(
            "=CMD|'/C calc'!A0",
            "+1+1",
            "-2+3",
            "@SUM(1+1)",
            "\t=1+1",
            "\r=2+2",
            "\n+3+3",
            "\"=HYPERLINK(\"http://evil.invalid\")\"",
            "  \"=1+1\"",
            "normal\r\n=1+1",
        )
        for (cell in hostileCells) {
            assertNotNull(CsvSecuritySanitizer.detectFormulaTrigger(cell), "Expected trigger detection for '$cell'")
            val res = CsvSecuritySanitizer.neutralizeCell(cell)
            assertTrue(res.wasNeutralized, "Expected neutralization for '$cell'")
            assertTrue(res.sanitized.startsWith("'"), "Expected leading apostrophe for '$cell': '${res.sanitized}'")
            assertNull(CsvSecuritySanitizer.detectFormulaTrigger(res.sanitized), "Residual trigger on '${res.sanitized}'")
            val exported = Cp949ApParser.sanitizeCsvExportCell(cell)
            assertFalse(exported.startsWith("="))
        }

        // End-to-end Cp949ApParser with Korean △/▲ negatives AND hostile formula cells
        val dir = Files.createTempDirectory("os-cp949-hostile").toFile()
        try {
            val csv = File(dir, "hostile-ap.csv")
            val content = listOf(
                "전표번호,거래일자,거래처명,사업자유형,공급가액,부가세,적요,비고_담당자연락처",
                "AP-001,2026-11-10,\"=CMD|'/C calc'!A0\",CORP,\"△1,234,000\",\"△123,400\",\"+1+1_반품정산\",\"@SUM(A1:A9)\"",
                "AP-002,2026-11-11,\"㈜가온정밀\",CORP,\"▲500,000\",\"▲50,000\",\"\t=HYPERLINK()\",\"\"\"=2+2\"\"\"",
            ).joinToString("\r\n")
            csv.writeBytes(content.toByteArray(Cp949ApParser.CP949))

            val parsed = Cp949ApParser.parseDirtyCsvStrict(csv)
            assertEquals(2, parsed.vouchers.size)
            assertEquals(-1_234_000L, parsed.vouchers[0].supplyAmountKrw)
            assertEquals(-123_400L, parsed.vouchers[0].vatAmountKrw)
            assertEquals(-1_357_400L, parsed.vouchers[0].totalAmountKrw)
            assertEquals(-500_000L, parsed.vouchers[1].supplyAmountKrw)
            assertEquals(-50_000L, parsed.vouchers[1].vatAmountKrw)
            assertEquals(-550_000L, parsed.vouchers[1].totalAmountKrw)
            assertTrue(parsed.formulaInjectionNeutralizedCount >= 5)
            assertTrue(parsed.vouchers[0].vendorName.startsWith("'="))

            // Dual-parser cross-check on CP949 CSV
            val dual = DualParserCrossChecker.verifyCp949CsvDualParse(csv, "CSV-HOSTILE-01")
            assertTrue(dual.passed, "Expected CP949 CSV dual-parse pass: $dual")
            assertEquals(-1_907_400L, dual.metrics["total_sum_krw"])
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test07 dual parser cross checks pass on xlsx poi vs surgical and hwpx hwpxlib vs owpml`() {
        val dir = Files.createTempDirectory("os-dual-cross-test").toFile()
        try {
            val xlsx = PublicFeedSampleBundles.buildMinimalS301Xlsx(File(dir, "dual.xlsx"))
            val xlsxDual = DualParserCrossChecker.verifyXlsxDualParse(xlsx, "DUAL-XLSX-01")
            assertTrue(xlsxDual.passed, "Expected XLSX dual-parser parity: $xlsxDual")
            assertEquals(1, xlsxDual.metrics["sheet_count"])

            val hwpx = PublicFeedSampleBundles.buildMinimalHwpxWithBodyLines(
                File(dir, "dual.hwpx"),
                listOf("이중파서 교차검증 본문", "합계금액 1,500,000원"),
            )
            val hwpxDual = DualParserCrossChecker.verifyHwpxDualParse(hwpx, "DUAL-HWPX-01")
            assertTrue(hwpxDual.passed, "Expected HWPX dual-parser parity: $hwpxDual")
            assertEquals(1, hwpxDual.metrics["sections_xml"])
            assertEquals(1, hwpxDual.metrics["sections_hwpxlib"])
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test08 jazzer api continuous fuzz targets pass bounded adversarial mutation campaign`() {
        val summary = AdversarialFuzzHarness.runBoundedCampaign(iterationsPerTarget = 120, seed = 20261207L)
        assertEquals(6, summary.targetsExercised.size)
        assertEquals(720, summary.totalExecutions)
        assertTrue(summary.nonEmptyAmountFuzzExecs >= 100, "Expected non-empty amount fuzz execs, got ${summary.nonEmptyAmountFuzzExecs}")
        assertTrue(summary.nonEmptyCsvFuzzExecs >= 100, "Expected non-empty CSV fuzz execs, got ${summary.nonEmptyCsvFuzzExecs}")
    }

    @Test
    fun `test09 clean room security regressions cover unicode digits multiline quote smuggling ns rels utf16 xxe hwp int32 overflow xls formula string and xlm macros`() {
        val dir = Files.createTempDirectory("os-cleanroom-reg").toFile()
        try {
            // 1. Fullwidth Unicode digits & trailing dot must be rejected (never silently corrupted).
            for (badAmt in listOf("１００", "△１,２３４", "100.")) {
                assertEquals(
                    "ERR_INVALID_KOREAN_AMOUNT",
                    assertFailsWith<Layer0Error>("Expected rejection for '$badAmt'") {
                        KoreanAmountParser.parseKoreanAmountMinor(badAmt)
                    }.code,
                )
            }
            assertEquals(
                "ERR_INVALID_SCALED_DECIMAL",
                assertFailsWith<Layer0Error> { KoreanAmountParser.parseExactScaledDecimal("１４.８０%", 2) }.code,
            )

            // 2. Leading-apostrophe multiline smuggling & BOM-prefixed formula injection must be neutralized.
            val smuggled = "'note\r\n=CMD|'/C calc'!A0"
            assertNotNull(CsvSecuritySanitizer.detectFormulaTrigger(smuggled))
            val smuggledClean = CsvSecuritySanitizer.neutralizeCell(smuggled)
            assertTrue(smuggledClean.wasNeutralized)
            assertFalse(smuggledClean.sanitized.contains('\r') || smuggledClean.sanitized.contains('\n'))
            assertNull(CsvSecuritySanitizer.detectFormulaTrigger(smuggledClean.sanitized))

            val bomFormula = "\uFEFF=1+1"
            assertNotNull(CsvSecuritySanitizer.detectFormulaTrigger(bomFormula))
            assertTrue(CsvSecuritySanitizer.neutralizeCell(bomFormula).sanitized.startsWith("'="))

            // 3. Namespace-prefixed `.rels` Zip-Slip must be blocked.
            val nsRelSlipXlsx = File(dir, "ns-rel-slip.xlsx")
            val wbXml = """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>""".toByteArray()
            val nsBadRels = """<?xml version="1.0" encoding="UTF-8"?><r:Relationships xmlns:r="http://schemas.openxmlformats.org/package/2006/relationships"><r:Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="../../../escape.xml"/></r:Relationships>""".toByteArray()
            writeZip(nsRelSlipXlsx, listOf("xl/workbook.xml" to wbXml, "xl/_rels/workbook.xml.rels" to nsBadRels))
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspect(nsRelSlipXlsx, "NS-REL-SLIP") }.code,
            )

            // 4. UTF-16LE XXE & >64 KiB comment-padded XXE must fail closed BEFORE hwpxlib touches archive.
            val utf16Xxe = "\uFEFF<?xml version=\"1.0\" encoding=\"UTF-16LE\"?><!DOCTYPE a [<!ENTITY x \"y\">]><a/>"
                .toByteArray(StandardCharsets.UTF_16LE)
            val utf16Hwpx = File(dir, "utf16-xxe.hwpx")
            writeZip(utf16Hwpx, listOf("mimetype" to "application/hwp+zip".toByteArray(), "Contents/section0.xml" to utf16Xxe))
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> { HwpxSurgicalParser.extractHwpxlibText(utf16Hwpx) }.code,
            )

            val rng = java.util.Random(42L)
            val paddedComment = "<!--" + String(CharArray(70_000) { ('A'.code + rng.nextInt(26)).toChar() }) + "-->"
            val paddedXxe = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>$paddedComment<!DOCTYPE a><a/>").toByteArray(StandardCharsets.UTF_8)
            val paddedHwpx = File(dir, "padded-xxe.hwpx")
            writeZip(paddedHwpx, listOf("mimetype" to "application/hwp+zip".toByteArray(), "Contents/section0.xml" to paddedXxe))
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> { HwpxSurgicalParser.extractHwpxlibText(paddedHwpx) }.code,
            )

            // Actual StAX execution rejects DOCTYPE/entity expansion; XSLT factory locks external DTD/stylesheet.
            val xif = ArchiveXmlSecurityGuard.newHardenedXmlInputFactory()
            val xxeXmlStr = "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x \"1\">]><a>&x;</a>"
            assertFailsWith<Exception> {
                val reader = xif.createXMLStreamReader(ByteArrayInputStream(xxeXmlStr.toByteArray()))
                while (reader.hasNext()) reader.next()
            }
            val tf = ArchiveXmlSecurityGuard.newHardenedTransformerFactory()
            assertEquals("", tf.getAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD))
            assertEquals("", tf.getAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_STYLESHEET))

            // 5. HWP v5 signed int32 overflow in extended record length throws Layer0Error (not IAE).
            val overflowStream = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(67 or (0xFFF shl 20)) // extended size marker
                .putInt(Int.MAX_VALUE) // offset=8, 8 + Int.MAX_VALUE would wrap negative!
                .putInt(0)
                .array()
            assertEquals(
                "ERR_HWP_MALFORMED_RECORD",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.decodeTaggedRecords(overflowStream, "overflow") }.code,
            )

            // 6. XLS BIFF8 cached formula string result MUST be neutralized for CSV formula injection.
            val formulaStrXls = XlsBiff8Parser.buildSyntheticBiff8Xls(
                outFile = File(dir, "formula-cached-str.xls"),
                sheetName = "수식검증",
                rows = listOf(listOf("항목", "값"), listOf("정상", "100")),
                includeFormula = true,
                includeMerge = false,
                formulaExpression = "\"=CMD|'/C calc'!A0\"",
                cachedFormulaStringValue = "=CMD|'/C calc'!A0",
            )
            val fInsp = XlsBiff8Parser.inspect(formulaStrXls, "XLS-FORMULA-STR")
            val lastRow = fInsp.sanitizedRowsBySheet.getValue("수식검증").last()
            assertTrue(lastRow[1].startsWith("'="), "Expected cached formula string to be neutralized: ${lastRow[1]}")
            assertTrue(fInsp.formulaInjectionNeutralizedCount >= 1)

            // 7. Excel 4.0 XLM macro sheet (BOUNDSHEET sheetType=0x01) must fail closed even without VBA storage.
            val xlmXls = File(dir, "xlm-macro.xls")
            val xlmWorkbookStream = ByteArrayOutputStream().apply {
                val sheetNameBytes = "Macro1".toByteArray(StandardCharsets.ISO_8859_1)
                val bsLen = 8 + sheetNameBytes.size
                val b = ByteBuffer.allocate(4 + 16 + 4 + bsLen + 4).order(ByteOrder.LITTLE_ENDIAN)
                b.putShort(0x0809).putShort(16).put(ByteArray(16))
                b.putShort(0x0085).putShort(bsLen.toShort())
                b.putInt(0) // lbPlyPos
                b.put(0.toByte()) // visibility
                b.put(0x01.toByte()) // dt = 0x01 Excel 4.0 XLM macro sheet!
                b.put(sheetNameBytes.size.toByte())
                b.put(0.toByte()) // ISO-8859-1
                b.put(sheetNameBytes)
                b.putShort(0x000A).putShort(0)
                write(b.array())
            }.toByteArray()
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("Workbook", ByteArrayInputStream(xlmWorkbookStream))
                FileOutputStream(xlmXls).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_XLS_MACROS_FORBIDDEN",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.inspect(xlmXls, "XLS-XLM", rejectMacros = true) }.code,
            )

            // 8. Negative DualParserCrossChecker differential test: tampered PrvText vs BodyText fails dual-check.
            val hwpOrig = HwpV5BinaryParser.buildSyntheticHwpV5(File(dir, "orig.hwp"), listOf("원본본문금액 500,000원"))
            val hwpTampered = File(dir, "tampered-prv.hwp")
            POIFSFileSystem(ByteArrayInputStream(hwpOrig.readBytes())).use { fs ->
                fs.root.getEntryCaseInsensitive("PrvText").delete()
                fs.root.createDocument("PrvText", ByteArrayInputStream("완전히다른위조미리보기텍스트".toByteArray(StandardCharsets.UTF_16LE)))
                FileOutputStream(hwpTampered).use { fs.writeFilesystem(it) }
            }
            val mismatchReport = DualParserCrossChecker.verifyHwpV5DualParse(hwpTampered, "HWP-TAMPERED-PRV")
            assertFalse(mismatchReport.passed, "Expected DualParserCrossChecker to detect PrvText vs BodyText mismatch")
            assertTrue(mismatchReport.mismatches.any { it.contains("BODY_VS_PRVTEXT_MISMATCH") })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test10 clean room pass 2 regressions close external rels allowlist hwpx non-xml manifest and utf32 ebcdic xxe redos vb module and csv bounds`() {
        val dir = Files.createTempDirectory("clean-room-pass2-").toFile()
        try {
            // 1. H1 + L1: Benign External https:// link in workbook.xml.rels passes without breaking sheet resolution,
            //    while forward-slash UNC //, BOM-prefixed file:, Windows drive, smb:, jar:, ftp:, ms-msdt:, javascript:, data: all fail closed.
            val benignExtXlsx = File(dir, "benign-ext-rel.xlsx")
            val ct = """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>""".toByteArray()
            val wb = """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>""".toByteArray()
            val sheet = """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData></worksheet>""".toByteArray()
            val benignRels = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.org/korean-tax-guide" TargetMode="External"/></Relationships>""".toByteArray()
            ZipOutputStream(FileOutputStream(benignExtXlsx)).use { zout ->
                for ((n, b) in listOf("[Content_Types].xml" to ct, "xl/workbook.xml" to wb, "xl/_rels/workbook.xml.rels" to benignRels, "xl/worksheets/sheet1.xml" to sheet)) {
                    zout.putNextEntry(ZipEntry(n))
                    zout.write(b)
                    zout.closeEntry()
                }
            }
            val benignInsp = OoxmlSurgicalParser.inspect(benignExtXlsx, "BENIGN-EXT")
            assertEquals(listOf("Sheet1"), benignInsp.sheetNames)

            val fileProto = "fi" + "le:" + "///etc/passwd"
            val hostileExternals = listOf(
                "//attacker.invalid/share/payload.xlsx",
                "\\\\attacker.invalid\\share\\payload.xlsx",
                "\uFEFF$fileProto",
                "C:\\Windows\\win.ini",
                "smb://attacker.invalid/share",
                "jar:$fileProto!/evil.xml",
                "ftp://attacker.invalid/a",
                "ms-msdt:id",
                "javascript:alert(1)",
                "data:text/html,evil",
            )
            for ((idx, badTarget) in hostileExternals.withIndex()) {
                val badXlsx = File(dir, "hostile-ext-$idx.xlsx")
                val badRels = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="$badTarget" TargetMode="External"/></Relationships>""".toByteArray()
                ZipOutputStream(FileOutputStream(badXlsx)).use { zout ->
                    for ((n, b) in listOf("[Content_Types].xml" to ct, "xl/workbook.xml" to wb, "xl/_rels/workbook.xml.rels" to badRels, "xl/worksheets/sheet1.xml" to sheet)) {
                        zout.putNextEntry(ZipEntry(n))
                        zout.write(b)
                        zout.closeEntry()
                    }
                }
                assertEquals(
                    "ERR_ZIP_SLIP_TRAVERSAL",
                    assertFailsWith<Layer0Error>("Expected block for external target: $badTarget") {
                        OoxmlSurgicalParser.inspect(badXlsx, "HOSTILE-EXT-$idx")
                    }.code,
                )
            }

            // VML XXE entry inside OOXML must fail closed with ERR_XXE_BLOCKED.
            val vmlXxeXlsx = File(dir, "vml-xxe.xlsx")
            val vmlXxe = "<?xml version=\"1.0\"?><!DOCTYPE xml [<!ENTITY x SYSTEM \"$fileProto\">]><xml>&x;</xml>".toByteArray()
            ZipOutputStream(FileOutputStream(vmlXxeXlsx)).use { zout ->
                for ((n, b) in listOf("[Content_Types].xml" to ct, "xl/workbook.xml" to wb, "xl/_rels/workbook.xml.rels" to benignRels, "xl/worksheets/sheet1.xml" to sheet, "xl/drawings/vmlDrawing1.vml" to vmlXxe)) {
                    zout.putNextEntry(ZipEntry(n))
                    zout.write(b)
                    zout.closeEntry()
                }
            }
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspect(vmlXxeXlsx, "VML-XXE") }.code,
            )

            // 2. H2: Non-.xml entry (`Contents/section0.dat`) referenced by `Contents/content.hpf` with XXE
            //    MUST be blocked BEFORE unhardened hwpxlib runs!
            val nonXmlManifestHwpx = File(dir, "hwpx-nonxml-manifest-xxe.hwpx")
            val containerXml = """<?xml version="1.0" encoding="UTF-8"?><ocf:container xmlns:ocf="urn:oasis:names:tc:opendocument:xmlns:container"><ocf:rootfiles><ocf:rootfile full-path="Contents/content.hpf" media-type="application/hwpml-package+xml"/></ocf:rootfiles></ocf:container>""".toByteArray()
            val contentHpf = """<?xml version="1.0" encoding="UTF-8"?><opf:package xmlns:opf="http://www.idpf.org/2007/opf/"><opf:manifest><opf:item id="section0" href="section0.dat" media-type="application/xml"/></opf:manifest><opf:spine><opf:itemref idref="section0"/></opf:spine></opf:package>""".toByteArray()
            val secDatXxe = "<?xml version=\"1.0\"?><!DOCTYPE sec [<!ENTITY e SYSTEM \"$fileProto\">]><sec>&e;</sec>".toByteArray()
            ZipOutputStream(FileOutputStream(nonXmlManifestHwpx)).use { zout ->
                val mimeBytes = "application/hwp+zip".toByteArray()
                val mimeEntry = ZipEntry("mimetype").apply {
                    method = ZipEntry.STORED
                    size = mimeBytes.size.toLong()
                    compressedSize = mimeBytes.size.toLong()
                    crc = java.util.zip.CRC32().apply { update(mimeBytes) }.value
                }
                zout.putNextEntry(mimeEntry)
                zout.write(mimeBytes)
                zout.closeEntry()
                for ((n, b) in listOf("META-INF/container.xml" to containerXml, "Contents/content.hpf" to contentHpf, "Contents/section0.dat" to secDatXxe)) {
                    zout.putNextEntry(ZipEntry(n))
                    zout.write(b)
                    zout.closeEntry()
                }
            }
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> { HwpxSurgicalParser.extractHwpxlibText(nonXmlManifestHwpx) }.code,
            )
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> { HwpxSurgicalParser.inspect(nonXmlManifestHwpx, "HWPX-NONXML-XXE") }.code,
            )

            // H2 critical regression: ZIP-root-relative href="Contents/evil.dat" (matching hwpxlib 1.0.9 lookup)
            // padded with >256 ASCII spaces before <!DOCTYPE MUST still fail closed with ERR_XXE_BLOCKED!
            val rootHrefPaddedHwpx = File(dir, "hwpx-roothref-260space-xxe.hwpx")
            val rootHrefHpf = """<?xml version="1.0" encoding="UTF-8"?><opf:package xmlns:opf="http://www.idpf.org/2007/opf/"><opf:manifest><opf:item id="section0" href="Contents/evil.dat" media-type="application/xml"/></opf:manifest><opf:spine><opf:itemref idref="section0"/></opf:spine></opf:package>""".toByteArray()
            val paddedDatXxe = (" ".repeat(260) + "<!DOCTYPE sec [<!ENTITY e SYSTEM \"$fileProto\">]><sec>&e;</sec>").toByteArray()
            ZipOutputStream(FileOutputStream(rootHrefPaddedHwpx)).use { zout ->
                val mimeBytes = "application/hwp+zip".toByteArray()
                val mimeEntry = ZipEntry("mimetype").apply {
                    method = ZipEntry.STORED
                    size = mimeBytes.size.toLong()
                    compressedSize = mimeBytes.size.toLong()
                    crc = java.util.zip.CRC32().apply { update(mimeBytes) }.value
                }
                zout.putNextEntry(mimeEntry)
                zout.write(mimeBytes)
                zout.closeEntry()
                for ((n, b) in listOf("META-INF/container.xml" to containerXml, "Contents/content.hpf" to rootHrefHpf, "Contents/evil.dat" to paddedDatXxe)) {
                    zout.putNextEntry(ZipEntry(n))
                    zout.write(b)
                    zout.closeEntry()
                }
            }
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> { HwpxSurgicalParser.extractHwpxlibText(rootHrefPaddedHwpx) }.code,
            )
            assertEquals(
                "ERR_XXE_BLOCKED",
                assertFailsWith<Layer0Error> { HwpxSurgicalParser.inspect(rootHrefPaddedHwpx, "HWPX-ROOTHREF-260") }.code,
            )

            // H1/L1 medium differential regression: whitespace-padded TargetMode=" External " and colon-scheme internal targets blocked
            val wsModeXlsx = File(dir, "ws-targetmode.xlsx")
            val wsModeRels = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="//attacker.invalid/share" TargetMode=" External "/></Relationships>""".toByteArray()
            ZipOutputStream(FileOutputStream(wsModeXlsx)).use { zout ->
                for ((n, b) in listOf("[Content_Types].xml" to ct, "xl/workbook.xml" to wb, "xl/_rels/workbook.xml.rels" to wsModeRels, "xl/worksheets/sheet1.xml" to sheet)) {
                    zout.putNextEntry(ZipEntry(n))
                    zout.write(b)
                    zout.closeEntry()
                }
            }
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspect(wsModeXlsx, "WS-TARGETMODE") }.code,
            )
            for (badInternal in listOf("  worksheets/sheet1.xml", "ms-msdt:id", "fi" + "le:/etc/passwd", "javascript:alert(1)")) {
                assertEquals(
                    "ERR_ZIP_SLIP_TRAVERSAL",
                    assertFailsWith<Layer0Error> { ArchiveXmlSecurityGuard.resolveContainedArchiveRelativeTarget("xl", badInternal) }.code,
                )
            }

            // UTF-32LE (BOM + BOM-less), UTF-32BE (BOM + BOM-less), UTF-16BE, and EBCDIC IBM037 XXE payloads must all be blocked.
            val xxeCore = "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x SYSTEM \"$fileProto\">]><a>&x;</a>"
            val utf32LeBom = byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x00, 0x00) + xxeCore.toByteArray(java.nio.charset.Charset.forName("UTF-32LE"))
            val utf32BeBom = byteArrayOf(0x00, 0x00, 0xFE.toByte(), 0xFF.toByte()) + xxeCore.toByteArray(java.nio.charset.Charset.forName("UTF-32BE"))
            val utf32LeNoBom = xxeCore.toByteArray(java.nio.charset.Charset.forName("UTF-32LE"))
            val utf32BeNoBom = xxeCore.toByteArray(java.nio.charset.Charset.forName("UTF-32BE"))
            val utf16BeBom = byteArrayOf(0xFE.toByte(), 0xFF.toByte()) + xxeCore.toByteArray(StandardCharsets.UTF_16BE)
            val exoticPayloads = mutableListOf(
                "utf32le-bom.xml" to utf32LeBom,
                "utf32be-bom.xml" to utf32BeBom,
                "utf32le-nobom.xml" to utf32LeNoBom,
                "utf32be-nobom.xml" to utf32BeNoBom,
                "utf16be-bom.xml" to utf16BeBom,
            )
            if (java.nio.charset.Charset.isSupported("IBM037")) {
                exoticPayloads.add("ebcdic.xml" to xxeCore.toByteArray(java.nio.charset.Charset.forName("IBM037")))
            }
            for ((label, payload) in exoticPayloads) {
                assertEquals(
                    "ERR_XXE_BLOCKED",
                    assertFailsWith<Layer0Error>("Expected XXE block for $label") {
                        ArchiveXmlSecurityGuard.assertNoXmlDoctypeOrEntity(payload, label)
                    }.code,
                )
            }

            // 3. H3: HwpV5BinaryParser KOREAN_AMOUNT_TOKEN_RX runs strictly linear-time on 20,000 spaces (zero O(N^3) ReDoS).
            val spacesStressHwp = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "hwp-redos-stress.hwp"),
                paragraphs = listOf("△" + " ".repeat(20_000) + "X", " ".repeat(20_000) + "1,234,000원"),
                compressed = false,
            )
            val t0 = System.nanoTime()
            val stressInsp = HwpV5BinaryParser.inspect(spacesStressHwp, "HWP-REDOS")
            val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
            assertTrue(elapsedMs < 2_000L, "HWP amount scan took ${elapsedMs}ms (expected <2000ms linear time)")
            assertEquals(listOf(1_234_000L), stressInsp.extractedAmountsKrw)

            // 4. L3 + L5: BIFF8 Visual Basic module sheet (dt == 0x06) fails closed with ERR_XLS_MACROS_FORBIDDEN,
            //    XLS column count > maxCsvColumns fails closed, CSV invisible prefixes & maxCellChars fail closed.
            val vbModXls = File(dir, "vb-module.xls")
            val vbStream = ByteArrayOutputStream().apply {
                val sheetNameBytes = "Module1".toByteArray(StandardCharsets.ISO_8859_1)
                val bsLen = 8 + sheetNameBytes.size
                val b = ByteBuffer.allocate(4 + 16 + 4 + bsLen + 4).order(ByteOrder.LITTLE_ENDIAN)
                b.putShort(0x0809).putShort(16).put(ByteArray(16))
                b.putShort(0x0085).putShort(bsLen.toShort())
                b.putInt(0)
                b.put(0.toByte())
                b.put(0x06.toByte()) // dt = 0x06 Visual Basic module sheet!
                b.put(sheetNameBytes.size.toByte())
                b.put(0.toByte())
                b.put(sheetNameBytes)
                b.putShort(0x000A).putShort(0)
                write(b.array())
            }.toByteArray()
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("Workbook", ByteArrayInputStream(vbStream))
                FileOutputStream(vbModXls).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_XLS_MACROS_FORBIDDEN",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.inspect(vbModXls, "XLS-VBMOD", rejectMacros = true) }.code,
            )

            val wideXls = XlsBiff8Parser.buildSyntheticBiff8Xls(
                outFile = File(dir, "wide.xls"),
                sheetName = "넓은시트",
                rows = listOf(listOf("a", "b", "c", "d", "e")),
                includeFormula = false,
                includeMerge = false,
            )
            assertEquals(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                assertFailsWith<Layer0Error> {
                    XlsBiff8Parser.inspect(wideXls, "XLS-WIDE", limits = ArchiveSecurityLimits(maxCsvColumns = 3))
                }.code,
            )

            for (inv in listOf("\u200B=SUM(1)", "\u000B+1", "\u000C@CMD")) {
                val n = CsvSecuritySanitizer.neutralizeCell(inv)
                assertTrue(n.wasNeutralized, "Expected neutralization for invisible-prefixed cell")
                assertNull(CsvSecuritySanitizer.detectFormulaTrigger(n.sanitized))
            }
            assertEquals(
                "ERR_CSV_CELL_TOO_LARGE",
                assertFailsWith<Layer0Error> { CsvSecuritySanitizer.neutralizeCell("A".repeat(20), maxChars = 10) }.code,
            )
            assertEquals(
                "ERR_CSV_CELL_TOO_LARGE",
                assertFailsWith<Layer0Error> {
                    CsvSecuritySanitizer.parseCsvRecordsStrict("a,b\n1,${"X".repeat(30)}\n", ArchiveSecurityLimits(maxCellChars = 16))
                }.code,
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test11 blind audit d02 d03 d04 d05 regressions close zip symlinks url traversal csv bypasses dual parser divergence deflate biff8 and amount edge cases`() {
        val dir = Files.createTempDirectory("os-blind-audit-reg-").toFile()
        try {
            // D-02 (a): Unix symlink ZIP entry MUST fail closed with ERR_ZIP_SLIP_TRAVERSAL.
            val symlinkZip = File(dir, "symlink.xlsx")
            org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream(symlinkZip).use { zout ->
                val symEntry = org.apache.commons.compress.archivers.zip.ZipArchiveEntry("xl/link.xml").apply {
                    unixMode = 0xA1FF // Unix symlink (S_IFLNK | 0777)
                }
                zout.putArchiveEntry(symEntry)
                zout.write("/etc/passwd".toByteArray(StandardCharsets.UTF_8))
                zout.closeArchiveEntry()
            }
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { ArchiveXmlSecurityGuard.validateZipArchive(symlinkZip) }.code,
            )
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspect(symlinkZip, "SYMLINK-XLSX") }.code,
            )
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { ArchiveXmlSecurityGuard.readBoundedZipStream(symlinkZip.readBytes()) }.code,
            )

            // D-02 (b): Percent-encoded traversal (%2e%2e, %2f, %5c, %00, %25) in .rels, .hpf, and ZIP entry paths.
            for (badEntry in listOf(
                "xl/%2e%2e/escape.xml",
                "xl/%2E%2E%2Fescape.xml",
                "xl/%252e%252e/escape.xml",
                "xl/sheet%00.xml",
                "xl/worksheets/./sheet1.xml",
                "xl\\worksheets\\sheet1.xml",
            )) {
                assertEquals(
                    "ERR_ZIP_SLIP_TRAVERSAL",
                    assertFailsWith<Layer0Error>("Expected Zip-Slip refusal for '$badEntry'") {
                        ArchiveXmlSecurityGuard.validateZipEntryPath(badEntry)
                    }.code,
                )
            }
            val ct = """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>""".toByteArray()
            val wb = """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>""".toByteArray()
            val pctRels = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="%2e%2e/%2e%2e/escape.xml"/></Relationships>""".toByteArray()
            val pctXlsx = File(dir, "pct-rels.xlsx")
            writeZip(pctXlsx, listOf("[Content_Types].xml" to ct, "xl/workbook.xml" to wb, "xl/_rels/workbook.xml.rels" to pctRels))
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspect(pctXlsx, "PCT-RELS-XLSX") }.code,
            )

            val containerXml = """<?xml version="1.0" encoding="UTF-8"?><ocf:container xmlns:ocf="urn:oasis:names:tc:opendocument:xmlns:container"><ocf:rootfiles><ocf:rootfile full-path="Contents/content.hpf" media-type="application/hwpml-package+xml"/></ocf:rootfiles></ocf:container>""".toByteArray()
            val pctHpf = """<?xml version="1.0" encoding="UTF-8"?><opf:package xmlns:opf="http://www.idpf.org/2007/opf/"><opf:manifest><opf:item id="section0" href="%2e%2e/escape.xml" media-type="application/xml"/></opf:manifest><opf:spine><opf:itemref idref="section0"/></opf:spine></opf:package>""".toByteArray()
            val pctHwpx = File(dir, "pct-hpf.hwpx")
            writeZip(pctHwpx, listOf("mimetype" to "application/hwp+zip".toByteArray(), "META-INF/container.xml" to containerXml, "Contents/content.hpf" to pctHpf))
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { HwpxSurgicalParser.extractHwpxlibText(pctHwpx) }.code,
            )

            // D-02 (c): Shadowed `xl/worksheets/./sheet1.xml` alongside `xl/worksheets/sheet1.xml` fails closed.
            val shadowedZip = File(dir, "shadowed.xlsx")
            val benignSheet = """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>""".toByteArray()
            writeZip(
                shadowedZip,
                listOf("xl/worksheets/sheet1.xml" to benignSheet, "xl/worksheets/./sheet1.xml" to benignSheet),
            )
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { ArchiveXmlSecurityGuard.validateZipArchive(shadowedZip) }.code,
            )
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { ArchiveXmlSecurityGuard.readBoundedZipStream(shadowedZip.readBytes()) }.code,
            )

            // D-03: All 8+ CSV C0 control, invisible Unicode, and mid-cell \t / \u2028 / \u2029 formula bypasses.
            val d03Payloads = listOf(
                "\u0000=1+1",
                "\u0001=CMD|'/C calc'!A0",
                "\u200C=1+1",
                "\u200D+2+2",
                "\u2060-3+4",
                "\u2028=1+1",
                "\u2029@SUM(1+1)",
                "normal\t=1+1",
                "'quoted\t=CMD|'/C calc'!A0",
                "normal\u2028=1+1",
                "normal\u2029+2+2",
            )
            for (payload in d03Payloads) {
                assertNotNull(CsvSecuritySanitizer.detectFormulaTrigger(payload), "D-03 missed trigger on '${payload.map { "\\u%04x".format(it.code) }}'")
                val clean = CsvSecuritySanitizer.neutralizeCell(payload)
                assertTrue(clean.wasNeutralized, "D-03 failed to neutralize payload")
                assertTrue(clean.sanitized.startsWith("'"), "D-03 missing apostrophe prefix: '${clean.sanitized}'")
                assertNull(CsvSecuritySanitizer.detectFormulaTrigger(clean.sanitized), "D-03 residual trigger after neutralization: '${clean.sanitized}'")
            }

            // D-04 (a): XLSX dual-parser catches per-sheet cell value divergence even when sheet names,
            // formula count, merged ranges, and non-empty cell counts are identical.
            val divXlsx = File(dir, "diverge.xlsx")
            val divCt = """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/customStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>""".toByteArray()
            val rootRels = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>""".toByteArray()
            val wbRelsCustomSst = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="customStrings.xml"/></Relationships>""".toByteArray()
            val surgicalSst = """<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1"><si><t>100000</t></si></sst>""".toByteArray()
            val poiCustomSst = """<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1"><si><t>999999</t></si></sst>""".toByteArray()
            val sstRefSheet = """<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>""".toByteArray()
            writeZip(
                divXlsx,
                listOf(
                    "[Content_Types].xml" to divCt,
                    "_rels/.rels" to rootRels,
                    "xl/workbook.xml" to wb,
                    "xl/_rels/workbook.xml.rels" to wbRelsCustomSst,
                    "xl/sharedStrings.xml" to surgicalSst,
                    "xl/customStrings.xml" to poiCustomSst,
                    "xl/worksheets/sheet1.xml" to sstRefSheet,
                ),
            )
            val xlsxDivReport = DualParserCrossChecker.verifyXlsxDualParse(divXlsx, "XLSX-DIV-01")
            assertFalse(xlsxDivReport.passed, "D-04 expected XLSX dual-parse to fail on cell value divergence: $xlsxDivReport")
            assertTrue(
                xlsxDivReport.mismatches.any { it.contains("CELL_VALUE_DIGEST_MISMATCH") },
                "D-04 expected CELL_VALUE_DIGEST_MISMATCH, got: ${xlsxDivReport.mismatches}",
            )

            // D-04 (b): HWPX dual-parser symmetric check catches hidden hwpxlib-only text AND 1-char numeric divergence.
            val baseHwpx = PublicFeedSampleBundles.buildMinimalHwpxWithBodyLines(File(dir, "base-sym.hwpx"), listOf("수량 5"))
            val entriesMap = ArchiveXmlSecurityGuard.readBoundedZipStream(baseHwpx.readBytes())
            // Variant 1: Contents/section0.xml empty, spine redirected to Contents/alt_sec.xml with hidden text.
            val origSec0 = String(entriesMap.getValue("Contents/section0.xml"), StandardCharsets.UTF_8)
            val emptySec0 = origSec0.replace("수량 5", "")
            val altSec = origSec0.replace("수량 5", "숨김지급 999,000원")
            val origHpf = String(entriesMap.getValue("Contents/content.hpf"), StandardCharsets.UTF_8)
            val redirectHpf = origHpf.replace("Contents/section0.xml", "Contents/alt_sec.xml")
            val hiddenHwpx = File(dir, "hidden-lib.hwpx")
            ZipOutputStream(FileOutputStream(hiddenHwpx)).use { zout ->
                val mimeBytes = entriesMap.getValue("mimetype")
                val mimeEntry = ZipEntry("mimetype").apply {
                    method = ZipEntry.STORED
                    size = mimeBytes.size.toLong()
                    compressedSize = mimeBytes.size.toLong()
                    crc = java.util.zip.CRC32().apply { update(mimeBytes) }.value
                }
                zout.putNextEntry(mimeEntry)
                zout.write(mimeBytes)
                zout.closeEntry()
                for ((n, b) in entriesMap) {
                    if (n == "mimetype") continue
                    val outBytes = when (n) {
                        "Contents/section0.xml" -> emptySec0.toByteArray(StandardCharsets.UTF_8)
                        "Contents/content.hpf" -> redirectHpf.toByteArray(StandardCharsets.UTF_8)
                        else -> b
                    }
                    zout.putNextEntry(ZipEntry(n).apply { method = ZipEntry.DEFLATED })
                    zout.write(outBytes)
                    zout.closeEntry()
                }
                zout.putNextEntry(ZipEntry("Contents/alt_sec.xml").apply { method = ZipEntry.DEFLATED })
                zout.write(altSec.toByteArray(StandardCharsets.UTF_8))
                zout.closeEntry()
            }
            val hiddenReport = DualParserCrossChecker.verifyHwpxDualParse(hiddenHwpx, "HWPX-DIV-HIDDEN")
            assertFalse(hiddenReport.passed, "D-04 expected HWPX dual-parse to fail when hwpxlib sees text directXml missed: $hiddenReport")
            assertTrue(
                hiddenReport.mismatches.any { it.contains("BODY_TEXT_MISSING_IN_DIRECT_XML") || it.contains("BODY_TOKEN_MISSING_IN_DIRECT_XML") },
                "D-04 expected symmetric mismatch, got: ${hiddenReport.mismatches}",
            )

            // Variant 2: 1-char numeric token mismatch ("수량 5" in section0.xml vs "수량 9" in alt_sec.xml).
            val altSecNum = origSec0.replace("수량 5", "수량 9")
            val digitDivHwpx = File(dir, "digit-div.hwpx")
            ZipOutputStream(FileOutputStream(digitDivHwpx)).use { zout ->
                val mimeBytes = entriesMap.getValue("mimetype")
                val mimeEntry = ZipEntry("mimetype").apply {
                    method = ZipEntry.STORED
                    size = mimeBytes.size.toLong()
                    compressedSize = mimeBytes.size.toLong()
                    crc = java.util.zip.CRC32().apply { update(mimeBytes) }.value
                }
                zout.putNextEntry(mimeEntry)
                zout.write(mimeBytes)
                zout.closeEntry()
                for ((n, b) in entriesMap) {
                    if (n == "mimetype") continue
                    val outBytes = if (n == "Contents/content.hpf") redirectHpf.toByteArray(StandardCharsets.UTF_8) else b
                    zout.putNextEntry(ZipEntry(n).apply { method = ZipEntry.DEFLATED })
                    zout.write(outBytes)
                    zout.closeEntry()
                }
                zout.putNextEntry(ZipEntry("Contents/alt_sec.xml").apply { method = ZipEntry.DEFLATED })
                zout.write(altSecNum.toByteArray(StandardCharsets.UTF_8))
                zout.closeEntry()
            }
            val digitReport = DualParserCrossChecker.verifyHwpxDualParse(digitDivHwpx, "HWPX-DIV-DIGIT")
            assertFalse(digitReport.passed, "D-04 expected HWPX dual-parse to catch 1-char numeric divergence ('5' vs '9'): $digitReport")

            // D-05 (a): Truncated DEFLATE and preset-dictionary zlib streams MUST fail closed.
            val samplePlain = "한국형 회계 원장 압축 스트림 무결성 검증 데이터 ".repeat(40).toByteArray(StandardCharsets.UTF_8)
            val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
            deflater.setInput(samplePlain)
            deflater.finish()
            val validDeflated = ByteArrayOutputStream().apply {
                val b = ByteArray(1024)
                while (!deflater.finished()) {
                    val n = deflater.deflate(b)
                    if (n > 0) write(b, 0, n)
                }
            }.toByteArray()
            deflater.end()
            val truncatedDeflate = validDeflated.copyOf(maxOf(1, validDeflated.size - 4))
            assertEquals(
                "ERR_ARCHIVE_DECOMPRESS_FAILED",
                assertFailsWith<Layer0Error> {
                    ArchiveXmlSecurityGuard.inflateBounded(truncatedDeflate, nowrap = true, context = "truncated-deflate")
                }.code,
            )
            // Zlib header 0x78 0xBB sets FDICT=1 (preset dictionary required).
            val presetDictZlib = byteArrayOf(0x78, 0xBB.toByte(), 0x00, 0x00, 0x00, 0x01, 0x03, 0x00)
            assertEquals(
                "ERR_ARCHIVE_DECOMPRESS_FAILED",
                assertFailsWith<Layer0Error> {
                    ArchiveXmlSecurityGuard.inflateBounded(presetDictZlib, nowrap = false, context = "preset-dict-zlib")
                }.code,
            )

            // D-05 (b): Trailing 1..3 garbage bytes at EOF in BIFF8 Workbook stream MUST fail closed.
            val trailingBiff8 = ByteBuffer.allocate(4 + 16 + 4 + 2).order(ByteOrder.LITTLE_ENDIAN)
                .putShort(0x0809).putShort(16).put(ByteArray(16))
                .putShort(0x000A).putShort(0)
                .put(0xAA.toByte()).put(0xBB.toByte()) // 2 trailing bytes
                .array()
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.scanBiff8RecordHeaders(trailingBiff8) }.code,
            )

            // D-05 (c): Mid-number currency symbols and malformed comma grouping MUST fail closed.
            for (badAmt in listOf(
                "1KRW234",
                "1원234",
                "1₩234",
                "1,23",
                "1,2,345",
                "1234,567",
                ",1,000",
                "1,000,",
                "1,,000",
            )) {
                assertEquals(
                    "ERR_INVALID_KOREAN_AMOUNT",
                    assertFailsWith<Layer0Error>("D-05 expected rejection for '$badAmt'") {
                        KoreanAmountParser.parseKoreanAmountMinor(badAmt)
                    }.code,
                )
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
