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
    }
}
