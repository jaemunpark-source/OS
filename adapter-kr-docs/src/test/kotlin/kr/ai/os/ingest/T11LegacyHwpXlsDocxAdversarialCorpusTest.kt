package kr.ai.os.ingest

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry
import org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream
import org.apache.poi.poifs.filesystem.POIFSFileSystem
import org.apache.poi.xwpf.usermodel.XWPFDocument
import org.testng.annotations.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.text.Normalizer
import java.util.Random
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class T11LegacyHwpXlsDocxAdversarialCorpusTest {
    private fun writeZip(dest: File, entries: List<Pair<String, ByteArray>>) {
        ZipOutputStream(FileOutputStream(dest)).use { zout ->
            for ((name, bytes) in entries) {
                val entry = ZipEntry(name).apply { time = 0L }
                zout.putNextEntry(entry)
                zout.write(bytes)
                zout.closeEntry()
            }
        }
    }

    private fun rawDeflate(plain: ByteArray, level: Int = Deflater.DEFAULT_COMPRESSION): ByteArray {
        val deflater = Deflater(level, true)
        try {
            deflater.setInput(plain)
            deflater.finish()
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n > 0) out.write(buf, 0, n)
            }
            return out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private fun buildHwpHeaderBytes(
        signature: String = "HWP Document File",
        versionWord: Int = 0x05000300,
        flags: Int = 0x00000001,
    ): ByteArray {
        val header = ByteArray(256)
        val sig = "$signature\u0000".toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(sig, 0, header, 0, minOf(sig.size, 32))
        val bb = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        bb.putInt(32, versionWord)
        bb.putInt(36, flags)
        return header
    }

    private fun writeHwpRecord(out: ByteArrayOutputStream, tagId: Int, level: Int, payload: ByteArray) {
        val len = payload.size
        val sizeField = if (len < 0xFFF) len else 0xFFF
        val hdr = (tagId and 0x3FF) or ((level and 0x3FF) shl 10) or ((sizeField and 0xFFF) shl 20)
        out.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(hdr).array())
        if (len >= 0xFFF) {
            out.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(len).array())
        }
        out.write(payload)
    }

    private fun writeOle2Workbook(dest: File, workbookBytes: ByteArray) {
        POIFSFileSystem().use { fs ->
            fs.root.createDocument("Workbook", ByteArrayInputStream(workbookBytes))
            FileOutputStream(dest).use { fs.writeFilesystem(it) }
        }
    }

    private fun biffRecord(opcode: Int, payload: ByteArray = ByteArray(0)): ByteArray {
        val buf = ByteBuffer.allocate(4 + payload.size).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(opcode.toShort())
        buf.putShort(payload.size.toShort())
        buf.put(payload)
        return buf.array()
    }

    @Test
    fun `test01 hostile legacy hwp v5 corpus blocks ole2 corruption nested streams zlib bombs malformed records and encrypted flags while extracting hangul deterministically`() {
        val dir = Files.createTempDirectory("os-t11-hwp-corpus-").toFile()
        try {
            // 1. OLE2/CFB binary header corruption & non-OLE2 inputs fail closed.
            assertEquals(
                "ERR_HWP_INVALID_CONTAINER",
                assertFailsWith<Layer0Error> {
                    HwpV5BinaryParser.inspectBytes("NOT_AN_OLE2_HWP".toByteArray(), "HWP-BAD-MAGIC")
                }.code,
            )
            val ole2Magic = byteArrayOf(
                0xD0.toByte(), 0xCF.toByte(), 0x11, 0xE0.toByte(),
                0xA1.toByte(), 0xB1.toByte(), 0x1A, 0xE1.toByte(),
            )
            // Valid OLE2 magic followed by truncated 56-byte header.
            assertEquals(
                "ERR_HWP_INVALID_CONTAINER",
                assertFailsWith<Layer0Error> {
                    HwpV5BinaryParser.inspectBytes(ole2Magic + ByteArray(56), "HWP-TRUNC-OLE2")
                }.code,
            )
            // Valid OLE2 magic followed by corrupted 512-byte sector header (invalid sector shift & huge FAT count).
            val corruptOle2 = ByteArray(512)
            System.arraycopy(ole2Magic, 0, corruptOle2, 0, ole2Magic.size)
            ByteBuffer.wrap(corruptOle2).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0x1E, 0x0040.toShort()) // corrupt sector shift
                putInt(0x2C, 0x7FFF0000) // corrupt FAT sector count
            }
            assertEquals(
                "ERR_HWP_INVALID_CONTAINER",
                assertFailsWith<Layer0Error> {
                    HwpV5BinaryParser.inspectBytes(corruptOle2, "HWP-CORRUPT-HEADER")
                }.code,
            )

            // 2. Truncated FileHeader, invalid signature, and unsupported HWP major version (v3 / v6).
            val truncHeaderHwp = File(dir, "trunc-fileheader.hwp")
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("FileHeader", ByteArrayInputStream(ByteArray(128)))
                FileOutputStream(truncHeaderHwp).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_HWP_INVALID_HEADER",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(truncHeaderHwp, "HWP-TRUNC-FH") }.code,
            )

            val badSigHwp = File(dir, "bad-sig.hwp")
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("FileHeader", ByteArrayInputStream(buildHwpHeaderBytes(signature = "FakeDocHeader")))
                FileOutputStream(badSigHwp).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_HWP_INVALID_HEADER",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(badSigHwp, "HWP-BAD-SIG") }.code,
            )

            val badVerHwp = File(dir, "v3-unsupported.hwp")
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("FileHeader", ByteArrayInputStream(buildHwpHeaderBytes(versionWord = 0x03000000)))
                FileOutputStream(badVerHwp).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_HWP_UNSUPPORTED_VERSION",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(badVerHwp, "HWP-V3") }.code,
            )

            // 3. Encrypted, cert-encrypted, distribution-protected, and DRM HWP v5 all fail closed.
            val encFlags = listOf(
                Triple(0x00000002, "ERR_HWP_ENCRYPTED_UNSUPPORTED", "encrypted"),
                Triple(0x00000100, "ERR_HWP_ENCRYPTED_UNSUPPORTED", "cert-encrypted"),
                Triple(0x00000004, "ERR_HWP_DISTRIBUTION_PROTECTED", "distribution"),
                Triple(0x00000010, "ERR_HWP_DRM_UNSUPPORTED", "drm"),
            )
            for ((flagBits, expectedCode, label) in encFlags) {
                val f = File(dir, "flag-$label.hwp")
                POIFSFileSystem().use { fs ->
                    fs.root.createDocument("FileHeader", ByteArrayInputStream(buildHwpHeaderBytes(flags = flagBits)))
                    val body = fs.root.createDirectory("BodyText")
                    body.createDocument("Section0", ByteArrayInputStream(ByteArray(8)))
                    FileOutputStream(f).use { fs.writeFilesystem(it) }
                }
                assertEquals(
                    expectedCode,
                    assertFailsWith<Layer0Error>("Expected $expectedCode for HWP $label") {
                        HwpV5BinaryParser.inspect(f, "HWP-$label")
                    }.code,
                )
            }

            // 4. Truncated & nested stream attacks: empty section, truncated DEFLATE, nested directory in BodyText,
            //    directory masquerading as Section0, duplicate Section0/Section00, DocInfo as directory, entry cap.
            val emptySecHwp = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "empty-sec.hwp"),
                paragraphs = listOf("ignored"),
                compressed = false,
                rawSectionOverride = ByteArray(0),
            )
            assertEquals(
                "ERR_HWP_MALFORMED_RECORD",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(emptySecHwp, "HWP-EMPTY-SEC") }.code,
            )

            val validDeflated = rawDeflate("한국어 압축 본문 테스트 데이터 ".repeat(20).toByteArray(StandardCharsets.UTF_8))
            val truncDeflateHwp = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "trunc-deflate.hwp"),
                paragraphs = listOf("ignored"),
                compressed = true,
                rawSectionOverride = validDeflated.copyOf(maxOf(1, validDeflated.size - 5)),
            )
            assertEquals(
                "ERR_ARCHIVE_DECOMPRESS_FAILED",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(truncDeflateHwp, "HWP-TRUNC-DEFLATE") }.code,
            )

            val nestedDirHwp = File(dir, "nested-body-dir.hwp")
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("FileHeader", ByteArrayInputStream(buildHwpHeaderBytes(flags = 0)))
                val body = fs.root.createDirectory("BodyText")
                val nested = body.createDirectory("NestedPayload")
                nested.createDocument("Section0", ByteArrayInputStream(ByteArray(12)))
                FileOutputStream(nestedDirHwp).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_HWP_MALFORMED_RECORD",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(nestedDirHwp, "HWP-NESTED-DIR") }.code,
            )

            val secAsDirHwp = File(dir, "sec-as-dir.hwp")
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("FileHeader", ByteArrayInputStream(buildHwpHeaderBytes(flags = 0)))
                val body = fs.root.createDirectory("BodyText")
                body.createDirectory("Section0").createDocument("Inner", ByteArrayInputStream(ByteArray(8)))
                FileOutputStream(secAsDirHwp).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_HWP_MALFORMED_RECORD",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(secAsDirHwp, "HWP-SEC-DIR") }.code,
            )

            val dupSecHwp = File(dir, "dup-sec.hwp")
            val minRec = ByteArrayOutputStream().apply { writeHwpRecord(this, 66, 0, ByteArray(24)) }.toByteArray()
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("FileHeader", ByteArrayInputStream(buildHwpHeaderBytes(flags = 0)))
                val body = fs.root.createDirectory("BodyText")
                body.createDocument("Section0", ByteArrayInputStream(minRec))
                body.createDocument("Section00", ByteArrayInputStream(minRec))
                FileOutputStream(dupSecHwp).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_HWP_MALFORMED_RECORD",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(dupSecHwp, "HWP-DUP-SEC") }.code,
            )

            val docInfoDirHwp = File(dir, "docinfo-dir.hwp")
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("FileHeader", ByteArrayInputStream(buildHwpHeaderBytes(flags = 0)))
                fs.root.createDirectory("DocInfo").createDocument("Trap", ByteArrayInputStream(ByteArray(4)))
                val body = fs.root.createDirectory("BodyText")
                body.createDocument("Section0", ByteArrayInputStream(minRec))
                FileOutputStream(docInfoDirHwp).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_HWP_MALFORMED_RECORD",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(docInfoDirHwp, "HWP-DOCINFO-DIR") }.code,
            )

            val entryCapHwp = File(dir, "entry-cap.hwp")
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("FileHeader", ByteArrayInputStream(buildHwpHeaderBytes(flags = 0)))
                val bin = fs.root.createDirectory("BinData")
                for (i in 1..15) bin.createDocument("item$i.bin", ByteArrayInputStream(byteArrayOf(1)))
                fs.root.createDirectory("BodyText").createDocument("Section0", ByteArrayInputStream(minRec))
                FileOutputStream(entryCapHwp).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_ARCHIVE_ENTRY_COUNT_EXCEEDED",
                assertFailsWith<Layer0Error> {
                    HwpV5BinaryParser.inspect(entryCapHwp, "HWP-ENTRY-CAP", ArchiveSecurityLimits(maxOle2Entries = 8))
                }.code,
            )

            // 5. Compressed zlib bomb (ratio cap) AND caller-tightened maxEntryUncompressedBytes (low-ratio payload).
            val ratioBombComp = rawDeflate(ByteArray(1024 * 1024) { 0 }, Deflater.BEST_COMPRESSION)
            val hwpRatioBomb = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "hwp-ratio-bomb.hwp"),
                paragraphs = listOf("ignored"),
                compressed = true,
                rawSectionOverride = ratioBombComp,
            )
            val ratioLimits = ArchiveSecurityLimits(
                maxEntryUncompressedBytes = 256L * 1024L,
                maxTotalUncompressedBytes = 512L * 1024L,
                maxCompressionRatio = 20L,
                minBytesForRatioCheck = 16L * 1024L,
            )
            assertEquals(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(hwpRatioBomb, "HWP-RATIO-BOMB", ratioLimits) }.code,
            )

            // Low-ratio (~1x) 96 KiB random stream must STILL fail when caller tightens maxEntryUncompressedBytes to 64 KiB
            // (even without separately lowering maxOle2StreamBytes).
            val rng = Random(20261209L)
            val incompressiblePlain = ByteArray(96 * 1024) { rng.nextInt(256).toByte() }
            val hwpCapBomb = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "hwp-cap-bomb.hwp"),
                paragraphs = listOf("ignored"),
                compressed = true,
                rawSectionOverride = rawDeflate(incompressiblePlain),
            )
            val callerTightEntryLimits = ArchiveSecurityLimits(
                maxEntryUncompressedBytes = 64L * 1024L,
                maxTotalUncompressedBytes = 128L * 1024L,
                maxCompressionRatio = 500L,
            )
            assertEquals(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                assertFailsWith<Layer0Error> {
                    HwpV5BinaryParser.inspect(hwpCapBomb, "HWP-CALLER-CAP", callerTightEntryLimits)
                }.code,
            )

            // DocInfo zlib bomb also fails closed.
            val docInfoBombHwp = File(dir, "docinfo-bomb.hwp")
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("FileHeader", ByteArrayInputStream(buildHwpHeaderBytes(flags = 0x00000001)))
                fs.root.createDocument("DocInfo", ByteArrayInputStream(ratioBombComp))
                fs.root.createDirectory("BodyText").createDocument("Section0", ByteArrayInputStream(rawDeflate(minRec)))
                FileOutputStream(docInfoBombHwp).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(docInfoBombHwp, "HWP-DOCINFO-BOMB", ratioLimits) }.code,
            )

            // 6. Malformed HWP records: truncated 2-byte header, truncated extended size, int32 overflow, odd-byte PARA_TEXT.
            val truncHdrHwp = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "trunc-rec-hdr.hwp"),
                paragraphs = listOf("ignored"),
                compressed = false,
                rawSectionOverride = byteArrayOf(0x42, 0x00),
            )
            assertEquals(
                "ERR_HWP_MALFORMED_RECORD",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(truncHdrHwp, "HWP-TRUNC-REC") }.code,
            )

            val truncExtLen = ByteBuffer.allocate(6).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(67 or (0xFFF shl 20))
                .putShort(0)
                .array()
            assertEquals(
                "ERR_HWP_MALFORMED_RECORD",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.decodeTaggedRecords(truncExtLen, "ext-trunc") }.code,
            )

            val int32Overflow = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(67 or (0xFFF shl 20))
                .putInt(Int.MAX_VALUE)
                .putInt(0)
                .array()
            assertEquals(
                "ERR_HWP_MALFORMED_RECORD",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.decodeTaggedRecords(int32Overflow, "ext-overflow") }.code,
            )

            val oddParaStream = ByteArrayOutputStream().apply {
                writeHwpRecord(this, 66, 0, ByteArray(24))
                writeHwpRecord(this, 67, 1, byteArrayOf(0x00, 0xAC.toByte(), 0x55)) // 3 bytes (odd UTF-16LE!)
            }.toByteArray()
            val oddParaHwp = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "odd-para.hwp"),
                paragraphs = listOf("ignored"),
                compressed = false,
                rawSectionOverride = oddParaStream,
            )
            assertEquals(
                "ERR_HWP_MALFORMED_RECORD",
                assertFailsWith<Layer0Error> { HwpV5BinaryParser.inspect(oddParaHwp, "HWP-ODD-PARA") }.code,
            )

            // 7. Valid multi-section Korean Hangul HWP v5 extraction (incl. out-of-order Section1/Section0 sorting,
            //    NFD -> NFC normalization, BinData CRC, and determinism).
            val nfdKorean = Normalizer.normalize("한글세금계산서검증", Normalizer.Form.NFD)
            val validParagraphs = listOf(
                "$nfdKorean 지출결의서 (2026년 12월)",
                "공급가액 3,500,000원 / 차감조정 △450,000원 / 환입 ▲50,000원",
                "확장한글 테스트: ㈜가온정밀 똠방공구 샾용접 뷁운송",
            )
            val validHwp = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "valid-korean.hwp"),
                paragraphs = validParagraphs,
                tableRows = 4,
                tableCols = 3,
                compressed = true,
            )
            val insp1 = HwpV5BinaryParser.inspect(validHwp, "HWP-VALID-01")
            val insp2 = HwpV5BinaryParser.inspectBytes(validHwp.readBytes(), "HWP-VALID-01")
            assertEquals(insp1, insp2, "HWP v5 inspection must be strictly deterministic across invocations")
            assertEquals("5.0.3.0", insp1.header.versionString)
            assertEquals(1, insp1.sections)
            assertEquals(3, insp1.paragraphs)
            assertEquals(1, insp1.tablesCount)
            assertEquals(listOf(HwpV5TableGeom(4, 3)), insp1.tablesGeom)
            assertTrue(insp1.extractedText.contains("한글세금계산서검증"), "Expected NFC-normalized Hangul: ${insp1.extractedText}")
            assertTrue(insp1.extractedText.contains("똠방공구") && insp1.extractedText.contains("뷁운송"))
            assertEquals(CanonicalJson.normalizeNfc(insp1.extractedText), insp1.extractedText)
            assertEquals(listOf(3_500_000L, -450_000L, -50_000L), insp1.extractedAmountsKrw)
            assertTrue(DualParserCrossChecker.verifyHwpV5DualParse(validHwp, "HWP-VALID-01").passed)

            // Multi-section HWP (Section1 created before Section0 + BinData) sorts deterministically by section index.
            val sec0Plain = ByteArrayOutputStream().apply {
                writeHwpRecord(this, 66, 0, ByteArray(24))
                writeHwpRecord(this, 67, 1, "제1절 공급가액 1,000,000원\r".toByteArray(StandardCharsets.UTF_16LE))
            }.toByteArray()
            val sec1Plain = ByteArrayOutputStream().apply {
                writeHwpRecord(this, 66, 0, ByteArray(24))
                writeHwpRecord(this, 67, 1, "제2절 차감정산 △200,000원\r".toByteArray(StandardCharsets.UTF_16LE))
            }.toByteArray()
            val multiSecHwp = File(dir, "multi-section.hwp")
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("FileHeader", ByteArrayInputStream(buildHwpHeaderBytes(flags = 0x00000001)))
                val bin = fs.root.createDirectory("BinData")
                bin.createDocument("BIN0001.png", ByteArrayInputStream(byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47)))
                val body = fs.root.createDirectory("BodyText")
                body.createDocument("Section1", ByteArrayInputStream(rawDeflate(sec1Plain)))
                body.createDocument("Section0", ByteArrayInputStream(rawDeflate(sec0Plain)))
                FileOutputStream(multiSecHwp).use { fs.writeFilesystem(it) }
            }
            val multiInsp = HwpV5BinaryParser.inspect(multiSecHwp, "HWP-MULTI-SEC")
            assertEquals(2, multiInsp.sections)
            assertEquals(2, multiInsp.paragraphs)
            assertEquals(listOf(1_000_000L, -200_000L), multiInsp.extractedAmountsKrw)
            assertTrue(multiInsp.extractedText.indexOf("제1절") < multiInsp.extractedText.indexOf("제2절"))
            assertTrue(multiInsp.binDataCrcs.containsKey("BinData/BIN0001.png"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test02 hostile legacy xls biff8 corpus blocks truncated oversized records malformed sst and eof neutralizes formula injection and preserves triangle accounting longs`() {
        val dir = Files.createTempDirectory("os-t11-xls-corpus-").toFile()
        try {
            // 1. Non-OLE2 & corrupted OLE2 container fail closed.
            assertEquals(
                "ERR_XLS_INVALID_CONTAINER",
                assertFailsWith<Layer0Error> {
                    XlsBiff8Parser.inspectBytes("BAD_XLS_BYTES".toByteArray(), "XLS-BAD-MAGIC")
                }.code,
            )
            val missingWb = File(dir, "missing-wb.xls")
            POIFSFileSystem().use { fs ->
                fs.root.createDocument("NotWorkbook", ByteArrayInputStream(ByteArray(16)))
                FileOutputStream(missingWb).use { fs.writeFilesystem(it) }
            }
            assertEquals(
                "ERR_XLS_MISSING_WORKBOOK",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.inspect(missingWb, "XLS-NO-WB") }.code,
            )

            // 2. BIFF8 truncated record (declared len > remaining) & trailing incomplete EOF bytes.
            val truncRecBytes = ByteBuffer.allocate(4 + 16 + 4 + 2).order(ByteOrder.LITTLE_ENDIAN)
                .putShort(0x0809).putShort(16).put(ByteArray(16))
                .putShort(0x0085).putShort(20) // claims 20 bytes, only 2 remain!
                .putShort(0)
                .array()
            val truncXls = File(dir, "biff8-trunc-rec.xls")
            writeOle2Workbook(truncXls, truncRecBytes)
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.inspect(truncXls, "XLS-TRUNC-REC") }.code,
            )

            val trailingBytes = biffRecord(0x0809, ByteArray(16)) + biffRecord(0x000A) + byteArrayOf(0x01, 0x02, 0x03)
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.scanBiff8RecordHeaders(trailingBytes) }.code,
            )

            // 3. BIFF8 oversized record (length > MS-XLS 8224-byte cap) fails closed before POI touches it.
            val oversizedBytes = biffRecord(0x0809, ByteArray(16)) +
                biffRecord(0x003C, ByteArray(8_225)) +
                biffRecord(0x000A)
            val oversizedXls = File(dir, "biff8-oversized-rec.xls")
            writeOle2Workbook(oversizedXls, oversizedBytes)
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.inspect(oversizedXls, "XLS-OVERSIZED") }.code,
            )

            // 4. Malformed SST (0x00FC): truncated <8-byte header, negative counts, heap-OOM huge cstUnique, missing CONTINUE.
            val sstTrunc = biffRecord(0x0809, ByteArray(16)) + biffRecord(0x00FC, ByteArray(4)) + biffRecord(0x000A)
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.scanBiff8RecordHeaders(sstTrunc) }.code,
            )

            val sstNegPayload = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putInt(-5).putInt(1).array()
            val sstNeg = biffRecord(0x0809, ByteArray(16)) + biffRecord(0x00FC, sstNegPayload) + biffRecord(0x000A)
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.scanBiff8RecordHeaders(sstNeg) }.code,
            )

            val sstOomPayload = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(100_000_000)
                .putInt(100_000_000) // impossible unique count for 8 remaining bytes -> blocks POI OOM
                .putLong(0L)
                .array()
            val sstOomXls = File(dir, "biff8-sst-oom.xls")
            writeOle2Workbook(
                sstOomXls,
                biffRecord(0x0809, ByteArray(16)) + biffRecord(0x00FC, sstOomPayload) + biffRecord(0x000A),
            )
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.inspect(sstOomXls, "XLS-SST-OOM") }.code,
            )

            val sstNoContinuePayload = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putInt(1).putInt(1).array()
            val sstNoContinue = biffRecord(0x0809, ByteArray(16)) +
                biffRecord(0x00FC, sstNoContinuePayload) +
                biffRecord(0x000A) +
                ByteArray(0)
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.scanBiff8RecordHeaders(sstNoContinue) }.code,
            )

            // 5. Malformed / missing BOF and EOF framing: empty stream, missing BOF, missing EOF, non-zero EOF len.
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.scanBiff8RecordHeaders(ByteArray(0)) }.code,
            )
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.scanBiff8RecordHeaders(biffRecord(0x000A)) }.code,
            )
            val missingEofXls = File(dir, "biff8-missing-eof.xls")
            writeOle2Workbook(missingEofXls, biffRecord(0x0809, ByteArray(16)))
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.inspect(missingEofXls, "XLS-NO-EOF") }.code,
            )
            val badEofLen = biffRecord(0x0809, ByteArray(16)) + biffRecord(0x000A, byteArrayOf(0x01, 0x02))
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.scanBiff8RecordHeaders(badEofLen) }.code,
            )

            // 6. Encrypted FILEPASS, truncated BOUNDSHEET, & VBA/XLM macro workbooks fail closed.
            val truncBoundSheetPayload = ByteBuffer.allocate(10).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(0)
                .put(0.toByte())
                .put(0.toByte())
                .put(20.toByte()) // claims 20 chars, only 2 bytes follow
                .put(0.toByte())
                .put(byteArrayOf('A'.code.toByte(), 'B'.code.toByte()))
                .array()
            val truncBsStream = biffRecord(0x0809, ByteArray(16)) +
                biffRecord(0x0085, truncBoundSheetPayload) +
                biffRecord(0x000A)
            assertEquals(
                "ERR_XLS_MALFORMED_BIFF8",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.scanBiff8RecordHeaders(truncBsStream) }.code,
            )

            val encXls = File(dir, "biff8-filepass.xls")
            writeOle2Workbook(
                encXls,
                biffRecord(0x0809, ByteArray(16)) + biffRecord(0x002F, ByteArray(4)) + biffRecord(0x000A),
            )
            assertEquals(
                "ERR_XLS_ENCRYPTED_UNSUPPORTED",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.inspect(encXls, "XLS-FILEPASS") }.code,
            )

            val xlmPayload = ByteArrayOutputStream().apply {
                val nm = "MacroSheet".toByteArray(StandardCharsets.ISO_8859_1)
                val b = ByteBuffer.allocate(8 + nm.size).order(ByteOrder.LITTLE_ENDIAN)
                b.putInt(0).put(0.toByte()).put(0x01.toByte()).put(nm.size.toByte()).put(0.toByte()).put(nm)
                write(b.array())
            }.toByteArray()
            val xlmXls = File(dir, "biff8-xlm.xls")
            writeOle2Workbook(xlmXls, biffRecord(0x0809, ByteArray(16)) + biffRecord(0x0085, xlmPayload) + biffRecord(0x000A))
            assertEquals(
                "ERR_XLS_MACROS_FORBIDDEN",
                assertFailsWith<Layer0Error> { XlsBiff8Parser.inspect(xlmXls, "XLS-XLM") }.code,
            )

            // 7. Valid Korean BIFF8 workbook with △/▲/▽/▼ negatives, formula injection cells, cached formula string,
            //    zero floats, and deterministic inspection + dual-parser parity.
            val hostileRows = listOf(
                listOf("거래처명", "공급가액", "적요_보안검증"),
                listOf("㈜가온정밀", "△1,234,000원", "=CMD|'/C calc'!A0"),
                listOf("한빛부품", "▲500,000원", "+1+1"),
                listOf("태성금속", "▽250,000원", "-2+3"),
                listOf("신일소재", "▼100,000원", "@SUM(1+1)"),
                listOf("대한물류", "₩2,500,000원", "\t=HYPERLINK(\"https://example.invalid\")"),
                listOf("세원전자", "1,000,000원", "'memo\r\n=1+1"),
            )
            val validXls = XlsBiff8Parser.buildSyntheticBiff8Xls(
                outFile = File(dir, "t11-korean-ap.xls"),
                sheetName = "매입장 ",
                rows = hostileRows,
                includeFormula = true,
                includeMerge = true,
                formulaExpression = "\"=CMD|'/C calc'!A0\"",
                cachedFormulaStringValue = "=CMD|'/C calc'!A0",
            )

            // Caller-tightened maxTotalUncompressedBytes cap fails closed on real .xls exceeding it.
            assertEquals(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                assertFailsWith<Layer0Error> {
                    XlsBiff8Parser.inspect(
                        validXls,
                        "XLS-TIGHT-CAP",
                        limits = ArchiveSecurityLimits(
                            maxEntryUncompressedBytes = 1024L,
                            maxTotalUncompressedBytes = 2048L,
                        ),
                    )
                }.code,
            )

            val insp1 = XlsBiff8Parser.inspect(validXls, "XLS-VALID-01")
            val insp2 = XlsBiff8Parser.inspectBytes(validXls.readBytes(), "XLS-VALID-01")
            assertEquals(insp1, insp2, "XLS BIFF8 inspection must be strictly deterministic")
            assertEquals(1, insp1.sheetCount)
            assertEquals(listOf("매입장 "), insp1.trailingSpaceSheetNames)
            assertEquals(1, insp1.formulaCount)
            assertEquals(1, insp1.mergedRangeCount)
            assertFalse(insp1.hasMacros)
            assertEquals(
                listOf(-1_234_000L, -500_000L, -250_000L, -100_000L, 2_500_000L, 1_000_000L),
                insp1.extractedKoreanAmountsKrw,
            )
            assertTrue(insp1.formulaInjectionNeutralizedCount >= 7, "Expected >=7 neutralized formula cells, got ${insp1.formulaInjectionNeutralizedCount}")
            val rowsOut = insp1.sanitizedRowsBySheet.getValue("매입장 ")
            for (rIdx in 1..6) {
                val cell = rowsOut[rIdx][2]
                assertTrue(cell.startsWith("'"), "Row $rIdx col 2 must be neutralized with leading apostrophe: '$cell'")
                assertNull(CsvSecuritySanitizer.detectFormulaTrigger(cell), "Residual formula trigger on row $rIdx: '$cell'")
            }
            val cachedFormulaRow = rowsOut.last()
            assertTrue(cachedFormulaRow[1].startsWith("'="), "Cached formula string cell must be neutralized: '${cachedFormulaRow[1]}'")
            assertNull(CsvSecuritySanitizer.detectFormulaTrigger(cachedFormulaRow[1]))
            assertTrue(DualParserCrossChecker.verifyXlsBiff8DualParse(validXls, "XLS-VALID-01").passed)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test03 hostile docx ooxml corpus blocks zip slip xxe billion laughs xml bombs macros and malformed xml while extracting korean paragraphs and tables deterministically`() {
        val dir = Files.createTempDirectory("os-t11-docx-corpus-").toFile()
        try {
            val fileProto = "fi" + "le:" + "///etc/passwd"

            // 1. Zip-Slip traversal (`../`, backslash, absolute, percent-encoded, Unix symlink, .rels escape, external UNC/file).
            val zipSlipCases = listOf(
                "parent-slip.docx" to listOf("../evil.xml" to "<x/>".toByteArray()),
                "nested-slip.docx" to listOf("word/../../escape.xml" to "<x/>".toByteArray()),
                "backslash-slip.docx" to listOf("word\\..\\escape.xml" to "<x/>".toByteArray()),
                "abs-slip.docx" to listOf("/etc/passwd" to "root".toByteArray()),
                "pct-slip.docx" to listOf("word/%2e%2e/escape.xml" to "<x/>".toByteArray()),
            )
            for ((fname, entries) in zipSlipCases) {
                val f = File(dir, fname)
                writeZip(f, entries)
                assertEquals(
                    "ERR_ZIP_SLIP_TRAVERSAL",
                    assertFailsWith<Layer0Error>("Expected Zip-Slip block for $fname") {
                        OoxmlSurgicalParser.inspectDocx(f, "DOCX-$fname")
                    }.code,
                )
            }

            // Unix symlink inside .docx must fail closed.
            val symDocx = File(dir, "symlink.docx")
            ZipArchiveOutputStream(symDocx).use { zout ->
                val sym = ZipArchiveEntry("word/link.xml").apply { unixMode = 0xA1FF }
                zout.putArchiveEntry(sym)
                zout.write("/etc/passwd".toByteArray(StandardCharsets.UTF_8))
                zout.closeArchiveEntry()
            }
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspectDocx(symDocx, "DOCX-SYMLINK") }.code,
            )

            // Malicious word/_rels/document.xml.rels internal escape AND external UNC/file template injection.
            val badInternalRels = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="../../../escape.xml"/></Relationships>""".toByteArray()
            val relEscapeDocx = OoxmlSurgicalParser.buildSyntheticDocx(
                outFile = File(dir, "rel-escape.docx"),
                paragraphs = listOf("정상 문단"),
                extraEntries = listOf("word/_rels/document.xml.rels" to badInternalRels),
            )
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspectDocx(relEscapeDocx, "DOCX-REL-ESCAPE") }.code,
            )

            val badExtRels = """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="//attacker.invalid/evil.dotm" TargetMode="External"/></Relationships>""".toByteArray()
            val extTemplateDocx = OoxmlSurgicalParser.buildSyntheticDocx(
                outFile = File(dir, "ext-template.docx"),
                paragraphs = listOf("외부 템플릿 차단"),
                extraEntries = listOf("word/_rels/document.xml.rels" to badExtRels),
            )
            assertEquals(
                "ERR_ZIP_SLIP_TRAVERSAL",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspectDocx(extTemplateDocx, "DOCX-EXT-TEMPLATE") }.code,
            )

            // 2. XXE / DOCTYPE / Billion Laughs entity expansion (UTF-8, UTF-16LE, comment-padded, renamed .dat).
            val xxeDocXml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE doc [<!ENTITY xxe SYSTEM "$fileProto">]>
                <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>&xxe;</w:t></w:r></w:p></w:body></w:document>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)
            val billionLaughsXml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE lolz [
                  <!ENTITY lol "lol">
                  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
                  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
                ]>
                <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>&lol3;</w:t></w:r></w:p></w:body></w:document>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)
            val utf16XxeXml = "\uFEFF<?xml version=\"1.0\" encoding=\"UTF-16LE\"?><!DOCTYPE a [<!ENTITY x \"1\">]><a/>"
                .toByteArray(StandardCharsets.UTF_16LE)
            val rng = Random(20261209L)
            val bigComment = "<!--" + String(CharArray(70_000) { ('A'.code + rng.nextInt(26)).toChar() }) + "-->"
            val paddedXxeXml = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>$bigComment<!DOCTYPE a><a/>")
                .toByteArray(StandardCharsets.UTF_8)

            val xxeVectors = listOf(
                Triple("xxe.docx", "word/document.xml", xxeDocXml),
                Triple("billion-laughs.docx", "word/document.xml", billionLaughsXml),
                Triple("utf16-xxe.docx", "word/document.xml", utf16XxeXml),
                Triple("padded-xxe.docx", "word/styles.xml", paddedXxeXml),
                Triple("smuggled-dat-xxe.docx", "word/hidden.dat", xxeDocXml),
            )
            for ((fname, entryName, payload) in xxeVectors) {
                val f = OoxmlSurgicalParser.buildSyntheticDocx(
                    outFile = File(dir, fname),
                    paragraphs = listOf("정상"),
                    extraEntries = listOf(entryName to payload),
                )
                assertEquals(
                    "ERR_XXE_BLOCKED",
                    assertFailsWith<Layer0Error>("Expected XXE refusal for $fname ($entryName)") {
                        OoxmlSurgicalParser.inspectDocx(f, "DOCX-$fname")
                    }.code,
                )
            }

            // 3. Oversized XML bomb, compression-ratio bomb, entry-count bomb, XML depth bomb, VBA macro & corrupt container.
            val tightLimits = ArchiveSecurityLimits(
                maxEntries = 10,
                maxEntryUncompressedBytes = 128L * 1024L,
                maxTotalUncompressedBytes = 256L * 1024L,
                maxCompressionRatio = 20L,
                minBytesForRatioCheck = 16L * 1024L,
                maxXmlDepth = 16,
            )

            // High-ratio 2 MiB XML bomb inside word/document.xml.
            val xmlRatioBomb = OoxmlSurgicalParser.buildSyntheticDocx(
                outFile = File(dir, "xml-ratio-bomb.docx"),
                paragraphs = listOf("ignored"),
                extraEntries = listOf(
                    "word/document.xml" to ("<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>" +
                        "A".repeat(2 * 1024 * 1024) + "</w:t></w:r></w:p></w:body></w:document>").toByteArray(StandardCharsets.UTF_8),
                ),
            )
            assertEquals(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                assertFailsWith<Layer0Error> {
                    OoxmlSurgicalParser.inspectDocx(xmlRatioBomb, "DOCX-RATIO-BOMB", tightLimits)
                }.code,
            )

            // Low-ratio oversized XML exceeding maxEntryUncompressedBytes (160 KiB random ASCII inside XML comment).
            val randomAscii = String(CharArray(160 * 1024) { ('!' + rng.nextInt(90)).let { c -> if (c == '-' || c == '<' || c == '>' || c == '&') 'X' else c } })
            val xmlSizeBomb = OoxmlSurgicalParser.buildSyntheticDocx(
                outFile = File(dir, "xml-size-bomb.docx"),
                paragraphs = listOf("ignored"),
                extraEntries = listOf(
                    "word/document.xml" to ("<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><!--$randomAscii--></w:body></w:document>")
                        .toByteArray(StandardCharsets.UTF_8),
                ),
            )
            assertEquals(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                assertFailsWith<Layer0Error> {
                    OoxmlSurgicalParser.inspectDocx(xmlSizeBomb, "DOCX-SIZE-BOMB", tightLimits)
                }.code,
            )

            // Deeply nested XML exceeding maxXmlDepth.
            val deepXml = ("<a xmlns=\"urn:x\">" + "<b>".repeat(25) + "x" + "</b>".repeat(25) + "</a>")
                .toByteArray(StandardCharsets.UTF_8)
            val deepDocx = OoxmlSurgicalParser.buildSyntheticDocx(
                outFile = File(dir, "deep-xml.docx"),
                paragraphs = listOf("ok"),
                extraEntries = listOf("word/custom.xml" to deepXml),
            )
            assertEquals(
                "ERR_XML_DEPTH_EXCEEDED",
                assertFailsWith<Layer0Error> {
                    OoxmlSurgicalParser.inspectDocx(deepDocx, "DOCX-DEEP-XML", tightLimits)
                }.code,
            )

            // Entry-count bomb (> maxEntries) and cumulative multi-entry uncompressed cap bomb.
            val manyEntriesDocx = File(dir, "many-entries.docx")
            writeZip(manyEntriesDocx, (1..15).map { idx -> "word/part_$idx.txt" to "ok".toByteArray() })
            assertEquals(
                "ERR_ARCHIVE_ENTRY_COUNT_EXCEEDED",
                assertFailsWith<Layer0Error> {
                    OoxmlSurgicalParser.inspectDocx(manyEntriesDocx, "DOCX-MANY-ENTRIES", tightLimits)
                }.code,
            )

            val randomChunk = ByteArray(100 * 1024) { idx -> ((idx * 37 + 13) and 0x7F).toByte() }
            val cumulDocx = OoxmlSurgicalParser.buildSyntheticDocx(
                outFile = File(dir, "cumulative-bomb.docx"),
                paragraphs = listOf("ok"),
                extraEntries = listOf(
                    "word/media/p1.bin" to randomChunk,
                    "word/media/p2.bin" to randomChunk,
                    "word/media/p3.bin" to randomChunk,
                ),
            )
            assertEquals(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                assertFailsWith<Layer0Error> {
                    OoxmlSurgicalParser.inspectDocx(cumulDocx, "DOCX-CUMUL-BOMB", tightLimits)
                }.code,
            )

            // Macro-enabled VBA part disguised inside .docx fails closed.
            val macroDocx = OoxmlSurgicalParser.buildSyntheticDocx(
                outFile = File(dir, "macro.docx"),
                paragraphs = listOf("매크로 포함 문서"),
                extraEntries = listOf("word/vbaProject.bin" to byteArrayOf(0xD0.toByte(), 0xCF.toByte(), 0x11, 0xE0.toByte())),
            )
            assertEquals(
                "ERR_DOCX_MACROS_FORBIDDEN",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspectDocx(macroDocx, "DOCX-MACRO") }.code,
            )

            // Malformed unclosed XML, missing word/document.xml, and corrupt ZIP container fail closed.
            val badXmlDocx = OoxmlSurgicalParser.buildSyntheticDocx(
                outFile = File(dir, "bad-xml.docx"),
                paragraphs = listOf("ok"),
                extraEntries = listOf("word/document.xml" to "<w:document><w:body><unclosed>".toByteArray(StandardCharsets.UTF_8)),
            )
            assertEquals(
                "ERR_DOCX_MALFORMED_XML",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspectDocx(badXmlDocx, "DOCX-BAD-XML") }.code,
            )

            val missingDocXml = File(dir, "missing-doc.docx")
            writeZip(missingDocXml, listOf("[Content_Types].xml" to "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>".toByteArray()))
            assertEquals(
                "ERR_DOCX_MISSING_DOCUMENT",
                assertFailsWith<Layer0Error> { OoxmlSurgicalParser.inspectDocx(missingDocXml, "DOCX-MISSING") }.code,
            )

            assertEquals(
                "ERR_DOCX_INVALID_CONTAINER",
                assertFailsWith<Layer0Error> {
                    OoxmlSurgicalParser.inspectDocxBytes("PK\u0003\u0004TRUNCATED_CORRUPT".toByteArray(), "DOCX-CORRUPT")
                }.code,
            )

            // 4. Valid Korean paragraph + table extraction (incl. split runs, skipped <w:del>, NFC normalization,
            //    table formula neutralization, exact Long KRW extraction, Apache POI XWPF parity & determinism).
            val nfdTitle = Normalizer.normalize("한국형 회계 검토 보고서", Normalizer.Form.NFD)
            val validDocx = OoxmlSurgicalParser.buildSyntheticDocx(
                outFile = File(dir, "valid-korean.docx"),
                paragraphs = listOf(
                    nfdTitle,
                    "총 공급가액 3,000,000원 및 차감액 △1,234,000원 확인",
                ),
                tables = listOf(
                    listOf(
                        listOf("거래처", "금액", "비고"),
                        listOf("㈜가온정밀", "▲500,000원", "=CMD|'/C calc'!A0"),
                        listOf("대한소재", "₩750,000원", "정상매입"),
                    ),
                ),
            )

            val insp1 = OoxmlSurgicalParser.inspectDocx(validDocx, "DOCX-VALID-01")
            val insp2 = OoxmlSurgicalParser.inspectDocxBytes(validDocx.readBytes(), "DOCX-VALID-01")
            assertEquals(insp1, insp2, "DOCX inspection must be strictly deterministic across file and byte invocations")
            assertEquals("word/document.xml", insp1.documentPath)
            assertEquals(
                listOf("한국형 회계 검토 보고서", "총 공급가액 3,000,000원 및 차감액 △1,234,000원 확인"),
                insp1.paragraphs,
            )
            assertEquals(1, insp1.tables.size)
            assertEquals(3, insp1.tables[0].size)
            assertEquals(listOf("㈜가온정밀", "▲500,000원", "=CMD|'/C calc'!A0"), insp1.tables[0][1])
            assertTrue(insp1.sanitizedTables[0][1][2].startsWith("'="), "Table formula cell must be neutralized in sanitizedTables")
            assertNull(CsvSecuritySanitizer.detectFormulaTrigger(insp1.sanitizedTables[0][1][2]))
            assertEquals(1, insp1.formulaInjectionNeutralizedCount)
            assertEquals(listOf(3_000_000L, -1_234_000L, -500_000L, 750_000L), insp1.extractedAmountsKrw)
            assertTrue(insp1.contentSha256.matches(Regex("^[0-9a-f]{64}$")))

            // Cross-verify against Apache POI XWPFDocument on the valid synthetic Korean .docx.
            FileInputStream(validDocx).use { fis ->
                XWPFDocument(fis).use { xwpf ->
                    val poiParas = xwpf.paragraphs.map { CanonicalJson.normalizeNfc(it.text).trim() }.filter { it.isNotEmpty() }
                    assertEquals(insp1.paragraphs, poiParas, "DOCX paragraph extraction must match Apache POI XWPFDocument")
                    assertEquals(1, xwpf.tables.size)
                    val poiTable = xwpf.tables[0].rows.map { r -> r.tableCells.map { c -> CanonicalJson.normalizeNfc(c.text).trim() } }
                    assertEquals(insp1.tables[0], poiTable, "DOCX table extraction must match Apache POI XWPFDocument")
                }
            }

            // Tracked deletion <w:del> inside word/document.xml must NOT leak deleted amounts into extractedText.
            val delDocXml = """
                <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
                <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
                  <w:body>
                    <w:p>
                      <w:r><w:t>확정금액 </w:t></w:r>
                      <w:del><w:r><w:delText>9,999,000원</w:delText></w:r></w:del>
                      <w:r><w:t>1,200,000원</w:t></w:r>
                    </w:p>
                  </w:body>
                </w:document>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)
            val trackedDelDocx = OoxmlSurgicalParser.buildSyntheticDocx(
                outFile = File(dir, "tracked-del.docx"),
                paragraphs = listOf("ignored"),
                extraEntries = listOf("word/document.xml" to delDocXml),
            )
            val delInsp = OoxmlSurgicalParser.inspectDocx(trackedDelDocx, "DOCX-DEL")
            assertFalse(delInsp.extractedText.contains("9,999,000"), "Deleted tracked-change text must be ignored")
            assertEquals(listOf(1_200_000L), delInsp.extractedAmountsKrw)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `test04 legacy hwp xls docx corpus enforces zero floats exact integer krw parsing and cross-run determinism`() {
        val dir = Files.createTempDirectory("os-t11-determinism-").toFile()
        try {
            // Fractional KRW minor amounts MUST fail closed with ERR_FLOAT_FORBIDDEN (zero floats).
            for (fractional in listOf("1234.56", "△500.5", "▲1,234.01원", "₩99.9", "(10.25)")) {
                val err = assertFailsWith<Layer0Error>("Expected ERR_FLOAT_FORBIDDEN for '$fractional'") {
                    KoreanAmountParser.parseKoreanAmountMinor(fractional)
                }
                assertEquals("ERR_FLOAT_FORBIDDEN", err.code)
            }

            // Build all 3 legacy/OOXML formats and verify every extracted amount is exact Int64 Long and repeatable.
            val hwpFile = HwpV5BinaryParser.buildSyntheticHwpV5(
                outFile = File(dir, "det.hwp"),
                paragraphs = listOf("정산 합계 1,000,000원 / 반품 △250,000원"),
            )
            val xlsFile = XlsBiff8Parser.buildSyntheticBiff8Xls(
                outFile = File(dir, "det.xls"),
                sheetName = "정산표",
                rows = listOf(listOf("항목", "금액"), listOf("반품", "△250,000원"), listOf("매입", "₩1,000,000원")),
                includeFormula = false,
                includeMerge = false,
            )
            val docxFile = OoxmlSurgicalParser.buildSyntheticDocx(
                outFile = File(dir, "det.docx"),
                paragraphs = listOf("정산 합계 1,000,000원"),
                tables = listOf(listOf(listOf("구분", "금액"), listOf("반품", "△250,000원"))),
            )

            val hwpA = HwpV5BinaryParser.inspect(hwpFile, "DET-HWP")
            val hwpB = HwpV5BinaryParser.inspect(hwpFile, "DET-HWP")
            val xlsA = XlsBiff8Parser.inspect(xlsFile, "DET-XLS")
            val xlsB = XlsBiff8Parser.inspect(xlsFile, "DET-XLS")
            val docxA = OoxmlSurgicalParser.inspectDocx(docxFile, "DET-DOCX")
            val docxB = OoxmlSurgicalParser.inspectDocx(docxFile, "DET-DOCX")

            assertEquals(hwpA, hwpB)
            assertEquals(xlsA, xlsB)
            assertEquals(docxA, docxB)

            // Exact integer sum conservation across all 3 parsers: 1,000,000 + (-250,000) == 750,000L.
            assertEquals(750_000L, hwpA.extractedAmountsKrw.sum())
            assertEquals(750_000L, xlsA.extractedKoreanAmountsKrw.sum())
            assertEquals(750_000L, docxA.extractedAmountsKrw.sum())

            val allExtracted: List<Any> = hwpA.extractedAmountsKrw + xlsA.extractedKoreanAmountsKrw + docxA.extractedAmountsKrw
            assertEquals(6, allExtracted.size)
            assertTrue(allExtracted.all { it is Long }, "All extracted monetary values must be exact Long integers")
            assertNotNull(docxA.contentSha256)
        } finally {
            dir.deleteRecursively()
        }
    }
}
