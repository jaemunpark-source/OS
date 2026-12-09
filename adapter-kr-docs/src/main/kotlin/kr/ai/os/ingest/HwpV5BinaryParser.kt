package kr.ai.os.ingest

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import org.apache.poi.poifs.filesystem.DirectoryEntry
import org.apache.poi.poifs.filesystem.DocumentEntry
import org.apache.poi.poifs.filesystem.DocumentInputStream
import org.apache.poi.poifs.filesystem.POIFSFileSystem
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.zip.CRC32
import java.util.zip.Deflater

data class HwpV5TableGeom(
    val rowCnt: Int,
    val colCnt: Int,
)

data class HwpV5HeaderInfo(
    val versionMajor: Int,
    val versionMinor: Int,
    val versionBuild: Int,
    val versionRevision: Int,
    val compressed: Boolean,
    val encrypted: Boolean,
    val distribution: Boolean,
    val hasScript: Boolean,
    val isDrm: Boolean,
    val hasXmlTemplate: Boolean,
    val hasHistory: Boolean,
    val hasDigitalSignature: Boolean,
    val certEncrypted: Boolean,
) {
    val versionString: String
        get() = "$versionMajor.$versionMinor.$versionBuild.$versionRevision"
}

data class HwpV5Inspection(
    val docId: String,
    val header: HwpV5HeaderInfo,
    val sections: Int,
    val paragraphs: Int,
    val tablesCount: Int,
    val headerFooterControls: Int,
    val tablesGeom: List<HwpV5TableGeom>,
    val binDataCrcs: Map<String, Long>,
    val extractedText: String,
    val previewText: String,
    val recordCount: Int,
    val extractedAmountsKrw: List<Long>,
)

/**
 * Deterministic in-process legacy binary `.hwp` (Hancom HWP 5.0 OLE2/CFB) parser.
 * Uses Apache POI POIFSFileSystem (Apache-2.0) with strict OLE2 byte/entry budgets, bounded
 * raw DEFLATE decompression, and fail-closed encrypted/DRM/distribution document refusal.
 */
object HwpV5BinaryParser {
    private val OLE2_MAGIC = byteArrayOf(
        0xD0.toByte(), 0xCF.toByte(), 0x11, 0xE0.toByte(),
        0xA1.toByte(), 0xB1.toByte(), 0x1A, 0xE1.toByte(),
    )
    private const val HWP_SIGNATURE_PREFIX = "HWP Document File"
    private const val FILE_HEADER_SIZE = 256

    // Hancom HWP 5.0 BodyText record tag IDs (HWPTAG_BEGIN = 16).
    private const val HWPTAG_PARA_HEADER = 66
    private const val HWPTAG_PARA_TEXT = 67
    private const val HWPTAG_CTRL_HEADER = 71
    private const val HWPTAG_TABLE = 77

    private const val FLAG_COMPRESSED = 0x00000001
    private const val FLAG_ENCRYPTED = 0x00000002
    private const val FLAG_DISTRIBUTION = 0x00000004
    private const val FLAG_SCRIPT = 0x00000008
    private const val FLAG_DRM = 0x00000010
    private const val FLAG_XML_TEMPLATE = 0x00000020
    private const val FLAG_HISTORY = 0x00000040
    private const val FLAG_SIGN = 0x00000080
    private const val FLAG_CERT_ENCRYPTED = 0x00000100

    private val SECTION_NAME_RX = Regex("^Section(\\d+)$")
    private val INLINE_OR_EXTENDED_CONTROLS = setOf(
        1, 2, 3, 4, 5, 6, 7, 8, 9,
        11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
    )
    private val KOREAN_AMOUNT_TOKEN_RX = Regex(
        """(?:[△▲▽▼+\-−－][ \t]*+(?:₩[ \t]*+)?|₩[ \t]*+)?\d{1,3}(?:,\d{3})+(?:[ \t]*+원)?""",
    )

    fun hasOle2Magic(bytes: ByteArray): Boolean {
        if (bytes.size < OLE2_MAGIC.size) return false
        for (i in OLE2_MAGIC.indices) {
            if (bytes[i] != OLE2_MAGIC[i]) return false
        }
        return true
    }

    private fun readBoundedOle2Document(
        docEntry: DocumentEntry,
        context: String,
        limits: ArchiveSecurityLimits,
        budget: ArchiveBudget,
    ): ByteArray {
        val declared = docEntry.size.toLong()
        if (declared < 0L || declared > limits.maxOle2StreamBytes) {
            throw Layer0Error(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                "OLE2 stream '$context' size=$declared exceeds maxOle2StreamBytes=${limits.maxOle2StreamBytes}",
            )
        }
        try {
            DocumentInputStream(docEntry).use { din ->
                return ArchiveXmlSecurityGuard.readBoundedStreamBytes(
                    input = din,
                    maxBytes = limits.maxOle2StreamBytes,
                    context = context,
                    budget = budget,
                    limits = limits,
                )
            }
        } catch (ex: Layer0Error) {
            throw ex
        } catch (ex: Exception) {
            throw Layer0Error("ERR_HWP_CORRUPT_OLE2_STREAM", "Corrupted OLE2 stream '$context': ${ex.message}")
        }
    }

    private fun countOle2Entries(dir: DirectoryEntry, limits: ArchiveSecurityLimits, counter: IntArray) {
        val iter = dir.entries
        while (iter.hasNext()) {
            val e = iter.next()
            counter[0]++
            if (counter[0] > limits.maxOle2Entries) {
                throw Layer0Error(
                    "ERR_ARCHIVE_ENTRY_COUNT_EXCEEDED",
                    "OLE2 container exceeded maxOle2Entries=${limits.maxOle2Entries}",
                )
            }
            if (e is DirectoryEntry) {
                countOle2Entries(e, limits, counter)
            }
        }
    }

    fun parseFileHeader(bytes: ByteArray): HwpV5HeaderInfo {
        if (bytes.size < FILE_HEADER_SIZE) {
            throw Layer0Error("ERR_HWP_INVALID_HEADER", "HWP FileHeader truncated: ${bytes.size} < $FILE_HEADER_SIZE")
        }
        val sigRaw = String(bytes, 0, 32, StandardCharsets.US_ASCII).trimEnd('\u0000')
        if (!sigRaw.startsWith(HWP_SIGNATURE_PREFIX)) {
            throw Layer0Error("ERR_HWP_INVALID_HEADER", "Invalid HWP v5 signature: '$sigRaw'")
        }
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val verWord = buf.getInt(32)
        val major = (verWord ushr 24) and 0xFF
        val minor = (verWord ushr 16) and 0xFF
        val build = (verWord ushr 8) and 0xFF
        val rev = verWord and 0xFF
        if (major != 5) {
            throw Layer0Error("ERR_HWP_UNSUPPORTED_VERSION", "Only HWP v5.x supported, got $major.$minor.$build.$rev")
        }
        val flags = buf.getInt(36)
        return HwpV5HeaderInfo(
            versionMajor = major,
            versionMinor = minor,
            versionBuild = build,
            versionRevision = rev,
            compressed = (flags and FLAG_COMPRESSED) != 0,
            encrypted = (flags and FLAG_ENCRYPTED) != 0,
            distribution = (flags and FLAG_DISTRIBUTION) != 0,
            hasScript = (flags and FLAG_SCRIPT) != 0,
            isDrm = (flags and FLAG_DRM) != 0,
            hasXmlTemplate = (flags and FLAG_XML_TEMPLATE) != 0,
            hasHistory = (flags and FLAG_HISTORY) != 0,
            hasDigitalSignature = (flags and FLAG_SIGN) != 0,
            certEncrypted = (flags and FLAG_CERT_ENCRYPTED) != 0,
        )
    }

    internal data class RawHwpRecord(
        val tagId: Int,
        val level: Int,
        val payload: ByteArray,
    )

    private const val MAX_RECORDS_PER_STREAM = 500_000

    internal fun decodeTaggedRecords(streamBytes: ByteArray, context: String): List<RawHwpRecord> {
        val records = mutableListOf<RawHwpRecord>()
        val buf = ByteBuffer.wrap(streamBytes).order(ByteOrder.LITTLE_ENDIAN)
        var offset = 0
        val n = streamBytes.size
        while (offset < n) {
            if (records.size >= MAX_RECORDS_PER_STREAM) {
                throw Layer0Error(
                    "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                    "HWP stream '$context' exceeded maxRecords=$MAX_RECORDS_PER_STREAM",
                )
            }
            if (offset + 4 > n) {
                throw Layer0Error("ERR_HWP_MALFORMED_RECORD", "Truncated HWP record header in '$context' at offset=$offset")
            }
            val hdr = buf.getInt(offset)
            offset += 4
            val tagId = hdr and 0x3FF
            val level = (hdr ushr 10) and 0x3FF
            var size = (hdr ushr 20) and 0xFFF
            if (size == 0xFFF) {
                if (offset + 4 > n) {
                    throw Layer0Error("ERR_HWP_MALFORMED_RECORD", "Truncated extended HWP record size in '$context'")
                }
                size = buf.getInt(offset)
                offset += 4
            }
            if (size < 0 || size > n - offset) {
                throw Layer0Error(
                    "ERR_HWP_MALFORMED_RECORD",
                    "Invalid HWP record payload length=$size at offset=$offset (streamLen=$n) in '$context'",
                )
            }
            val payload = streamBytes.copyOfRange(offset, offset + size)
            offset += size
            records.add(RawHwpRecord(tagId = tagId, level = level, payload = payload))
        }
        return records
    }

    internal fun decodeParaTextUtf16Le(payload: ByteArray): String {
        if (payload.size % 2 != 0) {
            throw Layer0Error(
                "ERR_HWP_MALFORMED_RECORD",
                "Truncated odd-byte UTF-16LE HWP PARA_TEXT payload: size=${payload.size}",
            )
        }
        val sb = StringBuilder(payload.size / 2)
        val buf = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        val charCount = payload.size / 2
        var i = 0
        while (i < charCount) {
            val code = buf.getShort(i * 2).toInt() and 0xFFFF
            when {
                code == 0 -> i++
                code == 10 || code == 13 -> {
                    sb.append('\n')
                    i++
                }
                code == 24 -> {
                    sb.append('-')
                    i++
                }
                code == 30 || code == 31 -> {
                    sb.append(' ')
                    i++
                }
                code in INLINE_OR_EXTENDED_CONTROLS -> {
                    if (code == 9) sb.append('\t')
                    // Hancom HWP 5.0 spec: both inline and extended control blocks occupy 8 uint16 units (16 bytes).
                    i += 8
                }
                code >= 32 -> {
                    sb.append(code.toChar())
                    i++
                }
                else -> i++
            }
        }
        return CanonicalJson.normalizeNfc(sb.toString())
    }

    fun inspect(
        file: File,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): HwpV5Inspection {
        val effectiveTotalCap = minOf(limits.maxOle2TotalBytes, limits.maxTotalUncompressedBytes)
        val rawBytes = ArchiveXmlSecurityGuard.readBoundedFileBytes(file, effectiveTotalCap)
        return inspectBytes(rawBytes, docId, limits)
    }

    fun inspectBytes(
        rawBytes: ByteArray,
        docId: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): HwpV5Inspection {
        val effectiveStreamCap = minOf(limits.maxOle2StreamBytes, limits.maxEntryUncompressedBytes)
        val effectiveTotalCap = minOf(limits.maxOle2TotalBytes, limits.maxTotalUncompressedBytes)
        if (rawBytes.size.toLong() > effectiveTotalCap) {
            throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "HWP input exceeds maxOle2TotalBytes")
        }
        if (!hasOle2Magic(rawBytes)) {
            throw Layer0Error("ERR_HWP_INVALID_CONTAINER", "Input does not start with OLE2/CFB magic bytes")
        }

        val effectiveLimits = limits.copy(
            maxOle2StreamBytes = effectiveStreamCap,
            maxOle2TotalBytes = effectiveTotalCap,
            maxEntryUncompressedBytes = effectiveStreamCap,
            maxTotalUncompressedBytes = effectiveTotalCap,
        )
        val budget = ArchiveBudget(effectiveLimits)

        val fs = try {
            POIFSFileSystem(ByteArrayInputStream(rawBytes))
        } catch (ex: Exception) {
            throw Layer0Error("ERR_HWP_INVALID_CONTAINER", "Invalid OLE2/CFB container for '$docId': ${ex.message}")
        }

        fs.use { poifs ->
            val root = poifs.root
            try {
                countOle2Entries(root, limits, intArrayOf(0))
            } catch (ex: Layer0Error) {
                throw ex
            } catch (ex: Exception) {
                throw Layer0Error("ERR_HWP_CORRUPT_OLE2_STREAM", "Corrupted OLE2 directory in '$docId': ${ex.message}")
            }

            if (!root.hasEntryCaseInsensitive("FileHeader")) {
                throw Layer0Error("ERR_HWP_INVALID_HEADER", "Missing FileHeader stream in HWP container '$docId'")
            }
            val headerEntry = root.getEntryCaseInsensitive("FileHeader") as? DocumentEntry
                ?: throw Layer0Error("ERR_HWP_INVALID_HEADER", "FileHeader is not a document stream")
            val headerBytes = readBoundedOle2Document(headerEntry, "FileHeader", effectiveLimits, budget)
            val header = parseFileHeader(headerBytes)

            if (header.encrypted || header.certEncrypted) {
                throw Layer0Error("ERR_HWP_ENCRYPTED_UNSUPPORTED", "Password/cert-encrypted HWP v5 rejected fail-closed")
            }
            if (header.isDrm) {
                throw Layer0Error("ERR_HWP_DRM_UNSUPPORTED", "DRM-protected HWP v5 rejected fail-closed")
            }
            if (header.distribution) {
                throw Layer0Error("ERR_HWP_DISTRIBUTION_PROTECTED", "Distribution-encrypted HWP v5 rejected fail-closed")
            }

            if (root.hasEntryCaseInsensitive("DocInfo")) {
                val docInfoEntry = root.getEntryCaseInsensitive("DocInfo") as? DocumentEntry
                    ?: throw Layer0Error("ERR_HWP_MALFORMED_RECORD", "DocInfo is not a document stream")
                val rawDocInfo = readBoundedOle2Document(docInfoEntry, "DocInfo", effectiveLimits, budget)
                val docInfoStream = if (header.compressed) {
                    ArchiveXmlSecurityGuard.inflateBounded(rawDocInfo, true, "DocInfo", budget.limits, budget)
                } else {
                    rawDocInfo
                }
                decodeTaggedRecords(docInfoStream, "DocInfo")
            }

            val previewText = if (root.hasEntryCaseInsensitive("PrvText")) {
                val prvEntry = root.getEntryCaseInsensitive("PrvText") as? DocumentEntry
                if (prvEntry != null) {
                    val prvBytes = readBoundedOle2Document(prvEntry, "PrvText", effectiveLimits, budget)
                    CanonicalJson.normalizeNfc(String(prvBytes, StandardCharsets.UTF_16LE).trimEnd('\u0000'))
                } else {
                    ""
                }
            } else {
                ""
            }

            val binDataCrcs = linkedMapOf<String, Long>()
            if (root.hasEntryCaseInsensitive("BinData")) {
                val binDir = root.getEntryCaseInsensitive("BinData") as? DirectoryEntry
                if (binDir != null) {
                    val bIter = binDir.entries
                    while (bIter.hasNext()) {
                        val bEntry = bIter.next()
                        if (bEntry is DocumentEntry) {
                            val bBytes = readBoundedOle2Document(bEntry, "BinData/${bEntry.name}", effectiveLimits, budget)
                            val crc = CRC32().apply { update(bBytes) }.value
                            binDataCrcs["BinData/${bEntry.name}"] = crc
                        }
                    }
                }
            }

            if (!root.hasEntryCaseInsensitive("BodyText")) {
                throw Layer0Error("ERR_HWP_MISSING_BODYTEXT", "Missing BodyText storage in HWP container '$docId'")
            }
            val bodyDir = root.getEntryCaseInsensitive("BodyText") as? DirectoryEntry
                ?: throw Layer0Error("ERR_HWP_MISSING_BODYTEXT", "BodyText is not an OLE2 directory")

            val sectionEntries = mutableListOf<Pair<Int, DocumentEntry>>()
            val seenSectionIndices = HashSet<Int>()
            val sIter = bodyDir.entries
            while (sIter.hasNext()) {
                val entry = sIter.next()
                val m = SECTION_NAME_RX.matchEntire(entry.name)
                if (m != null) {
                    if (entry !is DocumentEntry) {
                        throw Layer0Error(
                            "ERR_HWP_MALFORMED_RECORD",
                            "HWP BodyText '${entry.name}' must be a document stream, not a directory",
                        )
                    }
                    val secNo = m.groupValues[1].toIntOrNull()
                        ?: throw Layer0Error("ERR_HWP_MALFORMED_RECORD", "Invalid HWP section index '${entry.name}'")
                    if (!seenSectionIndices.add(secNo)) {
                        throw Layer0Error("ERR_HWP_MALFORMED_RECORD", "Duplicate HWP section index $secNo ('${entry.name}')")
                    }
                    sectionEntries.add(secNo to entry)
                } else if (entry is DirectoryEntry) {
                    throw Layer0Error(
                        "ERR_HWP_MALFORMED_RECORD",
                        "Unexpected nested directory '${entry.name}' inside HWP BodyText",
                    )
                }
            }
            sectionEntries.sortBy { it.first }
            if (sectionEntries.isEmpty()) {
                throw Layer0Error("ERR_HWP_MISSING_BODYTEXT", "No BodyText/Section* streams in HWP '$docId'")
            }

            var paragraphs = 0
            var tablesCount = 0
            var headerFooterControls = 0
            var recordCount = 0
            val tablesGeom = mutableListOf<HwpV5TableGeom>()
            val textParts = mutableListOf<String>()

            for ((secIdx, docEntry) in sectionEntries) {
                val streamName = "BodyText/Section$secIdx"
                val rawSec = readBoundedOle2Document(docEntry, streamName, effectiveLimits, budget)
                val secBytes = if (header.compressed) {
                    ArchiveXmlSecurityGuard.inflateBounded(rawSec, true, streamName, budget.limits, budget)
                } else {
                    rawSec
                }
                if (secBytes.isEmpty()) {
                    throw Layer0Error("ERR_HWP_MALFORMED_RECORD", "Empty HWP section stream '$streamName'")
                }
                val records = decodeTaggedRecords(secBytes, streamName)
                recordCount += records.size

                for (rec in records) {
                    when (rec.tagId) {
                        HWPTAG_PARA_HEADER -> paragraphs++
                        HWPTAG_PARA_TEXT -> {
                            val decoded = decodeParaTextUtf16Le(rec.payload).trim()
                            if (decoded.isNotEmpty()) textParts.add(decoded)
                        }
                        HWPTAG_CTRL_HEADER -> {
                            if (rec.payload.size >= 4) {
                                // HWP 5.0 stores 4-byte control IDs in reverse byte order (little-endian uint32).
                                val ctrlId = String(
                                    byteArrayOf(rec.payload[3], rec.payload[2], rec.payload[1], rec.payload[0]),
                                    StandardCharsets.US_ASCII,
                                )
                                when (ctrlId) {
                                    "tbl " -> tablesCount++
                                    "head", "foot" -> headerFooterControls++
                                }
                            }
                        }
                        HWPTAG_TABLE -> {
                            if (rec.payload.size >= 8) {
                                val tb = ByteBuffer.wrap(rec.payload).order(ByteOrder.LITTLE_ENDIAN)
                                val rowCnt = tb.getShort(4).toInt() and 0xFFFF
                                val colCnt = tb.getShort(6).toInt() and 0xFFFF
                                tablesGeom.add(HwpV5TableGeom(rowCnt = rowCnt, colCnt = colCnt))
                            }
                        }
                    }
                }
            }

            val fullText = CanonicalJson.normalizeNfc(textParts.joinToString("\n"))
            val amounts = KOREAN_AMOUNT_TOKEN_RX.findAll(fullText).mapNotNull { m ->
                runCatching { KoreanAmountParser.parseKoreanAmountMinor(m.value) }.getOrElse { null }
            }.toList()

            return HwpV5Inspection(
                docId = docId,
                header = header,
                sections = sectionEntries.size,
                paragraphs = paragraphs,
                tablesCount = maxOf(tablesCount, tablesGeom.size),
                headerFooterControls = headerFooterControls,
                tablesGeom = tablesGeom,
                binDataCrcs = binDataCrcs,
                extractedText = fullText,
                previewText = previewText,
                recordCount = recordCount,
                extractedAmountsKrw = amounts,
            )
        }
    }

    private fun writeRecord(out: ByteArrayOutputStream, tagId: Int, level: Int, payload: ByteArray) {
        val len = payload.size
        val headerSizeField = if (len < 0xFFF) len else 0xFFF
        val hdr = (tagId and 0x3FF) or ((level and 0x3FF) shl 10) or ((headerSizeField and 0xFFF) shl 20)
        val hdrBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(hdr).array()
        out.write(hdrBuf)
        if (len >= 0xFFF) {
            out.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(len).array())
        }
        out.write(payload)
    }

    private fun rawDeflate(plain: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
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

    /**
     * Deterministic builder producing a spec-compliant HWP 5.0 OLE2/CFB file for testing,
     * public-corpus sample bundling, and adversarial security probes (encrypted, DRM, bomb).
     */
    fun buildSyntheticHwpV5(
        outFile: File,
        paragraphs: List<String>,
        tableRows: Int = 2,
        tableCols: Int = 2,
        compressed: Boolean = true,
        encryptedFlag: Boolean = false,
        distributionFlag: Boolean = false,
        drmFlag: Boolean = false,
        rawSectionOverride: ByteArray? = null,
    ): File {
        outFile.parentFile?.mkdirs()
        val headerBytes = ByteArray(FILE_HEADER_SIZE)
        val sig = "$HWP_SIGNATURE_PREFIX\u0000".toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(sig, 0, headerBytes, 0, sig.size)
        val hb = ByteBuffer.wrap(headerBytes).order(ByteOrder.LITTLE_ENDIAN)
        hb.putInt(32, 0x05000300) // HWP 5.0.3.0
        var flags = 0
        if (compressed) flags = flags or FLAG_COMPRESSED
        if (encryptedFlag) flags = flags or FLAG_ENCRYPTED
        if (distributionFlag) flags = flags or FLAG_DISTRIBUTION
        if (drmFlag) flags = flags or FLAG_DRM
        hb.putInt(36, flags)

        val docInfoPlain = ByteArrayOutputStream().apply {
            // HWPTAG_DOCUMENT_PROPERTIES (16) minimal 26-byte record
            writeRecord(this, 16, 0, ByteArray(26))
        }.toByteArray()

        val secPlain = ByteArrayOutputStream().apply {
            if (tableRows > 0 && tableCols > 0) {
                // Reverse-order ASCII "tbl " -> ' ', 'l', 'b', 't'
                writeRecord(this, HWPTAG_CTRL_HEADER, 1, byteArrayOf(' '.code.toByte(), 'l'.code.toByte(), 'b'.code.toByte(), 't'.code.toByte()))
                val tblPayload = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
                    .putInt(0)
                    .putShort(tableRows.toShort())
                    .putShort(tableCols.toShort())
                    .array()
                writeRecord(this, HWPTAG_TABLE, 2, tblPayload)
            }
            for (p in paragraphs) {
                val nfc = CanonicalJson.normalizeNfc(p)
                writeRecord(this, HWPTAG_PARA_HEADER, 0, ByteArray(24))
                val utf16 = (nfc + "\r").toByteArray(StandardCharsets.UTF_16LE)
                writeRecord(this, HWPTAG_PARA_TEXT, 1, utf16)
            }
        }.toByteArray()

        val docInfoStream = if (compressed) rawDeflate(docInfoPlain) else docInfoPlain
        val sectionStream = rawSectionOverride ?: if (compressed) rawDeflate(secPlain) else secPlain
        val previewBytes = CanonicalJson.normalizeNfc(paragraphs.joinToString("\n")).toByteArray(StandardCharsets.UTF_16LE)

        POIFSFileSystem().use { fs ->
            fs.root.createDocument("FileHeader", ByteArrayInputStream(headerBytes))
            fs.root.createDocument("DocInfo", ByteArrayInputStream(docInfoStream))
            fs.root.createDocument("PrvText", ByteArrayInputStream(previewBytes))
            val bodyDir = fs.root.createDirectory("BodyText")
            bodyDir.createDocument("Section0", ByteArrayInputStream(sectionStream))
            FileOutputStream(outFile).use { fos -> fs.writeFilesystem(fos) }
        }
        return outFile
    }
}
