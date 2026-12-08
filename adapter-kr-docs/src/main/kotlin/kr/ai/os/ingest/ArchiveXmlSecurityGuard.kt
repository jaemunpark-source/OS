package kr.ai.os.ingest

import kr.ai.os.core.Layer0Error
import org.w3c.dom.Document
import org.w3c.dom.Node
import org.xml.sax.SAXParseException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.Charset
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.util.zip.Inflater
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilder
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.SAXParser
import javax.xml.parsers.SAXParserFactory
import javax.xml.stream.XMLInputFactory
import javax.xml.transform.OutputKeys
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult

/**
 * Tracks cumulative uncompressed byte and entry counts across a single archive parse so
 * multi-entry zip bombs cannot evade per-entry caps.
 */
class ArchiveBudget(val limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT) {
    private var entriesSeen: Int = 0
    private var totalBytesRead: Long = 0L

    fun recordEntry(entryName: String) {
        entriesSeen++
        if (entriesSeen > limits.maxEntries) {
            throw Layer0Error(
                "ERR_ARCHIVE_ENTRY_COUNT_EXCEEDED",
                "Archive exceeded maxEntries=${limits.maxEntries} at '$entryName'",
            )
        }
    }

    fun recordBytes(delta: Long, context: String) {
        if (delta < 0L) {
            throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "Negative byte delta at '$context'")
        }
        val next = totalBytesRead + delta
        if (next > limits.maxTotalUncompressedBytes || next < totalBytesRead) {
            throw Layer0Error(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                "Archive exceeded maxTotalUncompressedBytes=${limits.maxTotalUncompressedBytes} at '$context'",
            )
        }
        totalBytesRead = next
    }

    fun bytesRead(): Long = totalBytesRead
    fun entryCount(): Int = entriesSeen
}

/**
 * Shared hardened primitives for ZIP/OOXML/HWPX/XML/OLE2 security boundaries:
 * - Canonical path containment against Zip-Slip (`../`, backslashes, absolute roots, null bytes)
 * - Strict external `.rels` scheme allowlist (`https://`, `http://`, `mailto:` only; blocks UNC `//`, `\\`, `file:`, `smb:`, etc.)
 * - Strict XXE & DTD refusal across DOM, SAX, StAX, and XSLT Transformer factories (UTF-8/UTF-16/UTF-32/EBCDIC)
 * - Bounded streaming decompression & zlib inflation defending against zip bombs and heap OOM
 */
object ArchiveXmlSecurityGuard {
    private val SANDBOX_ROOT: Path = Path.of("/os-ingest-sandbox").toAbsolutePath().normalize()
    private val WINDOWS_DRIVE_RX = Regex("^[A-Za-z]:.*")
    private val DOCTYPE_OR_ENTITY_RX = Regex("""<!\s*(?:DOCTYPE|ENTITY)\b""", RegexOption.IGNORE_CASE)
    private val ALLOWED_EXTERNAL_SCHEMES = listOf("https://", "http://", "mailto:")
    private val INVISIBLE_TRIM_CHARS = setOf('\uFEFF', '\u200B', '\u200C', '\u200D', '\u2060', '\u000B', '\u000C')
    private val UTF_32BE: Charset = Charset.forName("UTF-32BE")
    private val UTF_32LE: Charset = Charset.forName("UTF-32LE")
    private val EBCDIC_IBM037: Charset? = if (Charset.isSupported("IBM037")) Charset.forName("IBM037") else null
    private const val STREAM_CHUNK_SIZE = 8192

    /**
     * Strict allowlist for OOXML `TargetMode="External"` relationship targets.
     * Strips leading/trailing ASCII control + Unicode invisible characters, then permits ONLY
     * `https://`, `http://`, or `mailto:`. Blocks forward-slash UNC (`//...`), backslash UNC
     * (`\\...`), Windows drive paths (`C:\...`), `file:`, `smb:`, `jar:`, `ftp:`, `dav:`,
     * `ldap:`, `ms-msdt:`, `mhtml:`, `javascript:`, `data:`, and all non-allowlisted schemes.
     */
    fun validateExternalRelationshipTarget(rawTarget: String): String {
        val cleaned = rawTarget.trim { it <= ' ' || it in INVISIBLE_TRIM_CHARS }
        if (cleaned.isEmpty()) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Empty external relationship target blocked")
        }
        if (cleaned.any { it == '\u0000' || it == '\r' || it == '\n' }) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Control character in external relationship target blocked")
        }
        val lower = cleaned.lowercase()
        if (ALLOWED_EXTERNAL_SCHEMES.none { lower.startsWith(it) }) {
            throw Layer0Error(
                "ERR_ZIP_SLIP_TRAVERSAL",
                "Non-allowlisted external relationship target blocked: '$cleaned'",
            )
        }
        return cleaned
    }

    /**
     * Validates a ZIP entry path using both lexical hygiene and canonical [Path] containment.
     */
    fun validateZipEntryPath(rawName: String): String {
        if (rawName.isEmpty()) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Empty ZIP entry path rejected")
        }
        if (rawName.indexOf('\u0000') >= 0) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Null byte in ZIP entry path rejected")
        }
        if (rawName.startsWith("/") || rawName.startsWith("\\") || WINDOWS_DRIVE_RX.matches(rawName)) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Absolute or drive-qualified ZIP entry rejected: '$rawName'")
        }
        val slashNormalized = rawName.replace('\\', '/')
        val segments = slashNormalized.split('/')
        for (seg in segments) {
            if (seg == "..") {
                throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Parent-directory traversal rejected in ZIP entry: '$rawName'")
            }
        }
        val trimmedDir = slashNormalized.trimEnd('/')
        if (trimmedDir.isEmpty()) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Root-only ZIP entry path rejected: '$rawName'")
        }
        val resolved = try {
            SANDBOX_ROOT.resolve(trimmedDir).normalize()
        } catch (ex: Exception) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Invalid ZIP entry path '$rawName': ${ex.message}")
        }
        if (!resolved.startsWith(SANDBOX_ROOT) || resolved == SANDBOX_ROOT) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Canonical containment violated by ZIP entry: '$rawName'")
        }
        return rawName
    }

    /**
     * Resolves [entryName] under [baseDir] with real filesystem canonical path containment verification.
     */
    fun resolveContainedEntry(baseDir: File, entryName: String): File {
        validateZipEntryPath(entryName)
        val canonicalBase = baseDir.canonicalFile
        val candidate = File(canonicalBase, entryName.replace('\\', '/')).canonicalFile
        val basePath = canonicalBase.toPath()
        val candidatePath = candidate.toPath()
        if (!candidatePath.startsWith(basePath) || candidatePath == basePath) {
            throw Layer0Error(
                "ERR_ZIP_SLIP_TRAVERSAL",
                "Filesystem canonical containment violated for entry '$entryName'",
            )
        }
        return candidate
    }

    /**
     * Resolves an OOXML relationship `Target` relative to [baseDirInsideArchive] (e.g., `xl/` or `xl/worksheets/`)
     * and proves canonical containment strictly inside the archive root.
     */
    fun resolveContainedArchiveRelativeTarget(baseDirInsideArchive: String, rawTarget: String): String {
        if (rawTarget.isBlank() || rawTarget.any { it == '\u0000' || it == '\r' || it == '\n' }) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Blank or control-char relationship target rejected")
        }
        val trimmed = rawTarget.trim { it <= ' ' || it in INVISIBLE_TRIM_CHARS }
        if (trimmed != rawTarget) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Leading/trailing whitespace or invisible char in internal target rejected: '$rawTarget'")
        }
        val normalizedTarget = rawTarget.replace('\\', '/')
        if (normalizedTarget.contains(':') || normalizedTarget.startsWith("//") || WINDOWS_DRIVE_RX.matches(normalizedTarget)) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "External, scheme, UNC, or drive-qualified internal target rejected: '$rawTarget'")
        }
        val basePath = if (normalizedTarget.startsWith("/")) {
            SANDBOX_ROOT
        } else {
            SANDBOX_ROOT.resolve(baseDirInsideArchive.trim('/')).normalize()
        }
        val resolved = try {
            basePath.resolve(normalizedTarget.trimStart('/')).normalize()
        } catch (ex: Exception) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Malformed relationship target '$rawTarget': ${ex.message}")
        }
        if (!resolved.startsWith(SANDBOX_ROOT) || resolved == SANDBOX_ROOT) {
            throw Layer0Error("ERR_ZIP_SLIP_TRAVERSAL", "Relationship target escapes archive root: '$rawTarget'")
        }
        return SANDBOX_ROOT.relativize(resolved).toString().replace('\\', '/')
    }

    fun readBoundedFileBytes(file: File, maxBytes: Long): ByteArray {
        val len = file.length()
        if (len > maxBytes) {
            throw Layer0Error(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                "File '${file.name}' size=$len exceeds cap=$maxBytes",
            )
        }
        file.inputStream().use { input ->
            return readBoundedStreamBytes(input, maxBytes, file.name)
        }
    }

    fun readBoundedStreamBytes(
        input: InputStream,
        maxBytes: Long,
        context: String,
        budget: ArchiveBudget? = null,
        compressedSizeHint: Long = -1L,
        limits: ArchiveSecurityLimits = budget?.limits ?: ArchiveSecurityLimits.DEFAULT,
    ): ByteArray {
        val baos = ByteArrayOutputStream()
        val buf = ByteArray(STREAM_CHUNK_SIZE)
        var readForEntry = 0L
        while (true) {
            val n = input.read(buf)
            if (n <= 0) break
            readForEntry += n.toLong()
            if (readForEntry > maxBytes) {
                throw Layer0Error(
                    "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                    "Entry '$context' exceeded maxEntryUncompressedBytes=$maxBytes",
                )
            }
            budget?.recordBytes(n.toLong(), context)
            if (compressedSizeHint > 0L && readForEntry >= limits.minBytesForRatioCheck) {
                if (readForEntry / compressedSizeHint > limits.maxCompressionRatio) {
                    throw Layer0Error(
                        "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                        "Compression ratio bomb blocked on '$context' (uncompressed=$readForEntry compressed=$compressedSizeHint)",
                    )
                }
            }
            baos.write(buf, 0, n)
        }
        return baos.toByteArray()
    }

    fun readBoundedZipEntryBytes(
        zf: ZipFile,
        entry: ZipEntry,
        budget: ArchiveBudget,
    ): ByteArray {
        validateZipEntryPath(entry.name)
        val limits = budget.limits
        if (entry.size > limits.maxEntryUncompressedBytes) {
            throw Layer0Error(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                "Declared entry size=${entry.size} exceeds maxEntryUncompressedBytes=${limits.maxEntryUncompressedBytes} for '${entry.name}'",
            )
        }
        zf.getInputStream(entry).use { input ->
            return readBoundedStreamBytes(
                input = input,
                maxBytes = limits.maxEntryUncompressedBytes,
                context = entry.name,
                budget = budget,
                compressedSizeHint = entry.compressedSize,
                limits = limits,
            )
        }
    }

    fun copyBoundedZipEntry(
        zf: ZipFile,
        entry: ZipEntry,
        out: OutputStream,
        budget: ArchiveBudget,
    ): Long {
        validateZipEntryPath(entry.name)
        val limits = budget.limits
        if (entry.size > limits.maxEntryUncompressedBytes) {
            throw Layer0Error(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                "Declared entry size=${entry.size} exceeds cap for '${entry.name}'",
            )
        }
        var copied = 0L
        val buf = ByteArray(STREAM_CHUNK_SIZE)
        zf.getInputStream(entry).use { input ->
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                copied += n.toLong()
                if (copied > limits.maxEntryUncompressedBytes) {
                    throw Layer0Error(
                        "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                        "Streaming copy exceeded maxEntryUncompressedBytes=${limits.maxEntryUncompressedBytes} for '${entry.name}'",
                    )
                }
                budget.recordBytes(n.toLong(), entry.name)
                if (entry.compressedSize > 0L && copied >= limits.minBytesForRatioCheck) {
                    if (copied / entry.compressedSize > limits.maxCompressionRatio) {
                        throw Layer0Error(
                            "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                            "Compression ratio bomb blocked while copying '${entry.name}'",
                        )
                    }
                }
                out.write(buf, 0, n)
            }
        }
        return copied
    }

    /**
     * Bounded raw or standard zlib inflater defending against HWP/archive stream decompression bombs.
     */
    fun inflateBounded(
        compressed: ByteArray,
        nowrap: Boolean,
        context: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
        budget: ArchiveBudget? = null,
    ): ByteArray {
        val inflater = Inflater(nowrap)
        try {
            inflater.setInput(compressed)
            val baos = ByteArrayOutputStream()
            val buf = ByteArray(STREAM_CHUNK_SIZE)
            var total = 0L
            val compressedLen = maxOf(1L, compressed.size.toLong())
            while (!inflater.finished()) {
                val n = inflater.inflate(buf)
                if (n == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) break
                } else {
                    total += n.toLong()
                    if (total > limits.maxEntryUncompressedBytes) {
                        throw Layer0Error(
                            "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                            "Inflated stream '$context' exceeded maxEntryUncompressedBytes=${limits.maxEntryUncompressedBytes}",
                        )
                    }
                    budget?.recordBytes(n.toLong(), context)
                    if (total >= limits.minBytesForRatioCheck && total / compressedLen > limits.maxCompressionRatio) {
                        throw Layer0Error(
                            "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                            "Inflated stream '$context' exceeded maxCompressionRatio=${limits.maxCompressionRatio}",
                        )
                    }
                    baos.write(buf, 0, n)
                }
            }
            return baos.toByteArray()
        } catch (ex: Layer0Error) {
            throw ex
        } catch (ex: Exception) {
            throw Layer0Error("ERR_ARCHIVE_DECOMPRESS_FAILED", "Failed to decompress '$context': ${ex.message}")
        } finally {
            inflater.end()
        }
    }

    /**
     * Pre-flight archive firewall invoked before handing any ZIP/OOXML/HWPX container to
     * downstream libraries (`hwpxlib`, Apache POI XSSF) so Zip-Slip, zip bombs, and XXE XML
     * entries fail closed before third-party readers ever touch the bytes.
     */
    fun validateZipArchive(file: File, limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT): ArchiveBudget {
        if (file.length() > limits.maxTotalUncompressedBytes) {
            throw Layer0Error(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                "Compressed archive '${file.name}' size=${file.length()} exceeds cap=${limits.maxTotalUncompressedBytes}",
            )
        }
        val budget = ArchiveBudget(limits)
        val seenNames = HashSet<String>()
        ZipFile(file).use { zf ->
            val entries = zf.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                budget.recordEntry(entry.name)
                validateZipEntryPath(entry.name)
                if (!seenNames.add(entry.name)) {
                    throw Layer0Error("ERR_ARCHIVE_DUPLICATE_ENTRY", "Duplicate ZIP entry rejected: '${entry.name}'")
                }
                if (entry.isDirectory) continue
                val bytes = readBoundedZipEntryBytes(zf, entry, budget)
                val lower = entry.name.lowercase()
                if (lower.endsWith(".xml") || lower.endsWith(".rels") || lower.endsWith(".hpf") ||
                    lower.endsWith(".rdf") || lower.endsWith(".vml") || lower.endsWith(".svg") ||
                    looksLikeXmlPayload(bytes)
                ) {
                    assertNoXmlDoctypeOrEntity(bytes, entry.name)
                }
            }
        }
        return budget
    }

    /**
     * Reads all entries from a [ZipInputStream] (e.g., in-memory fuzzed archives) with full
     * Zip-Slip, entry-count, duplicate-entry, and decompression-bomb enforcement.
     */
    fun readBoundedZipStream(
        zipBytes: ByteArray,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): LinkedHashMap<String, ByteArray> {
        if (zipBytes.size.toLong() > limits.maxTotalUncompressedBytes) {
            throw Layer0Error("ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED", "ZIP input size=${zipBytes.size} exceeds cap")
        }
        val budget = ArchiveBudget(limits)
        val out = linkedMapOf<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(zipBytes)).use { zin ->
            var entry = zin.nextEntry
            while (entry != null) {
                budget.recordEntry(entry.name)
                validateZipEntryPath(entry.name)
                if (out.containsKey(entry.name)) {
                    throw Layer0Error("ERR_ARCHIVE_DUPLICATE_ENTRY", "Duplicate ZIP entry rejected: '${entry.name}'")
                }
                if (!entry.isDirectory) {
                    val data = readBoundedStreamBytes(
                        input = zin,
                        maxBytes = limits.maxEntryUncompressedBytes,
                        context = entry.name,
                        budget = budget,
                        compressedSizeHint = entry.compressedSize,
                        limits = limits,
                    )
                    out[entry.name] = data
                }
                zin.closeEntry()
                entry = zin.nextEntry
            }
        }
        return out
    }

    fun newHardenedDocumentBuilder(): DocumentBuilder {
        val dbf = DocumentBuilderFactory.newInstance()
        dbf.isNamespaceAware = true
        dbf.isXIncludeAware = false
        dbf.isExpandEntityReferences = false
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false)
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
        val builder = dbf.newDocumentBuilder()
        builder.setErrorHandler(
            object : org.xml.sax.ErrorHandler {
                override fun warning(exception: SAXParseException) = Unit
                override fun error(exception: SAXParseException) {
                    throw exception
                }
                override fun fatalError(exception: SAXParseException) {
                    throw exception
                }
            },
        )
        return builder
    }

    fun newHardenedSaxParser(): SAXParser {
        val spf = SAXParserFactory.newInstance()
        spf.isNamespaceAware = true
        spf.isXIncludeAware = false
        spf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        spf.setFeature("http://xml.org/sax/features/external-general-entities", false)
        spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        spf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
        val parser = spf.newSAXParser()
        parser.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "")
        parser.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
        return parser
    }

    fun newHardenedXmlInputFactory(): XMLInputFactory {
        val xif = XMLInputFactory.newInstance()
        xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)
        xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false)
        xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "")
        xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
        return xif
    }

    fun newHardenedTransformerFactory(): TransformerFactory {
        val tf = TransformerFactory.newInstance()
        tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "")
        return tf
    }

    private fun isAsciiWs(b: Int): Boolean = b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D
    private fun isEbcdicWs(b: Int): Boolean = b == 0x40 || b == 0x05 || b == 0x15 || b == 0x25 || b == 0x0D

    internal fun detectXmlCharset(bytes: ByteArray): Charset {
        // 1. Check 4-byte BOMs BEFORE 2-byte UTF-16 BOMs so UTF-32LE (FF FE 00 00) is never misclassified.
        if (bytes.size >= 4) {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            val b2 = bytes[2].toInt() and 0xFF
            val b3 = bytes[3].toInt() and 0xFF
            if (b0 == 0x00 && b1 == 0x00 && b2 == 0xFE && b3 == 0xFF) return UTF_32BE
            if (b0 == 0xFF && b1 == 0xFE && b2 == 0x00 && b3 == 0x00) return UTF_32LE
        }
        if (bytes.size >= 3 &&
            (bytes[0].toInt() and 0xFF) == 0xEF &&
            (bytes[1].toInt() and 0xFF) == 0xBB &&
            (bytes[2].toInt() and 0xFF) == 0xBF
        ) {
            return StandardCharsets.UTF_8
        }
        if (bytes.size >= 2) {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            if (b0 == 0xFE && b1 == 0xFF) return StandardCharsets.UTF_16BE
            if (b0 == 0xFF && b1 == 0xFE) return StandardCharsets.UTF_16LE
        }

        // 2. BOM-less heuristics allowing arbitrary leading XML Misc whitespace before `<`
        // UTF-32BE: (00 00 00 ws)* 00 00 00 3C
        run {
            var i = 0
            while (i + 4 <= bytes.size &&
                bytes[i] == 0.toByte() && bytes[i + 1] == 0.toByte() && bytes[i + 2] == 0.toByte() &&
                isAsciiWs(bytes[i + 3].toInt() and 0xFF)
            ) {
                i += 4
            }
            if (i + 4 <= bytes.size &&
                bytes[i] == 0.toByte() && bytes[i + 1] == 0.toByte() && bytes[i + 2] == 0.toByte() &&
                (bytes[i + 3].toInt() and 0xFF) == 0x3C
            ) {
                return UTF_32BE
            }
        }
        // UTF-32LE: (ws 00 00 00)* 3C 00 00 00
        run {
            var i = 0
            while (i + 4 <= bytes.size &&
                isAsciiWs(bytes[i].toInt() and 0xFF) &&
                bytes[i + 1] == 0.toByte() && bytes[i + 2] == 0.toByte() && bytes[i + 3] == 0.toByte()
            ) {
                i += 4
            }
            if (i + 4 <= bytes.size &&
                (bytes[i].toInt() and 0xFF) == 0x3C &&
                bytes[i + 1] == 0.toByte() && bytes[i + 2] == 0.toByte() && bytes[i + 3] == 0.toByte()
            ) {
                return UTF_32LE
            }
        }
        // UTF-16BE: (00 ws)* 00 3C
        run {
            var i = 0
            while (i + 2 <= bytes.size && bytes[i] == 0.toByte() && isAsciiWs(bytes[i + 1].toInt() and 0xFF)) {
                i += 2
            }
            if (i + 2 <= bytes.size && bytes[i] == 0.toByte() && (bytes[i + 1].toInt() and 0xFF) == 0x3C) {
                return StandardCharsets.UTF_16BE
            }
        }
        // UTF-16LE: (ws 00)* 3C 00
        run {
            var i = 0
            while (i + 2 <= bytes.size && isAsciiWs(bytes[i].toInt() and 0xFF) && bytes[i + 1] == 0.toByte()) {
                i += 2
            }
            if (i + 2 <= bytes.size && (bytes[i].toInt() and 0xFF) == 0x3C && bytes[i + 1] == 0.toByte()) {
                return StandardCharsets.UTF_16LE
            }
        }
        // EBCDIC IBM037: (ws)* (4C 6F A7 94 | 4C 5A)
        if (EBCDIC_IBM037 != null) {
            var i = 0
            while (i < bytes.size && isEbcdicWs(bytes[i].toInt() and 0xFF)) i++
            if (i + 2 <= bytes.size && (bytes[i].toInt() and 0xFF) == 0x4C) {
                val b1 = bytes[i + 1].toInt() and 0xFF
                if (b1 == 0x5A) return EBCDIC_IBM037
                if (i + 4 <= bytes.size && b1 == 0x6F &&
                    (bytes[i + 2].toInt() and 0xFF) == 0xA7 &&
                    (bytes[i + 3].toInt() and 0xFF) == 0x94
                ) {
                    return EBCDIC_IBM037
                }
            }
        }
        return StandardCharsets.UTF_8
    }

    /**
     * Scans past arbitrary leading whitespace/BOM across the ENTIRE bounded entry (no 256-byte cap)
     * in the detected XML charset to detect XML payloads even when renamed to `.dat`/`.bin` and padded
     * with hundreds of leading spaces before `<!DOCTYPE` or `<root>`.
     */
    internal fun looksLikeXmlPayload(bytes: ByteArray): Boolean {
        if (bytes.isEmpty()) return false
        val cs = detectXmlCharset(bytes)
        when (cs) {
            UTF_32BE -> {
                var i = if (bytes.size >= 4 && bytes[0] == 0.toByte() && bytes[1] == 0.toByte() &&
                    (bytes[2].toInt() and 0xFF) == 0xFE && (bytes[3].toInt() and 0xFF) == 0xFF
                ) 4 else 0
                while (i + 4 <= bytes.size && bytes[i] == 0.toByte() && bytes[i + 1] == 0.toByte() &&
                    bytes[i + 2] == 0.toByte() && isAsciiWs(bytes[i + 3].toInt() and 0xFF)
                ) i += 4
                return i + 4 <= bytes.size && bytes[i] == 0.toByte() && bytes[i + 1] == 0.toByte() &&
                    bytes[i + 2] == 0.toByte() && (bytes[i + 3].toInt() and 0xFF) == 0x3C
            }
            UTF_32LE -> {
                var i = if (bytes.size >= 4 && (bytes[0].toInt() and 0xFF) == 0xFF &&
                    (bytes[1].toInt() and 0xFF) == 0xFE && bytes[2] == 0.toByte() && bytes[3] == 0.toByte()
                ) 4 else 0
                while (i + 4 <= bytes.size && isAsciiWs(bytes[i].toInt() and 0xFF) &&
                    bytes[i + 1] == 0.toByte() && bytes[i + 2] == 0.toByte() && bytes[i + 3] == 0.toByte()
                ) i += 4
                return i + 4 <= bytes.size && (bytes[i].toInt() and 0xFF) == 0x3C &&
                    bytes[i + 1] == 0.toByte() && bytes[i + 2] == 0.toByte() && bytes[i + 3] == 0.toByte()
            }
            StandardCharsets.UTF_16BE -> {
                var i = if (bytes.size >= 2 && (bytes[0].toInt() and 0xFF) == 0xFE && (bytes[1].toInt() and 0xFF) == 0xFF) 2 else 0
                while (i + 2 <= bytes.size && bytes[i] == 0.toByte() && isAsciiWs(bytes[i + 1].toInt() and 0xFF)) i += 2
                return i + 2 <= bytes.size && bytes[i] == 0.toByte() && (bytes[i + 1].toInt() and 0xFF) == 0x3C
            }
            StandardCharsets.UTF_16LE -> {
                var i = if (bytes.size >= 2 && (bytes[0].toInt() and 0xFF) == 0xFF && (bytes[1].toInt() and 0xFF) == 0xFE) 2 else 0
                while (i + 2 <= bytes.size && isAsciiWs(bytes[i].toInt() and 0xFF) && bytes[i + 1] == 0.toByte()) i += 2
                return i + 2 <= bytes.size && (bytes[i].toInt() and 0xFF) == 0x3C && bytes[i + 1] == 0.toByte()
            }
            EBCDIC_IBM037 -> {
                var i = 0
                while (i < bytes.size && isEbcdicWs(bytes[i].toInt() and 0xFF)) i++
                return i < bytes.size && (bytes[i].toInt() and 0xFF) == 0x4C
            }
            else -> {
                var i = if (bytes.size >= 3 && (bytes[0].toInt() and 0xFF) == 0xEF &&
                    (bytes[1].toInt() and 0xFF) == 0xBB && (bytes[2].toInt() and 0xFF) == 0xBF
                ) 3 else 0
                while (i < bytes.size && isAsciiWs(bytes[i].toInt() and 0xFF)) i++
                return i < bytes.size && (bytes[i].toInt() and 0xFF) == 0x3C
            }
        }
    }

    /**
     * Scans the ENTIRE bounded XML payload (not just a 64 KiB prefix) in its detected encoding
     * (UTF-8 / UTF-16LE / UTF-16BE / UTF-32LE / UTF-32BE / EBCDIC IBM037) to defeat comment-padded
     * and exotic-charset XXE smuggling.
     */
    fun assertNoXmlDoctypeOrEntity(bytes: ByteArray, entryName: String) {
        val detectedCharset = detectXmlCharset(bytes)
        val fullDecoded = String(bytes, detectedCharset)
        if (DOCTYPE_OR_ENTITY_RX.containsMatchIn(fullDecoded)) {
            throw Layer0Error(
                "ERR_XXE_BLOCKED",
                "DOCTYPE/ENTITY declaration forbidden in XML entry '$entryName'",
            )
        }
        if (detectedCharset != StandardCharsets.UTF_8) {
            val utf8Fallback = String(bytes, StandardCharsets.UTF_8)
            if (DOCTYPE_OR_ENTITY_RX.containsMatchIn(utf8Fallback)) {
                throw Layer0Error(
                    "ERR_XXE_BLOCKED",
                    "DOCTYPE/ENTITY declaration forbidden in XML entry '$entryName'",
                )
            }
        }
    }

    fun parseXmlStrict(
        bytes: ByteArray,
        entryName: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): Document {
        if (bytes.size.toLong() > limits.maxEntryUncompressedBytes) {
            throw Layer0Error(
                "ERR_ARCHIVE_BOMB_LIMIT_EXCEEDED",
                "XML entry '$entryName' size=${bytes.size} exceeds cap=${limits.maxEntryUncompressedBytes}",
            )
        }
        assertNoXmlDoctypeOrEntity(bytes, entryName)
        val doc = try {
            newHardenedDocumentBuilder().parse(ByteArrayInputStream(bytes))
        } catch (ex: SAXParseException) {
            val msg = ex.message.orEmpty()
            if (msg.contains("DOCTYPE", ignoreCase = true) || msg.contains("entity", ignoreCase = true)) {
                throw Layer0Error("ERR_XXE_BLOCKED", "XXE/DTD blocked in '$entryName': $msg")
            }
            throw ex
        }
        enforceMaxDomDepth(doc.documentElement, limits.maxXmlDepth, entryName)
        return doc
    }

    private fun enforceMaxDomDepth(root: Node?, maxDepth: Int, entryName: String) {
        if (root == null) return
        val stack = ArrayDeque<Pair<Node, Int>>()
        stack.addLast(root to 1)
        while (stack.isNotEmpty()) {
            val (node, depth) = stack.removeLast()
            if (depth > maxDepth) {
                throw Layer0Error(
                    "ERR_XML_DEPTH_EXCEEDED",
                    "XML nesting depth=$depth exceeded maxXmlDepth=$maxDepth in '$entryName'",
                )
            }
            var child = node.firstChild
            while (child != null) {
                if (child.nodeType == Node.ELEMENT_NODE) {
                    stack.addLast(child to (depth + 1))
                }
                child = child.nextSibling
            }
        }
    }

    fun serializeXmlHardened(doc: Document): ByteArray {
        val tf = newHardenedTransformerFactory()
        val transformer = tf.newTransformer()
        transformer.setOutputProperty(OutputKeys.ENCODING, "UTF-8")
        transformer.setOutputProperty(OutputKeys.STANDALONE, "yes")
        transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "no")
        val baos = ByteArrayOutputStream()
        transformer.transform(DOMSource(doc), StreamResult(baos))
        return baos.toByteArray()
    }
}
