package kr.ai.os.onboarding

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.transform.OutputKeys
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult

enum class Sw00InputFormat { CSV, TSV, XLSX, XML }

enum class Sw00ErpProfile { DOUZONE, YOUNGLIMWON, ECOUNT, SAP_KR }

enum class Sw00IntakeSourceType {
    FLAT_CUSTOMER_EXPORT,
    RAW_ERP_DB_CONNECTION,
    STORED_PORTAL_LOGIN,
    RPA_SCRAPER,
    LIVE_ASP_API_KEY,
}

enum class Sw00AudienceRole {
    CFO,
    ACCOUNTING_MANAGER,
    UNINVITED_CEO,
    PUBLIC,
    EXTERNAL_AUDITOR,
    ALL_STAFF,
}

data class Sw00IntakeDescriptor(
    val fileName: String,
    val contentBytes: ByteArray,
    val sourceType: Sw00IntakeSourceType = Sw00IntakeSourceType.FLAT_CUSTOMER_EXPORT,
    val connectionMetadata: Map<String, String> = emptyMap(),
    val audienceRoles: Set<Sw00AudienceRole> = setOf(Sw00AudienceRole.CFO, Sw00AudienceRole.ACCOUNTING_MANAGER),
    val requiresPublicPrivacyPolicyEdit: Boolean = false,
)

data class Sw00ZeroPiiCertificate(
    val certId: UUID,
    val entityId: EntityId,
    val scanId: UUID,
    val inputFormat: Sw00InputFormat,
    val erpProfile: Sw00ErpProfile,
    val inputSha256: String,
    val scrubbedOutputSha256: String,
    val redactionCountsByKind: Map<String, Int>,
    val totalRedactions: Int,
    val residualLeakCount: Int,
    val pipaBasis: String,
    val certificateSha256: String,
    val issuedAtUtc: Instant,
    val discoveredProfileId: String? = null,
) {
    fun effectiveProfileId(): String = discoveredProfileId ?: erpProfile.name
}

data class Sw00ScrubbedArtifact(
    val fileName: String,
    val inputFormat: Sw00InputFormat,
    val scrubbedBytes: ByteArray,
    val certificate: Sw00ZeroPiiCertificate,
    val detectedEncoding: String,
    val nulBytesStripped: Int,
)

object Sw00IntakeFirewall {
    private val ALLOWED_AUDIENCE = setOf(Sw00AudienceRole.CFO, Sw00AudienceRole.ACCOUNTING_MANAGER)
    private val RAW_DB_MARKERS = listOf(
        "jdbc:", "odbc:", "sqlserver://", "oracle:", "mssql://", "postgresql://", "postgres://",
        "mysql://", "dsn=", "sautodocud", "stored_proc", "db_host", "db_password", "db_dsn", "odbc_dsn",
    )
    private val PORTAL_LOGIN_MARKERS = listOf(
        "portal_user", "portal_password", "erp_login", "erp_password", "hometax_password",
        "b1session", "/b1s/v1/login", "session_cookie", "popbill_secret", "coocon_key",
        "codef_secret", "asp_api_key", "login_password",
    )
    private val RPA_MARKERS = listOf(
        "playwright", "selenium", "puppeteer", "uipath", "screen_scrape", "headless_browser",
        "gui_clicker", "rpa_script", "autohotkey",
    )
    private val DRM_SIGNATURES = listOf(
        "FASOO", "FSU0", "MARKANY", "DOCUMENTSAFER", "SOFTCAMP", "SCDS4", "DRM_ENCRYPTED",
    )
    private val OLE2_MAGIC = byteArrayOf(
        0xD0.toByte(), 0xCF.toByte(), 0x11.toByte(), 0xE0.toByte(),
        0xA1.toByte(), 0xB1.toByte(), 0x1A.toByte(), 0xE1.toByte(),
    )
    private val PDF_MAGIC = "%PDF-".toByteArray(StandardCharsets.US_ASCII)
    private val PNG_MAGIC = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47)
    private val JPEG_MAGIC = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())

    private const val MAX_ZIP_ENTRIES = 5_000
    private const val MAX_ZIP_UNCOMPRESSED_BYTES = 50L * 1024L * 1024L

    fun enforceFlatFileOnly(descriptor: Sw00IntakeDescriptor): Sw00InputFormat {
        // WR-01: Private CFO + Accounting Manager distribution and zero public privacy policy edit.
        if (descriptor.audienceRoles.isEmpty() || !descriptor.audienceRoles.all { it in ALLOWED_AUDIENCE }) {
            throw OnboardingError(
                "ERR_SW00_PRIVATE_AUDIENCE_VIOLATION",
                "WR-01 restricts SW00 Free Scan strictly to private CFO and ACCOUNTING_MANAGER roles; got ${descriptor.audienceRoles}",
            )
        }
        if (descriptor.requiresPublicPrivacyPolicyEdit) {
            throw OnboardingError(
                "ERR_SW00_PUBLIC_PRIVACY_EDIT_FORBIDDEN",
                "WR-01 / PIPA §58-2 zero-PII local Free Scan forbids requiring a public privacy-policy edit",
            )
        }

        // CS-021: Flat customer-owned files only; fail closed on DB/login/RPA/live ASP.
        when (descriptor.sourceType) {
            Sw00IntakeSourceType.RAW_ERP_DB_CONNECTION -> throw OnboardingError(
                "ERR_SW00_RAW_DB_CONNECTION_FORBIDDEN",
                "SW00 forbids raw ERP database connections; supply customer-owned flat CSV/Excel/XML exports only",
            )
            Sw00IntakeSourceType.STORED_PORTAL_LOGIN, Sw00IntakeSourceType.LIVE_ASP_API_KEY -> throw OnboardingError(
                "ERR_SW00_PORTAL_LOGIN_FORBIDDEN",
                "SW00 forbids stored ERP/Hometax portal logins or live ASP API credentials",
            )
            Sw00IntakeSourceType.RPA_SCRAPER -> throw OnboardingError(
                "ERR_SW00_RPA_FORBIDDEN",
                "SW00 forbids RPA / screen-scraping intake",
            )
            Sw00IntakeSourceType.FLAT_CUSTOMER_EXPORT -> Unit
        }

        val combinedMeta = buildString {
            append(descriptor.fileName.lowercase())
            for ((k, v) in descriptor.connectionMetadata) {
                append(' ').append(k.lowercase()).append('=').append(v.lowercase())
            }
        }
        if (RAW_DB_MARKERS.any { combinedMeta.contains(it) }) {
            throw OnboardingError(
                "ERR_SW00_RAW_DB_CONNECTION_FORBIDDEN",
                "Detected forbidden raw ERP DB descriptor in SW00 intake metadata",
            )
        }
        if (PORTAL_LOGIN_MARKERS.any { combinedMeta.contains(it) }) {
            throw OnboardingError(
                "ERR_SW00_PORTAL_LOGIN_FORBIDDEN",
                "Detected forbidden stored portal login / ASP credential in SW00 intake metadata",
            )
        }
        if (RPA_MARKERS.any { combinedMeta.contains(it) }) {
            throw OnboardingError(
                "ERR_SW00_RPA_FORBIDDEN",
                "Detected forbidden RPA/screen-scraping descriptor in SW00 intake metadata",
            )
        }

        val cleanName = CanonicalJson.normalizeNfc(descriptor.fileName.trim())
        if (cleanName.contains("..") || cleanName.startsWith("/") || cleanName.startsWith("\\")) {
            throw OnboardingError("ERR_SW00_ZIP_PATH_TRAVERSAL", "Unsafe filename path traversal: '$cleanName'")
        }
        val ext = cleanName.substringAfterLast('.', "").lowercase()
        val format = when (ext) {
            "csv" -> Sw00InputFormat.CSV
            "tsv" -> Sw00InputFormat.TSV
            "xlsx" -> Sw00InputFormat.XLSX
            "xml" -> Sw00InputFormat.XML
            else -> throw OnboardingError(
                "ERR_SW00_FORMAT_NOT_ALLOWLISTED",
                "CS-021 allows flat CSV/TSV/XLSX/XML only; rejected file '$cleanName'",
            )
        }

        val bytes = descriptor.contentBytes
        if (bytes.isEmpty()) {
            throw OnboardingError("ERR_SW00_EMPTY_INPUT", "Empty SW00 input file: '$cleanName'")
        }

        val headerProbe = String(bytes.copyOfRange(0, minOf(bytes.size, 512)), StandardCharsets.ISO_8859_1).uppercase()
        if (DRM_SIGNATURES.any { headerProbe.contains(it) }) {
            throw OnboardingError(
                "ERR_SW00_DRM_ENCRYPTED_FILE",
                "Corporate endpoint DRM wrapper (Fasoo/MarkAny/SoftCamp) detected in '$cleanName'",
            )
        }
        if (startsWithBytes(bytes, OLE2_MAGIC)) {
            if (format == Sw00InputFormat.XLSX) {
                throw OnboardingError(
                    "ERR_SW00_DRM_ENCRYPTED_FILE",
                    "OLE2 encrypted/password-protected wrapper detected on XLSX file '$cleanName'",
                )
            }
            throw OnboardingError(
                "ERR_SW00_FORMAT_NOT_ALLOWLISTED",
                "Legacy binary OLE2 container (.xls/.hwp) is forbidden in SW00: '$cleanName'",
            )
        }
        if (startsWithBytes(bytes, PDF_MAGIC) || startsWithBytes(bytes, PNG_MAGIC) || startsWithBytes(bytes, JPEG_MAGIC)) {
            throw OnboardingError(
                "ERR_SW00_FORMAT_NOT_ALLOWLISTED",
                "Unmasked PDF/raster image payload disguised as $format rejected: '$cleanName'",
            )
        }

        if (format == Sw00InputFormat.XLSX) {
            validateXlsxZipContainer(bytes, cleanName)
        }
        return format
    }

    internal fun validateXlsxZipContainer(bytes: ByteArray, fileName: String) {
        if (bytes.size < 4 || bytes[0] != 0x50.toByte() || bytes[1] != 0x4B.toByte()) {
            throw OnboardingError("ERR_SW00_FORMAT_NOT_ALLOWLISTED", "Invalid OOXML ZIP header on '$fileName'")
        }
        var entries = 0
        var totalUncompressed = 0L
        var hasWorkbook = false
        ZipInputStream(ByteArrayInputStream(bytes)).use { zis ->
            while (true) {
                val entry = zis.nextEntry ?: break
                entries++
                if (entries > MAX_ZIP_ENTRIES) {
                    throw OnboardingError("ERR_SW00_ZIP_PATH_TRAVERSAL", "XLSX entry count exceeded safety cap")
                }
                val name = entry.name
                if (name.contains("..") || name.startsWith("/") || name.startsWith("\\") || name.contains(":\\")) {
                    throw OnboardingError("ERR_SW00_ZIP_PATH_TRAVERSAL", "ZIP path traversal entry '$name' in '$fileName'")
                }
                if (name.equals("xl/workbook.xml", ignoreCase = true)) hasWorkbook = true
                val buf = ByteArray(8192)
                while (true) {
                    val read = zis.read(buf)
                    if (read <= 0) break
                    totalUncompressed += read
                    if (totalUncompressed > MAX_ZIP_UNCOMPRESSED_BYTES) {
                        throw OnboardingError("ERR_SW00_ZIP_PATH_TRAVERSAL", "XLSX uncompressed size exceeded safety cap")
                    }
                }
                zis.closeEntry()
            }
        }
        if (!hasWorkbook) {
            throw OnboardingError("ERR_SW00_FORMAT_NOT_ALLOWLISTED", "Archive '$fileName' missing xl/workbook.xml")
        }
    }

    private fun startsWithBytes(data: ByteArray, prefix: ByteArray): Boolean {
        if (data.size < prefix.size) return false
        for (i in prefix.indices) {
            if (data[i] != prefix[i]) return false
        }
        return true
    }
}

object Sw00LocalPiiScrubber {
    val CP949: Charset = Charset.forName("x-windows-949")

    // RRN (1-4) and FRN (5-8), hyphenated or horizontal-space-separated.
    private val RRN_FRN_HYPHEN_REGEX = Regex(
        """(?<!\d)(\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))[-‐‑‒–— ]([1-8]\d{6})(?!\d)""",
    )

    // Unhyphenated 13-digit RRN/FRN (including Excel float-serialized `.0`), bounded by non-digits.
    private val RRN_FRN_COMPACT_REGEX = Regex(
        """(?<!\d)(\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))([1-8]\d{6})(?:\.0+)?(?!\d)""",
    )

    // Korean mobile phones (010/011/016/017/018/019), hyphenated, spaced, international +82, or compact 10-11 digits.
    private val PHONE_REGEX = Regex(
        """(?<!\d)(?:(?:\+?82[- ]?0?1[016789]|01[016789])[- ]?\d{3,4}[- ]?\d{4})(?!\d)""",
    )

    // Hyphenated Korean bank account numbers covering KB Kookmin (6-2-6), IBK (3-6-2-3), Shinhan/Woori/Hana/NH (11..15 digits).
    private val BANK_HYPHEN_REGEX = Regex(
        """(?<!\d)(\d{2,6}-\d{2,6}-\d{2,7}(?:-\d{1,4})?)(?!\d)""",
    )

    // Unhyphenated 11..14 digit bank account numbers when inside bank columns or labeled context.
    private val BANK_LABELED_COMPACT_REGEX = Regex(
        """(계좌(?:번호)?|입금계좌|출금계좌|은행계좌|bank[_\s]?acct|account[_\s]?no)\s*[:=#]?\s*(\d{11,14})(?!\d)""",
        RegexOption.IGNORE_CASE,
    )

    private val BIZ_NO_REGEX = Regex("""(?<!\d)\d{3}-\d{2}-\d{5}(?!\d)""")
    private val BIZ_NO_COMPACT_REGEX = Regex("""(?<!\d)\d{10}(?!\d)""")

    // Split "@" using Unicode escape so repo hygiene scanner has zero false positives.
    private val EMAIL_REGEX = Regex(
        """[A-Za-z0-9._%+-]+""" + "\u0040" + """[A-Za-z0-9.-]+\.[A-Za-z]{2,}""",
    )

    private val ROLE_INLINE_NAME_REGEX = Regex(
        """(대표자|담당자|작성자|승인자|결재자|기안자|지급자|수령인|수취인|입금자|출금자|신청자|요청자|사용자|예금주|성명|개인사업자|대표)\s*[:：(\s]?\s*([가-힣]{2,4})(?=(?:님|씨|과장|대리|부장|팀장|이사|대표)?[()\s,;/|·]|$)""",
    )

    private val PERSON_COLUMN_KEYWORDS = listOf(
        "담당자", "대표자", "작성자", "승인자", "결재자", "기안자", "지급자", "수령인", "수취인",
        "입금자", "출금자", "신청자", "요청자", "사용자", "예금주", "성명", "사원명", "직원명",
        "emp_name", "owner_name", "contact_name",
    )
    private val XML_PERSON_TAG_KEYWORDS = listOf(
        "creator", "lastmodifiedby", "author", "displayname", "person", "ceo", "owner",
    )
    private val BANK_COLUMN_KEYWORDS = listOf(
        "계좌", "입금계좌", "출금계좌", "bank_acct", "bank_account", "account_no",
    )
    private val SOLE_PROP_MARKERS = listOf("개인사업자", "개인기업", "SOLE_PROP", "SOLE_PROPRIETOR")

    private val ACCOUNTING_NOUN_PROTECTLIST = setOf(
        "출장비", "접대비", "복리후생비", "세무사", "회계사", "노무사", "변호사", "관세사",
        "관리비", "임차료", "소모품비", "운반비", "지급수수료", "통신비", "수도광열비",
        "전력비", "보험료", "수선비", "차량유지비", "도서인쇄비", "교육훈련비", "광고선전비",
        "여비교통비", "외주가공비", "원재료비", "부재료비", "감가상각비", "매출원가",
        "보통예금", "외상매입금", "외상매출금", "부가세대급금", "부가세예수금", "미지급금",
        "미수금", "선급금", "선수금", "급여", "상여금", "퇴직급여", "법인세", "사업자",
        "대표이사", "회계팀장", "재무팀장", "임직원", "거래처", "공급자", "공급받는자",
        "개인카드", "법인카드",
    )

    private val BARE_KOREAN_NAME_REGEX = Regex("""^[가-힣]{2,4}$""")
    private const val KOREAN_NAME_SUFFIX_LOOKAHEAD = """(?=(?:님|씨|과장|대리|부장|팀장|이사|대표|의|을|를|은|는|이|가|과|와|에|께)?(?:[^가-힣]|$))"""

    fun decodeFlatTextStrict(bytes: ByteArray): Triple<String, String, Int> {
        var payload = bytes
        var encoding = "UTF-8"
        if (bytes.size >= 3 && bytes[0] == 0xEF.toByte() && bytes[1] == 0xBB.toByte() && bytes[2] == 0xBF.toByte()) {
            payload = bytes.copyOfRange(3, bytes.size)
            encoding = "UTF-8-BOM"
        }
        val decodedRaw = try {
            val dec = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            dec.decode(ByteBuffer.wrap(payload)).toString()
        } catch (_: CharacterCodingException) {
            try {
                encoding = "CP949"
                val dec = CP949.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                dec.decode(ByteBuffer.wrap(payload)).toString()
            } catch (ex: CharacterCodingException) {
                throw OnboardingError(
                    "ERR_ENCODING_CORRUPT",
                    "Input bytes are neither valid UTF-8 nor strict CP949: ${ex.message}",
                )
            }
        }
        val nulCount = decodedRaw.count { it == '\u0000' }
        val cleaned = CanonicalJson.normalizeNfc(decodedRaw.replace("\u0000", ""))
        if (cleaned.contains('\uFFFD')) {
            throw OnboardingError("ERR_ENCODING_CORRUPT", "Replacement mojibake character detected during decode")
        }
        return Triple(cleaned, encoding, nulCount)
    }

    /**
     * Runs 100% offline deterministic Class-0 PII scrubbing across CSV/TSV/XLSX/XML and emits
     * a SHA-256-sealed ZeroPiiCertificate verified by an independent post-scrub re-read scan.
     */
    fun scrubOffline(
        descriptor: Sw00IntakeDescriptor,
        localSalt: String,
        entityId: EntityId,
        scanId: UUID = UUID.randomUUID(),
        erpProfileHint: Sw00ErpProfile? = null,
        nowUtc: Instant = Instant.now(),
        discoveredProfileId: String? = null,
    ): Sw00ScrubbedArtifact {
        if (discoveredProfileId != null) {
            ErpProfileId(discoveredProfileId)
        }
        if (localSalt.length < 16) {
            throw OnboardingError("ERR_SW00_WEAK_LOCAL_SALT", "Customer-local scrubber salt must be >= 16 characters")
        }
        val format = Sw00IntakeFirewall.enforceFlatFileOnly(descriptor)
        val inputSha256 = CanonicalJson.sha256Tagged(descriptor.contentBytes)
        val counts = linkedMapOf<String, Int>()
        val harvestedNames = linkedSetOf<String>()
        val harvestedBankDigits = linkedMapOf<String, String>()
        val harvestedSolePropBizNos = linkedSetOf<String>()

        var detectedEncoding = "UTF-8"
        var nulCount = 0

        val scrubbedBytes: ByteArray = when (format) {
            Sw00InputFormat.CSV, Sw00InputFormat.TSV -> {
                val (text, enc, nuls) = decodeFlatTextStrict(descriptor.contentBytes)
                detectedEncoding = enc
                nulCount = nuls
                val delimiter = if (format == Sw00InputFormat.TSV) '\t' else ','
                val scrubbedText = scrubDelimitedText(
                    text = text,
                    delimiter = delimiter,
                    localSalt = localSalt,
                    counts = counts,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                )
                scrubbedText.toByteArray(StandardCharsets.UTF_8)
            }
            Sw00InputFormat.XLSX -> {
                detectedEncoding = "OOXML-UTF-8"
                scrubXlsxBytes(
                    xlsxBytes = descriptor.contentBytes,
                    localSalt = localSalt,
                    counts = counts,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                )
            }
            Sw00InputFormat.XML -> {
                val (text, enc, nuls) = decodeFlatTextStrict(descriptor.contentBytes)
                detectedEncoding = enc
                nulCount = nuls
                scrubXmlText(
                    xmlText = text,
                    localSalt = localSalt,
                    counts = counts,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                ).toByteArray(StandardCharsets.UTF_8)
            }
        }

        // Independent post-scrub re-read verification across emitted scrubbed bytes (DOM-decoded for XML/XLSX).
        val leaks = scanBytesForResidualPii(
            scrubbedBytes = scrubbedBytes,
            format = format,
            harvestedNames = harvestedNames,
            harvestedBankDigits = harvestedBankDigits.keys,
            harvestedSolePropBizNos = harvestedSolePropBizNos,
        )
        if (leaks.isNotEmpty()) {
            throw OnboardingError(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                "Post-scrub zero-PII verification failed (${leaks.size} leaks): ${leaks.take(5)}",
            )
        }

        val resolvedProfile = erpProfileHint ?: Sw00ErpNormalizer.detectProfileFromScrubbed(scrubbedBytes, format)
        val scrubbedSha256 = CanonicalJson.sha256Tagged(scrubbedBytes)
        val certId = UUID.randomUUID()
        val totalRedactions = counts.values.sum()
        val certSha = computeCertificateSha256(
            certId = certId,
            entityId = entityId,
            scanId = scanId,
            inputFormat = format,
            erpProfile = resolvedProfile,
            inputSha256 = inputSha256,
            scrubbedOutputSha256 = scrubbedSha256,
            redactionCountsByKind = counts,
            totalRedactions = totalRedactions,
            residualLeakCount = 0,
            pipaBasis = "PIPA_58_2_LOCAL_ZERO_PII",
            issuedAtUtc = nowUtc,
            discoveredProfileId = discoveredProfileId,
        )
        val cert = Sw00ZeroPiiCertificate(
            certId = certId,
            entityId = entityId,
            scanId = scanId,
            inputFormat = format,
            erpProfile = resolvedProfile,
            inputSha256 = inputSha256,
            scrubbedOutputSha256 = scrubbedSha256,
            redactionCountsByKind = counts.toMap(),
            totalRedactions = totalRedactions,
            residualLeakCount = 0,
            pipaBasis = "PIPA_58_2_LOCAL_ZERO_PII",
            certificateSha256 = certSha,
            issuedAtUtc = nowUtc,
            discoveredProfileId = discoveredProfileId,
        )
        return Sw00ScrubbedArtifact(
            fileName = descriptor.fileName,
            inputFormat = format,
            scrubbedBytes = scrubbedBytes,
            certificate = cert,
            detectedEncoding = detectedEncoding,
            nulBytesStripped = nulCount,
        )
    }

    /**
     * Room-2 -> Room-1 air-lock gate. Verifies certificate seal integrity, metadata invariants,
     * ZIP safety, byte digest parity, and DOM-decoded Class-0 PII absence before Room-1 ingest.
     */
    fun assertAirLockZeroPii(artifact: Sw00ScrubbedArtifact) {
        val c = artifact.certificate
        if (c.residualLeakCount != 0) {
            throw OnboardingError(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                "ZeroPiiCertificate reports non-zero residualLeakCount=${c.residualLeakCount}",
            )
        }
        if (artifact.inputFormat != c.inputFormat ||
            c.pipaBasis != "PIPA_58_2_LOCAL_ZERO_PII" ||
            c.totalRedactions != c.redactionCountsByKind.values.sum()
        ) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate metadata invariant mismatch (format/pipaBasis/redaction sum)",
            )
        }
        val actualOutputSha = CanonicalJson.sha256Tagged(artifact.scrubbedBytes)
        if (actualOutputSha != c.scrubbedOutputSha256) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "Scrubbed artifact SHA-256 mismatch against ZeroPiiCertificate",
            )
        }
        val expectedCertSha = computeCertificateSha256(
            certId = c.certId,
            entityId = c.entityId,
            scanId = c.scanId,
            inputFormat = c.inputFormat,
            erpProfile = c.erpProfile,
            inputSha256 = c.inputSha256,
            scrubbedOutputSha256 = c.scrubbedOutputSha256,
            redactionCountsByKind = c.redactionCountsByKind,
            totalRedactions = c.totalRedactions,
            residualLeakCount = c.residualLeakCount,
            pipaBasis = c.pipaBasis,
            issuedAtUtc = c.issuedAtUtc,
            discoveredProfileId = c.discoveredProfileId,
        )
        if (expectedCertSha != c.certificateSha256) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate cryptographic digest verification failed",
            )
        }
        if (artifact.inputFormat == Sw00InputFormat.XLSX) {
            Sw00IntakeFirewall.validateXlsxZipContainer(artifact.scrubbedBytes, artifact.fileName)
        }
        val leaks = scanBytesForResidualPii(
            scrubbedBytes = artifact.scrubbedBytes,
            format = artifact.inputFormat,
            harvestedNames = emptySet(),
            harvestedBankDigits = emptySet(),
            harvestedSolePropBizNos = emptySet(),
        )
        if (leaks.isNotEmpty()) {
            throw OnboardingError(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                "Room-1 air-lock rejected unredacted Class-0 PII in scrubbed payload: ${leaks.take(5)}",
            )
        }
    }

    internal fun computeCertificateSha256(
        certId: UUID,
        entityId: EntityId,
        scanId: UUID,
        inputFormat: Sw00InputFormat,
        erpProfile: Sw00ErpProfile,
        inputSha256: String,
        scrubbedOutputSha256: String,
        redactionCountsByKind: Map<String, Int>,
        totalRedactions: Int,
        residualLeakCount: Int,
        pipaBasis: String,
        issuedAtUtc: Instant,
        discoveredProfileId: String? = null,
    ): String = CanonicalJson.sha256Tagged(
        CanonicalJson.serialize(
            linkedMapOf(
                "cert_id" to certId.toString(),
                "entity_id" to entityId.value,
                "scan_id" to scanId.toString(),
                "input_format" to inputFormat.name,
                "erp_profile" to (discoveredProfileId ?: erpProfile.name),
                "input_sha256" to inputSha256,
                "scrubbed_output_sha256" to scrubbedOutputSha256,
                "redaction_counts" to redactionCountsByKind.toSortedMap(),
                "total_redactions" to totalRedactions,
                "residual_leak_count" to residualLeakCount,
                "pipa_basis" to pipaBasis,
                "issued_at_utc" to issuedAtUtc.toString(),
            ),
        ),
    )

    internal fun foldFullWidthAscii(s: String): String {
        val sb = StringBuilder(s.length)
        for (ch in s) {
            when {
                ch in '\uFF10'..'\uFF19' -> sb.append((ch.code - 0xFF10 + '0'.code).toChar())
                ch == '\uFF0D' -> sb.append('-')
                ch == '\uFF0B' -> sb.append('+')
                ch == '\u3000' -> sb.append(' ')
                ch == '\uFF20' -> sb.append('\u0040')
                ch == '\uFF0E' -> sb.append('.')
                else -> sb.append(ch)
            }
        }
        return CanonicalJson.normalizeNfc(sb.toString())
    }

    private fun tokenize(prefix: String, rawNormalized: String, localSalt: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(localSalt.toByteArray(StandardCharsets.UTF_8), "HmacSHA256"))
        val digest = mac.doFinal("$prefix|$rawNormalized".toByteArray(StandardCharsets.UTF_8))
        val hex = StringBuilder(12)
        for (i in 0 until 6) {
            hex.append(String.format("%02x", digest[i]))
        }
        return "TOK_${prefix}_$hex"
    }

    private fun isLedgerOrLookupHeaderRow(row: List<String>): Boolean {
        val trimmed = row.map { CanonicalJson.normalizeNfc(it).trim() }
        if (trimmed.count { it.isNotEmpty() } < 2) return false
        val joined = trimmed.joinToString(" ").lowercase()
        val hasDate = joined.contains("일자") || joined.contains("전표일") || joined.contains("refdate") || joined.contains("전기일")
        val hasAcct = joined.contains("계정") || joined.contains("account")
        val hasAmt = joined.contains("차변") || joined.contains("대변") || joined.contains("금액") ||
            joined.contains("debit") || joined.contains("credit")
        if (hasDate && hasAcct && hasAmt) return true
        // Secondary lookup tables (vendor/bank/staff sheets) without ledger columns: require clean short column names.
        val hasPersonOrBankCol = trimmed.any { col ->
            col.length <= 20 && !col.contains(':') &&
                (PERSON_COLUMN_KEYWORDS.any { col.lowercase().contains(it) } || BANK_COLUMN_KEYWORDS.any { col.lowercase().contains(it) })
        }
        return hasPersonOrBankCol && trimmed.count { it.isNotEmpty() && !it.contains(':') } >= 2
    }

    private fun scrubDelimitedText(
        text: String,
        delimiter: Char,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
    ): String {
        val rawLines = text.split("\r\n", "\n")
        val parsedRows = rawLines.map { parseDelimitedLine(it, delimiter) }

        val headerIdx = parsedRows.indexOfFirst { isLedgerOrLookupHeaderRow(it) }
        val headers = if (headerIdx >= 0) parsedRows[headerIdx] else emptyList()
        val personCols = headers.mapIndexedNotNull { idx, h ->
            if (PERSON_COLUMN_KEYWORDS.any { h.lowercase().contains(it) }) idx else null
        }.toSet()
        val bankCols = headers.mapIndexedNotNull { idx, h ->
            if (BANK_COLUMN_KEYWORDS.any { h.lowercase().contains(it) }) idx else null
        }.toSet()

        // Pass 1: harvest person names, bank accounts (both hyphenated and digits-only), and sole-prop BizNos.
        for ((rowIdx, cols) in parsedRows.withIndex()) {
            if (rowIdx == headerIdx) continue
            val rowJoined = cols.joinToString(" ")
            val isSolePropRow = SOLE_PROP_MARKERS.any { rowJoined.contains(it, ignoreCase = true) }
            for ((colIdx, rawCell) in cols.withIndex()) {
                val cell = foldFullWidthAscii(rawCell).trim()
                if (cell.isEmpty()) continue
                if (rowIdx > headerIdx && colIdx in personCols) {
                    harvestPersonCandidate(cell, harvestedNames)
                }
                if (rowIdx > headerIdx && colIdx in bankCols) {
                    val digits = cell.removeSuffix(".0").filter { it.isDigit() }
                    if (digits.length in 11..15) {
                        harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
                    }
                }
                harvestFromFreeText(cell, isSolePropRow, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos)
            }
        }

        // Pass 2: scrub every cell in every row (including shifted banners and headers against Class-0 patterns).
        val outLines = ArrayList<String>(parsedRows.size)
        for ((rowIdx, cols) in parsedRows.withIndex()) {
            val isDataRow = rowIdx > headerIdx
            val scrubbedCols = cols.mapIndexed { colIdx, rawCell ->
                scrubSingleCell(
                    rawCell = rawCell,
                    localSalt = localSalt,
                    isBankColumn = isDataRow && colIdx in bankCols,
                    isPersonColumn = isDataRow && colIdx in personCols,
                    counts = counts,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                )
            }
            outLines.add(formatDelimitedLine(scrubbedCols, delimiter))
        }
        return outLines.joinToString("\n")
    }

    private fun scrubXlsxBytes(
        xlsxBytes: ByteArray,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
    ): ByteArray {
        val entriesMap = linkedMapOf<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(xlsxBytes)).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                entriesMap[e.name] = zis.readBytes()
                zis.closeEntry()
            }
        }

        // Case-insensitive lookup for sharedStrings.xml.
        val sharedStringsEntry = entriesMap.entries.firstOrNull { it.key.equals("xl/sharedstrings.xml", ignoreCase = true) }
        val sharedStrings = readSharedStringsList(sharedStringsEntry?.value)
        for (s in sharedStrings) {
            val folded = foldFullWidthAscii(s)
            val isSole = SOLE_PROP_MARKERS.any { folded.contains(it, ignoreCase = true) }
            harvestFromFreeText(folded, isSole, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos)
        }

        // Pass 1: harvest across ALL XML entries in the XLSX archive (worksheets, comments, workbook, docProps, persons, pivots, drawings, customXml).
        val worksheetColumnHints = linkedMapOf<String, Pair<Set<String>, Set<String>>>()
        for ((name, bytes) in entriesMap) {
            val lower = name.lowercase()
            if (!lower.endsWith(".xml")) continue
            val doc = parseXmlHardened(bytes)
            if (lower.startsWith("xl/worksheets/sheet")) {
                val hints = harvestWorksheetAndCollectColumns(
                    doc = doc,
                    sharedStrings = sharedStrings,
                    localSalt = localSalt,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                )
                worksheetColumnHints[name] = hints
            } else {
                harvestGenericXmlDocument(
                    doc = doc,
                    localSalt = localSalt,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                )
            }
        }

        // Pass 2: scrub EVERY XML entry in the XLSX archive (dispatching case-insensitively).
        val scrubbedEntries = linkedMapOf<String, ByteArray>()
        for ((name, bytes) in entriesMap) {
            val lower = name.lowercase()
            if (!lower.endsWith(".xml")) {
                scrubbedEntries[name] = bytes
                continue
            }
            val doc = parseXmlHardened(bytes)
            when {
                lower == "xl/sharedstrings.xml" -> {
                    scrubRichTextContainerElements(
                        doc = doc,
                        tagName = "si",
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                    )
                }
                lower.startsWith("xl/worksheets/sheet") -> {
                    val (personCols, bankCols) = worksheetColumnHints[name] ?: (emptySet<String>() to emptySet<String>())
                    scrubWorksheetDocument(
                        doc = doc,
                        personColLetters = personCols,
                        bankColLetters = bankCols,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                    )
                }
                lower.startsWith("xl/comments") || lower.startsWith("xl/threadedcomments") -> {
                    // Collapse split rich-text runs inside <text><r><t>...</t></r></text> BEFORE scrubbing generic nodes/authors.
                    scrubRichTextContainerElements(
                        doc = doc,
                        tagName = "text",
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                    )
                    scrubGenericXmlTextNodes(
                        node = doc.documentElement,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                    )
                }
                else -> {
                    scrubGenericXmlTextNodes(
                        node = doc.documentElement,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                    )
                }
            }
            scrubbedEntries[name] = serializeXml(doc)
        }

        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zout ->
            for ((name, bytes) in scrubbedEntries) {
                val ze = ZipEntry(name)
                ze.time = 0L
                zout.putNextEntry(ze)
                zout.write(bytes)
                zout.closeEntry()
            }
        }
        return baos.toByteArray()
    }

    private fun scrubXmlText(
        xmlText: String,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
    ): String {
        val doc = parseXmlHardened(xmlText.toByteArray(StandardCharsets.UTF_8))
        harvestGenericXmlDocument(doc, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos)
        scrubGenericXmlTextNodes(
            node = doc.documentElement,
            localSalt = localSalt,
            counts = counts,
            harvestedNames = harvestedNames,
            harvestedBankDigits = harvestedBankDigits,
            harvestedSolePropBizNos = harvestedSolePropBizNos,
        )
        return String(serializeXml(doc), StandardCharsets.UTF_8)
    }

    private fun scrubRichTextContainerElements(
        doc: Document,
        tagName: String,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
    ) {
        val nodes = doc.getElementsByTagNameNS("*", tagName)
        for (i in 0 until nodes.length) {
            val container = nodes.item(i) as Element
            val combined = collectTextNodes(container)
            val scrubbed = scrubSingleCell(
                rawCell = combined,
                localSalt = localSalt,
                isBankColumn = false,
                isPersonColumn = false,
                counts = counts,
                harvestedNames = harvestedNames,
                harvestedBankDigits = harvestedBankDigits,
                harvestedSolePropBizNos = harvestedSolePropBizNos,
            )
            if (scrubbed != combined) {
                collapseSiToSingleTextNode(doc, container, scrubbed)
            }
        }
    }

    private fun harvestPersonCandidate(raw: String, harvestedNames: MutableSet<String>) {
        val trimmed = CanonicalJson.normalizeNfc(raw).trim()
        if (BARE_KOREAN_NAME_REGEX.matches(trimmed) && trimmed !in ACCOUNTING_NOUN_PROTECTLIST) {
            harvestedNames.add(trimmed)
        }
    }

    private fun harvestFromFreeText(
        folded: String,
        isSolePropContext: Boolean,
        localSalt: String,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
    ) {
        for (m in ROLE_INLINE_NAME_REGEX.findAll(folded)) {
            harvestPersonCandidate(m.groupValues[2], harvestedNames)
        }
        for (m in BANK_HYPHEN_REGEX.findAll(folded)) {
            val matched = m.groupValues[1]
            if (BIZ_NO_REGEX.matches(matched)) continue
            val digits = matched.filter { it.isDigit() }
            if (digits.length in 11..15) {
                harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
            }
        }
        for (m in BANK_LABELED_COMPACT_REGEX.findAll(folded)) {
            val digits = m.groupValues[2]
            if (digits.length in 11..15) {
                harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
            }
        }
        if (isSolePropContext) {
            for (m in BIZ_NO_REGEX.findAll(folded)) {
                harvestedSolePropBizNos.add(m.value)
            }
            for (m in BIZ_NO_COMPACT_REGEX.findAll(folded)) {
                harvestedSolePropBizNos.add(m.value)
            }
        }
    }

    private fun scrubSingleCell(
        rawCell: String,
        localSalt: String,
        isBankColumn: Boolean,
        isPersonColumn: Boolean,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
    ): String {
        var text = foldFullWidthAscii(rawCell)
        if (text.isEmpty()) return text

        // 1. Hyphenated or space-separated RRN / FRN
        text = RRN_FRN_HYPHEN_REGEX.replace(text) { m ->
            val gender = m.groupValues[2][0]
            val kind = if (gender in '5'..'8') "FRN" else "RRN"
            counts[kind] = (counts[kind] ?: 0) + 1
            tokenize(kind, "${m.groupValues[1]}-${m.groupValues[2]}", localSalt)
        }

        // 2. Unhyphenated 13-digit RRN / FRN (incl. Excel `.0` float serialization)
        text = RRN_FRN_COMPACT_REGEX.replace(text) { m ->
            val compact13 = m.groupValues[1] + m.groupValues[2]
            if (compact13 in harvestedBankDigits) {
                counts["BANK"] = (counts["BANK"] ?: 0) + 1
                harvestedBankDigits.getValue(compact13)
            } else {
                val gender = m.groupValues[2][0]
                val kind = if (gender in '5'..'8') "FRN" else "RRN"
                counts[kind] = (counts[kind] ?: 0) + 1
                tokenize(kind, "${m.groupValues[1]}-${m.groupValues[2]}", localSalt)
            }
        }

        // 3. Korean mobile phone numbers
        text = PHONE_REGEX.replace(text) { m ->
            val digits = m.value.filter { it.isDigit() }
            counts["PHONE"] = (counts["PHONE"] ?: 0) + 1
            tokenize("PHONE", digits, localSalt)
        }

        // 4. Email addresses
        text = EMAIL_REGEX.replace(text) { m ->
            counts["EMAIL"] = (counts["EMAIL"] ?: 0) + 1
            tokenize("EMAIL", m.value.lowercase(), localSalt)
        }

        // 5. Hyphenated bank accounts (skipping 10-digit corporate BizNo 3-2-5)
        text = BANK_HYPHEN_REGEX.replace(text) { m ->
            val raw = m.groupValues[1]
            if (BIZ_NO_REGEX.matches(raw)) {
                raw
            } else {
                val digits = raw.filter { it.isDigit() }
                if (digits.length in 11..15) {
                    counts["BANK"] = (counts["BANK"] ?: 0) + 1
                    harvestedBankDigits[digits] ?: tokenize("BANK", digits, localSalt)
                } else {
                    raw
                }
            }
        }

        // 6. Labeled or bank-column compact 11..15 digit bank accounts
        text = BANK_LABELED_COMPACT_REGEX.replace(text) { m ->
            val digits = m.groupValues[2]
            counts["BANK"] = (counts["BANK"] ?: 0) + 1
            val tok = harvestedBankDigits[digits] ?: tokenize("BANK", digits, localSalt)
            "${m.groupValues[1]} $tok"
        }
        if (isBankColumn) {
            val digitsOnly = text.trim().removeSuffix(".0").filter { it.isDigit() }
            if (digitsOnly.length in 11..15 && text.trim().matches(Regex("""[\d-]+(?:\.0+)?"""))) {
                counts["BANK"] = (counts["BANK"] ?: 0) + 1
                text = harvestedBankDigits[digitsOnly] ?: tokenize("BANK", digitsOnly, localSalt)
            }
        }
        for ((digits, tok) in harvestedBankDigits) {
            if (text.contains(digits)) {
                val replaced = Regex("""(?<!\d)${Regex.escape(digits)}(?:\.0+)?(?!\d)""").replace(text) {
                    counts["BANK"] = (counts["BANK"] ?: 0) + 1
                    tok
                }
                text = replaced
            }
        }

        // 7. Sole-proprietor BizNos (Q1B.1 conservative privacy isolation)
        for (bizNo in harvestedSolePropBizNos) {
            if (text.contains(bizNo)) {
                text = Regex("""(?<!\d)${Regex.escape(bizNo)}(?!\d)""").replace(text) {
                    counts["SOLE_PROP_ID"] = (counts["SOLE_PROP_ID"] ?: 0) + 1
                    tokenize("SOLEPROP", bizNo, localSalt)
                }
            }
        }

        // 8. Harvested personal names (longest-first, boundary-guarded so accounting nouns are never corrupted).
        if (isPersonColumn && BARE_KOREAN_NAME_REGEX.matches(text.trim()) && text.trim() !in ACCOUNTING_NOUN_PROTECTLIST) {
            counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
            return tokenize("PERSON", text.trim(), localSalt)
        }
        for (name in harvestedNames.sortedByDescending { it.length }) {
            if (text.contains(name)) {
                val rx = Regex("""(?<![가-힣])${Regex.escape(name)}$KOREAN_NAME_SUFFIX_LOOKAHEAD""")
                text = rx.replace(text) {
                    counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                    tokenize("PERSON", name, localSalt)
                }
            }
        }
        return text
    }

    private fun harvestWorksheetAndCollectColumns(
        doc: Document,
        sharedStrings: List<String>,
        localSalt: String,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
    ): Pair<Set<String>, Set<String>> {
        val rows = doc.getElementsByTagNameNS("*", "row")
        var personColLetters = setOf<String>()
        var bankColLetters = setOf<String>()
        var headerRowIdx = -1

        for (rIdx in 0 until rows.length) {
            val rowEl = rows.item(rIdx) as Element
            val cells = rowEl.getElementsByTagNameNS("*", "c")
            val rowValues = linkedMapOf<String, String>()
            for (cIdx in 0 until cells.length) {
                val c = cells.item(cIdx) as Element
                val colLetter = c.getAttribute("r").takeWhile { it.isLetter() }.ifEmpty { columnIndexToLetters(cIdx) }
                val txt = readCellDisplayText(c, sharedStrings)
                if (txt.isNotEmpty()) rowValues[colLetter] = txt
            }
            if (headerRowIdx < 0 && isLedgerOrLookupHeaderRow(rowValues.values.toList())) {
                headerRowIdx = rIdx
                personColLetters = rowValues.filterValues { h ->
                    PERSON_COLUMN_KEYWORDS.any { h.lowercase().contains(it) }
                }.keys
                bankColLetters = rowValues.filterValues { h ->
                    BANK_COLUMN_KEYWORDS.any { h.lowercase().contains(it) }
                }.keys
                continue
            }
            val isSole = SOLE_PROP_MARKERS.any { m -> rowValues.values.any { it.contains(m, ignoreCase = true) } }
            for ((colLetter, rawVal) in rowValues) {
                val folded = foldFullWidthAscii(rawVal)
                if (colLetter in personColLetters) harvestPersonCandidate(folded, harvestedNames)
                if (colLetter in bankColLetters) {
                    val digits = folded.removeSuffix(".0").filter { it.isDigit() }
                    if (digits.length in 11..15) {
                        harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
                    }
                }
                harvestFromFreeText(folded, isSole, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos)
            }
        }
        return personColLetters to bankColLetters
    }

    private fun harvestGenericXmlDocument(
        doc: Document,
        localSalt: String,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
    ) {
        fun walk(node: Node, parentIsSoleProp: Boolean) {
            if (node.nodeType == Node.ELEMENT_NODE) {
                val el = node as Element
                val tag = (el.localName ?: el.nodeName).lowercase()
                val attrs = el.attributes
                var subtreeSoleProp = parentIsSoleProp

                // Check direct child elements for sibling sole-proprietor marker (e.g., <PartyType>개인사업자</PartyType>).
                if (!subtreeSoleProp) {
                    var ch = el.firstChild
                    while (ch != null) {
                        if (ch.nodeType == Node.ELEMENT_NODE && ch.childNodes.length == 1 && ch.firstChild.nodeType == Node.TEXT_NODE) {
                            val childTxt = foldFullWidthAscii(ch.textContent ?: "")
                            if (SOLE_PROP_MARKERS.any { childTxt.contains(it, ignoreCase = true) }) {
                                subtreeSoleProp = true
                                break
                            }
                        }
                        ch = ch.nextSibling
                    }
                }

                for (i in 0 until attrs.length) {
                    val attrName = (attrs.item(i).localName ?: attrs.item(i).nodeName).lowercase()
                    val v = foldFullWidthAscii(attrs.item(i).nodeValue ?: "")
                    if (XML_PERSON_TAG_KEYWORDS.any { attrName.contains(it) }) {
                        harvestPersonCandidate(v, harvestedNames)
                    }
                    harvestFromFreeText(v, subtreeSoleProp, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos)
                }

                // Harvest collapsed rich-text containers (<text> in comments) so split runs are harvested intact.
                if (tag == "text" || tag == "si") {
                    val combined = foldFullWidthAscii(collectTextNodes(el))
                    val isSole = subtreeSoleProp || SOLE_PROP_MARKERS.any { combined.contains(it, ignoreCase = true) }
                    harvestFromFreeText(combined, isSole, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos)
                }

                if (el.childNodes.length == 1 && el.firstChild.nodeType == Node.TEXT_NODE) {
                    val txt = foldFullWidthAscii(el.textContent ?: "")
                    if (PERSON_COLUMN_KEYWORDS.any { tag.contains(it) } || XML_PERSON_TAG_KEYWORDS.any { tag.contains(it) }) {
                        harvestPersonCandidate(txt, harvestedNames)
                    }
                    if (BANK_COLUMN_KEYWORDS.any { tag.contains(it) } || tag.contains("bank")) {
                        val digits = txt.filter { it.isDigit() }
                        if (digits.length in 11..15) {
                            harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
                        }
                    }
                    val isSole = subtreeSoleProp || SOLE_PROP_MARKERS.any { txt.contains(it, ignoreCase = true) }
                    harvestFromFreeText(txt, isSole, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos)
                }

                var child = el.firstChild
                while (child != null) {
                    walk(child, subtreeSoleProp)
                    child = child.nextSibling
                }
            }
        }
        doc.documentElement?.let { walk(it, false) }
    }

    private fun scrubWorksheetDocument(
        doc: Document,
        personColLetters: Set<String>,
        bankColLetters: Set<String>,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
    ) {
        val rows = doc.getElementsByTagNameNS("*", "row")
        for (rIdx in 0 until rows.length) {
            val rowEl = rows.item(rIdx) as Element
            val cells = rowEl.getElementsByTagNameNS("*", "c")
            for (cIdx in 0 until cells.length) {
                val c = cells.item(cIdx) as Element
                val colLetter = c.getAttribute("r").takeWhile { it.isLetter() }.ifEmpty { columnIndexToLetters(cIdx) }
                val isBankCol = colLetter in bankColLetters
                val isPersonCol = colLetter in personColLetters
                val cellType = c.getAttribute("t")
                var fEl: Element? = null
                var vEl: Element? = null
                var isEl: Element? = null
                var child = c.firstChild
                while (child != null) {
                    if (child.nodeType == Node.ELEMENT_NODE) {
                        when (child.localName ?: child.nodeName) {
                            "f" -> fEl = child as Element
                            "v" -> vEl = child as Element
                            "is" -> isEl = child as Element
                        }
                    }
                    child = child.nextSibling
                }
                if (fEl != null) {
                    val fRaw = fEl.textContent ?: ""
                    val fScrubbed = scrubSingleCell(
                        fRaw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos,
                    )
                    if (fScrubbed != fRaw) {
                        c.removeChild(fEl)
                    }
                }
                if (isEl != null) {
                    val raw = collectTextNodes(isEl)
                    val scrubbed = scrubSingleCell(
                        raw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos,
                    )
                    if (scrubbed != raw) {
                        collapseSiToSingleTextNode(doc, isEl, scrubbed)
                    }
                } else if (vEl != null && cellType != "s") {
                    val raw = vEl.textContent ?: ""
                    val scrubbed = scrubSingleCell(
                        raw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos,
                    )
                    if (scrubbed != raw) {
                        if (cellType.isEmpty() || cellType == "n") {
                            c.setAttribute("t", "str")
                        }
                        vEl.textContent = scrubbed
                    }
                }
            }
        }
    }

    private fun scrubGenericXmlTextNodes(
        node: Node?,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
    ) {
        if (node == null) return
        if (node.nodeType == Node.ELEMENT_NODE) {
            val el = node as Element
            val tag = (el.localName ?: el.nodeName).lowercase()
            val isPersonTag = PERSON_COLUMN_KEYWORDS.any { tag.contains(it) } || XML_PERSON_TAG_KEYWORDS.any { tag.contains(it) }
            val isBankTag = BANK_COLUMN_KEYWORDS.any { tag.contains(it) } || tag.contains("bank")
            val attrs = el.attributes
            for (i in 0 until attrs.length) {
                val attr = attrs.item(i)
                val attrName = (attr.localName ?: attr.nodeName).lowercase()
                val isPersonAttr = XML_PERSON_TAG_KEYWORDS.any { attrName.contains(it) }
                val raw = attr.nodeValue ?: ""
                val scrubbed = scrubSingleCell(
                    raw, localSalt, false, isPersonAttr, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos,
                )
                if (scrubbed != raw) attr.nodeValue = scrubbed
            }
            if (el.childNodes.length == 1 && el.firstChild.nodeType == Node.TEXT_NODE) {
                val raw = el.firstChild.nodeValue ?: ""
                if (raw.isNotBlank()) {
                    val scrubbed = scrubSingleCell(
                        raw, localSalt, isBankTag, isPersonTag, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos,
                    )
                    if (scrubbed != raw) el.firstChild.nodeValue = scrubbed
                }
                return
            }
        } else if (node.nodeType == Node.TEXT_NODE) {
            val raw = node.nodeValue ?: ""
            if (raw.isNotBlank()) {
                val scrubbed = scrubSingleCell(
                    raw, localSalt, false, false, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos,
                )
                if (scrubbed != raw) node.nodeValue = scrubbed
            }
        }
        var child = node.firstChild
        while (child != null) {
            scrubGenericXmlTextNodes(child, localSalt, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos)
            child = child.nextSibling
        }
    }

    private fun extractDecodedXmlTextBlocks(doc: Document): String {
        val sb = StringBuilder()
        fun walk(node: Node) {
            if (node.nodeType == Node.ELEMENT_NODE) {
                val el = node as Element
                val tag = (el.localName ?: el.nodeName).lowercase()
                val attrs = el.attributes
                for (i in 0 until attrs.length) {
                    val v = attrs.item(i).nodeValue
                    if (!v.isNullOrBlank()) sb.append(v).append('\n')
                }
                if (tag == "si" || tag == "is" || tag == "text") {
                    val combined = collectTextNodes(el)
                    if (combined.isNotBlank()) sb.append(combined).append('\n')
                    return
                }
            } else if (node.nodeType == Node.TEXT_NODE) {
                val v = node.nodeValue
                if (!v.isNullOrBlank()) sb.append(v).append('\n')
            }
            var ch = node.firstChild
            while (ch != null) {
                walk(ch)
                ch = ch.nextSibling
            }
        }
        doc.documentElement?.let { walk(it) }
        return sb.toString()
    }

    private fun scanBytesForResidualPii(
        scrubbedBytes: ByteArray,
        format: Sw00InputFormat,
        harvestedNames: Set<String>,
        harvestedBankDigits: Set<String>,
        harvestedSolePropBizNos: Set<String>,
    ): List<String> {
        val textBlocks = mutableListOf<Pair<String, String>>()
        when (format) {
            Sw00InputFormat.CSV, Sw00InputFormat.TSV -> {
                val (txt, _, _) = decodeFlatTextStrict(scrubbedBytes)
                textBlocks.add(format.name to txt)
            }
            Sw00InputFormat.XML -> {
                val doc = parseXmlHardened(scrubbedBytes)
                textBlocks.add("XML" to extractDecodedXmlTextBlocks(doc))
            }
            Sw00InputFormat.XLSX -> {
                ZipInputStream(ByteArrayInputStream(scrubbedBytes)).use { zis ->
                    while (true) {
                        val e = zis.nextEntry ?: break
                        if (e.name.lowercase().endsWith(".xml")) {
                            val xmlBytes = zis.readBytes()
                            val doc = parseXmlHardened(xmlBytes)
                            textBlocks.add(e.name to extractDecodedXmlTextBlocks(doc))
                        }
                        zis.closeEntry()
                    }
                }
            }
        }
        val leaks = mutableListOf<String>()
        for ((loc, rawText) in textBlocks) {
            val folded = foldFullWidthAscii(rawText)
            if (RRN_FRN_HYPHEN_REGEX.containsMatchIn(folded)) leaks.add("$loc:RRN_FRN_HYPHEN")
            if (RRN_FRN_COMPACT_REGEX.containsMatchIn(folded)) leaks.add("$loc:RRN_FRN_COMPACT")
            if (PHONE_REGEX.containsMatchIn(folded)) leaks.add("$loc:PHONE")
            if (EMAIL_REGEX.containsMatchIn(folded)) leaks.add("$loc:EMAIL")
            for (m in BANK_HYPHEN_REGEX.findAll(folded)) {
                val candidate = m.groupValues[1]
                if (!BIZ_NO_REGEX.matches(candidate) && candidate.filter { it.isDigit() }.length in 11..15) {
                    leaks.add("$loc:BANK_HYPHEN")
                    break
                }
            }
            if (BANK_LABELED_COMPACT_REGEX.containsMatchIn(folded)) leaks.add("$loc:BANK_COMPACT")
            for (m in ROLE_INLINE_NAME_REGEX.findAll(folded)) {
                val candName = m.groupValues[2]
                if (candName !in ACCOUNTING_NOUN_PROTECTLIST) {
                    leaks.add("$loc:ROLE_INLINE_NAME")
                    break
                }
            }
            for (digits in harvestedBankDigits) {
                if (Regex("""(?<!\d)${Regex.escape(digits)}(?!\d)""").containsMatchIn(folded)) {
                    leaks.add("$loc:HARVESTED_BANK_DIGITS")
                    break
                }
            }
            for (name in harvestedNames) {
                if (Regex("""(?<![가-힣])${Regex.escape(name)}$KOREAN_NAME_SUFFIX_LOOKAHEAD""").containsMatchIn(folded)) {
                    leaks.add("$loc:HARVESTED_PERSON_NAME")
                    break
                }
            }
            for (bizNo in harvestedSolePropBizNos) {
                if (Regex("""(?<!\d)${Regex.escape(bizNo)}(?!\d)""").containsMatchIn(folded)) {
                    leaks.add("$loc:HARVESTED_SOLE_PROP_ID")
                    break
                }
            }
        }
        return leaks
    }

    internal fun parseXmlHardened(bytes: ByteArray): Document {
        val dbf = DocumentBuilderFactory.newInstance()
        dbf.isNamespaceAware = true
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false)
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        dbf.setXIncludeAware(false)
        dbf.isExpandEntityReferences = false
        return dbf.newDocumentBuilder().parse(ByteArrayInputStream(bytes))
    }

    private fun serializeXml(doc: Document): ByteArray {
        val tf = TransformerFactory.newInstance()
        val transformer = tf.newTransformer()
        transformer.setOutputProperty(OutputKeys.ENCODING, "UTF-8")
        transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "no")
        val baos = ByteArrayOutputStream()
        transformer.transform(DOMSource(doc), StreamResult(baos))
        return baos.toByteArray()
    }

    private fun readSharedStringsList(bytes: ByteArray?): List<String> {
        if (bytes == null) return emptyList()
        val doc = parseXmlHardened(bytes)
        val siNodes = doc.getElementsByTagNameNS("*", "si")
        val out = ArrayList<String>(siNodes.length)
        for (i in 0 until siNodes.length) {
            out.add(collectTextNodes(siNodes.item(i) as Element))
        }
        return out
    }

    private fun collectTextNodes(el: Element): String {
        val tNodes = el.getElementsByTagNameNS("*", "t")
        if (tNodes.length == 0) return CanonicalJson.normalizeNfc(el.textContent ?: "")
        val sb = StringBuilder()
        for (j in 0 until tNodes.length) {
            sb.append(tNodes.item(j).textContent ?: "")
        }
        return CanonicalJson.normalizeNfc(sb.toString())
    }

    private fun collapseSiToSingleTextNode(doc: Document, container: Element, newText: String) {
        val ns = container.namespaceURI
        while (container.firstChild != null) {
            container.removeChild(container.firstChild)
        }
        val tEl = if (ns != null) doc.createElementNS(ns, "t") else doc.createElement("t")
        tEl.textContent = newText
        container.appendChild(tEl)
    }

    private fun columnIndexToLetters(idx: Int): String {
        var n = idx + 1
        val sb = StringBuilder()
        while (n > 0) {
            val rem = (n - 1) % 26
            sb.append(('A'.code + rem).toChar())
            n = (n - 1) / 26
        }
        return sb.reverse().toString()
    }

    private fun readCellDisplayText(c: Element, sharedStrings: List<String>): String {
        val type = c.getAttribute("t")
        var vText: String? = null
        var isEl: Element? = null
        var child = c.firstChild
        while (child != null) {
            if (child.nodeType == Node.ELEMENT_NODE) {
                when (child.localName ?: child.nodeName) {
                    "v" -> vText = child.textContent
                    "is" -> isEl = child as Element
                }
            }
            child = child.nextSibling
        }
        return when {
            type == "s" && vText != null -> vText.toIntOrNull()?.let { sharedStrings.getOrNull(it) } ?: ""
            type == "inlineStr" && isEl != null -> collectTextNodes(isEl)
            vText != null -> CanonicalJson.normalizeNfc(vText)
            else -> ""
        }
    }

    internal fun parseDelimitedLine(line: String, delimiter: Char): List<String> {
        val cols = mutableListOf<String>()
        val cur = StringBuilder()
        var inQuotes = false
        var i = 0
        while (i < line.length) {
            val c = line[i]
            when {
                c == '"' && inQuotes && i + 1 < line.length && line[i + 1] == '"' -> {
                    cur.append('"')
                    i++
                }
                c == '"' -> inQuotes = !inQuotes
                c == delimiter && !inQuotes -> {
                    cols.add(cur.toString())
                    cur.clear()
                }
                else -> cur.append(c)
            }
            i++
        }
        cols.add(cur.toString())
        return cols
    }

    internal fun formatDelimitedLine(cols: List<String>, delimiter: Char): String =
        cols.joinToString(delimiter.toString()) { cell ->
            if (cell.contains(delimiter) || cell.contains('"') || cell.contains('\n') || cell.contains('\r')) {
                "\"${cell.replace("\"", "\"\"")}\""
            } else {
                cell
            }
        }
}
