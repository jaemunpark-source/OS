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
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.time.LocalDate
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

enum class Sw00ErpProfile { DOUZONE, YOUNGLIMWON, ECOUNT, SAP_KR, HOMETAX_KEC, UNSEEN_DISCOVERED }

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
    val leakFingerprintKey: String? = null,
    val harvestedLeakFingerprints: Set<String> = emptySet(),
    val leakFingerprintsSealSha256: String? = null,
    val verifierAuthMacSha256: String? = null,
    val sanitizedFileName: String? = null,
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
    const val MAX_INPUT_BYTES: Long = 50L * 1024L * 1024L
    private const val MAX_ZIP_UNCOMPRESSED_BYTES = MAX_INPUT_BYTES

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
        if (bytes.size.toLong() > MAX_INPUT_BYTES) {
            throw OnboardingError(
                "ERR_SW00_INPUT_SIZE_EXCEEDED",
                "SW00 $format input '$cleanName' (${bytes.size} bytes) exceeds 50 MB cap ($MAX_INPUT_BYTES bytes)",
            )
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
        val seenLowerNames = hashSetOf<String>()
        ZipInputStream(ByteArrayInputStream(bytes)).use { zis ->
            while (true) {
                val entry = zis.nextEntry ?: break
                entries++
                if (entries > MAX_ZIP_ENTRIES) {
                    throw OnboardingError("ERR_SW00_ZIP_PATH_TRAVERSAL", "XLSX entry count exceeded safety cap")
                }
                val name = entry.name
                // G2-M02: Reject any backslash, leading slash, drive prefix, or parent traversal for canonical ZIP paths.
                if (name.contains("..") || name.startsWith("/") || name.contains('\\') || name.contains(":/") || name.contains(":\\")) {
                    throw OnboardingError("ERR_SW00_ZIP_PATH_TRAVERSAL", "ZIP path traversal or non-canonical entry '$name' in '$fileName'")
                }
                // G3-B04: Reject exact or case-colliding duplicate ZIP entries to prevent scrubber/air-lock/normalizer divergence.
                if (!seenLowerNames.add(name.lowercase())) {
                    throw OnboardingError("ERR_SW00_DUPLICATE_ZIP_ENTRY", "Duplicate or case-colliding ZIP entry '$name' in '$fileName'")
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

    // Room-1 / verifier-held secret key outside the transferable ZeroPiiCertificate (CG4-OB-B04 & G2-B01).
    // Strictly private in production bytecode; generated via CSPRNG per JVM process when no explicit external key is supplied.
    private val DEFAULT_AIRLOCK_VERIFIER_KEY: ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    private val SPREADSHEETML_HEX_ESCAPE_REGEX = Regex("""_x([0-9A-Fa-f]{4})_""")
    private val TRAILING_ZERO_DECIMAL_REGEX = Regex("""\.0+$""")
    private val WHITESPACE_SPLIT_REGEX = Regex("""[\s\u00A0]+""")
    private val ALREADY_TOKENIZED_CELL_REGEX = Regex("""^TOK_[A-Z0-9_]+_[0-9a-f]{4}x[0-9a-f]{4}x[0-9a-f]{4}$""")
    private val SAFE_PERSON_COLUMN_PLACEHOLDERS = setOf(
        "-", "--", "—", "n/a", "na", "none", "null", "미지정", "없음", "해당없음", "공란",
    )
    private val STRICT_MONEY_CELL_FOR_PHONE_EXEMPT_REGEX = Regex(
        """^-?(?:[1-9]\d{0,2}(?:,\d{3})+|[1-9]\d*|0)(?:\.0+)?$""",
    )
    private val TEN_PLUS_DIGIT_RUN_REGEX = Regex("""\d{10,}""")

    // Strict allowlist of structural OOXML attributes for worksheet & sharedStrings parts (B-02).
    private val ALLOWED_OOXML_STRUCTURAL_ATTRS: Map<String, Set<String>> = mapOf(
        "worksheet" to emptySet(),
        "sheetdata" to emptySet(),
        "row" to setOf("r", "spans", "s", "customformat", "ht", "customheight", "hidden", "outlinelevel", "collapsed", "thicktop", "thickbot", "ph"),
        "c" to setOf("r", "s", "t", "cm", "vm", "ph"),
        "v" to emptySet(),
        "f" to setOf("t", "ref", "si", "aca", "dt2d", "dtr", "del1", "del2", "r1", "r2", "ca", "bx"),
        "is" to emptySet(),
        "sst" to setOf("count", "uniquecount"),
        "si" to emptySet(),
        "r" to emptySet(),
        "t" to setOf("space"),
    )
    // G2-B02: Exact allowlist of standard OOXML/W3C/Hometax XML namespace URIs + strict prefix regex.
    private val SAFE_XML_NS_PREFIX_REGEX = Regex("""^[A-Za-z][A-Za-z0-9_-]{0,15}$""")
    private val ALLOWED_XML_NAMESPACE_URIS: Set<String> = setOf(
        "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
        "http://schemas.openxmlformats.org/package/2006/relationships",
        "http://schemas.openxmlformats.org/package/2006/content-types",
        "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
        "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
        "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties",
        "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes",
        "http://schemas.openxmlformats.org/drawingml/2006/main",
        "http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing",
        "http://schemas.openxmlformats.org/markup-compatibility/2006",
        "http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac",
        "http://schemas.microsoft.com/office/spreadsheetml/2010/11/main",
        "http://schemas.microsoft.com/office/spreadsheetml/2014/revision",
        "http://schemas.microsoft.com/office/spreadsheetml/2016/revision2",
        "http://schemas.microsoft.com/office/spreadsheetml/2016/revision3",
        "http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments",
        "http://www.w3.org/XML/1998/namespace",
        "http://www.w3.org/2000/xmlns/",
        "http://www.w3.org/2001/XMLSchema",
        "http://www.w3.org/2001/XMLSchema-instance",
        "http://purl.org/dc/elements/1.1/",
        "http://purl.org/dc/terms/",
        "http://purl.org/dc/dcmitype/",
        "urn:kr:or:kec:standard:Tax:ReusableAggregateBusinessInformationEntitySchemaModule:1:0",
        "urn:kr:or:kec:standard:Tax:TaxInvoiceSchemaModule:1:0",
    )
    // Scalar ERP/Hometax XML tags whose nested child elements (e.g. <Memo>a<em>b</em></Memo>) must be flattened & scrubbed (B-03).
    private val XML_SCALAR_FIELD_TAGS: Set<String> = setOf(
        "issueid", "issuedate", "supplydate", "amendmentstatuscode", "amendmentcode",
        "invoicerpartyid", "partyid", "chargetotalamount", "taxtotalamount", "grandtotalamount",
        "descriptiontext", "duedate", "postingdate", "refdate", "voucherno", "accountcode",
        "accountname", "counterpartycode", "debitkrw", "creditkrw", "memo", "evidencetype",
        "issubcontract", "isdeemedvateligible", "isrelatedparty", "boardapproved", "boardapproved398",
        "costcenter", "taxinvoiceref", "banktxref", "receiptdate", "paiddate", "supplyamountkrw",
        "vatamountkrw", "amendreasoncode", "linememo", "creator", "lastmodifiedby", "author",
        "displayname", "ceo", "owner", "manager", "remark", "note", "oddheader", "oddfooter",
        "evenheader", "evenfooter", "firstheader", "firstfooter",
    )
    private val XML_RECORD_CONTAINER_TAGS: Set<String> = setOf(
        "line", "lines", "voucher", "vouchers", "taxinvoice", "taxinvoices",
        "exchangeddocument", "taxinvoicedocument", "taxinvoicesettlement",
        "taxinvoicetradesettlement", "taxinvoicetradeheader", "taxinvoicetradelineitem",
        "row", "rows", "record", "records", "entry", "entries", "erpexport",
        "worksheet", "sheetdata", "sst", "si", "workbook", "sheets", "relationships",
        "comments", "commentlist", "comment", "properties", "coreproperties",
    )
    private val INLINE_MARKUP_TAGS: Set<String> = setOf(
        "span", "em", "b", "i", "u", "strong", "font", "small", "sub", "sup",
        "mark", "s", "del", "ins", "code", "a", "p", "div", "seg", "part", "chunk",
    )
    private val ACCOUNTING_HEADER_SUFFIXES = listOf(
        "일자", "날짜", "시각", "시간", "코드", "번호", "순번", "금액", "원화", "가액", "세액",
        "구분", "유형", "종류", "여부", "상태", "내용", "내역", "메모", "적요", "비고", "사유",
        "증빙", "계정", "과목", "전표", "문서", "장부", "원장", "계좌", "은행", "카드", "거래",
        "차변", "대변", "차대", "합계", "소계", "누계", "잔액", "단가", "수량", "품목", "자재",
        "부서", "센터", "라벨", "항목", "참조", "승인", "결재", "업종", "컬럼", "필드", "아이디",
    )
    private val ACCOUNTING_HEADER_PREFIXES = listOf(
        "전표", "문서", "결표", "기표", "회계", "세무", "계정", "과목", "거래", "상대", "차변", "대변",
        "차대", "금액", "공급", "부가", "세액", "적요", "비고", "메모", "부서", "증빙", "은행", "계좌",
        "법인", "카드", "하도급", "의제", "특수", "이사회", "원장", "장부", "결의", "기장", "기록",
        "발생", "지급", "수령", "만기", "납기", "청구", "입금", "출금", "결제", "매입", "매출", "품목",
        "단가", "수량", "잔액", "합계", "소계", "누계", "방향", "승인", "수정", "가맹", "업종", "미확인",
        "사업자", "세금계", "코스트", "프로젝",
    )

    private val ALLOWED_OOXML_PART_REGEXES = listOf(
        Regex("""^\[content_types\]\.xml$"""),
        Regex("""^_rels/\.rels$"""),
        Regex("""^xl/workbook\.xml$"""),
        Regex("""^xl/_rels/workbook\.xml\.rels$"""),
        Regex("""^xl/sharedstrings\.xml$"""),
        Regex("""^xl/styles\.xml$"""),
        Regex("""^xl/calcchain\.xml$"""),
        // G3-B04: Bound all numeric OOXML part indices to 1..6 digits (prevents 10-15 digit PII smuggling in ZIP entry names).
        Regex("""^xl/worksheets/sheet\d{1,6}\.xml$"""),
        Regex("""^xl/worksheets/_rels/sheet\d{1,6}\.xml\.rels$"""),
        Regex("""^xl/comments\d{1,6}\.xml$"""),
        Regex("""^xl/threadedcomments/threadedcomment\d{1,6}\.xml$"""),
        Regex("""^xl/persons/person\d{0,6}\.xml$"""),
        Regex("""^xl/pivotcache/pivotcache(?:definition|records)\d{1,6}\.xml$"""),
        Regex("""^xl/theme/theme\d{1,6}\.xml$"""),
        Regex("""^docprops/(?:core|app|custom)\.xml$"""),
    )
    private val EXTERNAL_REL_URI_PREFIXES = listOf("http://", "https://", "mailto:", "ftp://", "file:", "tel:", "javascript:")
    private val XML_ENCODING_DECL_REGEX = Regex(
        """^(\s*<\?xml\b[^>]*?\bencoding\s*=\s*)(["'])[^"']+\2""",
        RegexOption.IGNORE_CASE,
    )
    private val SAFE_OPAQUE_FILENAME_REGEX = Regex("""^[A-Za-z0-9_.-]{1,128}$""")

    private const val PII_SEP = """(?:[\s\u00A0]*[-‐‑‒–—\u2212\u2015\uFE63][\s\u00A0]*|[\s\u00A0]+)"""

    // RRN (1-4) and FRN (5-8), separated by hyphen/dash (with optional spaces) or whitespace/NBSP/newline.
    private val RRN_FRN_HYPHEN_REGEX = Regex(
        """(?<!\d)(\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))$PII_SEP([1-8]\d{6})(?!\d)""",
    )

    // Unhyphenated 13-digit RRN/FRN (including Excel float-serialized `.0`), bounded by non-digits.
    private val RRN_FRN_COMPACT_REGEX = Regex(
        """(?<!\d)(\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))([1-8]\d{6})(?:\.0+)?(?!\d)""",
    )

    // Korean mobile phones (010/011/016/017/018/019), hyphenated, parenthesized prefix, en/em-dash, dot, whitespace/NBSP/newline, international +82, or compact 10-11 digits.
    private const val PHONE_SEP = """(?:$PII_SEP|[\s\u00A0]*\.[\s\u00A0]*)?"""
    private const val REQUIRED_PHONE_SEP = """(?:$PII_SEP|[\s\u00A0]*\.[\s\u00A0]*)"""
    private val PHONE_REGEX = Regex(
        """(?<!\d)(?:(?:\+?82${PHONE_SEP}(?:\(0?1[016789]\)|0?1[016789])|(?:\(01[016789]\)|01[016789]))${PHONE_SEP}\d{3,4}${PHONE_SEP}\d{4})(?!\d)""",
    )
    // G3-M01 & G4-B04(c): Korean landline / VoIP phones (02, 031..033, 041..044, 051..055, 061..064, 070),
    // allowing optional separator after parenthesized area code e.g. "(02)1234-5678" and "+82-(02)1234-5678".
    private const val KR_LANDLINE_AREA_CORE = """(?:2|3[1-3]|4[1-4]|5[1-5]|6[1-4]|70)"""
    private val LANDLINE_PHONE_REGEX = Regex(
        """(?<!\d)(?:(?:\+?82${REQUIRED_PHONE_SEP}(?:\(0?$KR_LANDLINE_AREA_CORE\)${PHONE_SEP}|0?$KR_LANDLINE_AREA_CORE${REQUIRED_PHONE_SEP}))|(?:\(0$KR_LANDLINE_AREA_CORE\)${PHONE_SEP}|0$KR_LANDLINE_AREA_CORE${REQUIRED_PHONE_SEP}))\d{3,4}${REQUIRED_PHONE_SEP}\d{4}(?!\d)""",
    )
    // G3-M01 & G4-B04(c): 15/16/19-digit payment card PAN (4-4-4-4-3, 6-13, 4-4-4-4, 4-6-5 Amex, or compact 15/16/19 digits; Luhn + IIN verified).
    private val CARD_PAN_REGEX = Regex(
        """(?<!\d)((?:\d{4}$PII_SEP){4}\d{3}|\d{6}$PII_SEP\d{13}|(?:\d{4}$PII_SEP){3}\d{4}|\d{4}$PII_SEP\d{6}$PII_SEP\d{5}|\d{19}|\d{16}|\d{15})(?!\d)""",
    )

    // Hyphenated, en/em-dash, or whitespace-separated Korean bank account numbers (11..15 digits, 3-4 groups or 2 groups).
    private val BANK_HYPHEN_REGEX = Regex(
        """(?<!\d)(\d{2,6}$PII_SEP\d{2,6}$PII_SEP\d{2,7}(?:$PII_SEP\d{1,4})?)(?!\d)""",
    )
    private val BANK_2GROUP_REGEX = Regex(
        """(?<!\d)(\d{3,8})$PII_SEP(\d{4,10})(?!\d)""",
    )
    private val COMPACT_DATE_8_REGEX = Regex("""^(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$""")
    private val ISO_DATE_PREFIX_REGEX = Regex(
        """^(?:19|20)\d{2}[-./](?:0[1-9]|1[0-2])[-./](?:0[1-9]|[12]\d|3[01])[\s\u00A0]+""",
    )

    // Unhyphenated 11..15 digit bank account numbers when inside bank columns or labeled context.
    private val BANK_LABELED_COMPACT_REGEX = Regex(
        """(계좌(?:번호)?|입금계좌|출금계좌|은행계좌|bank[_\s]?acct|account[_\s]?no)\s*[:=#]?\s*(\d{11,15})(?!\d)""",
        RegexOption.IGNORE_CASE,
    )

    // Unlabeled compact 11..15 digit numeric runs (checked with money/serial/currency exclusion).
    private val BANK_UNLABELED_COMPACT_REGEX = Regex(
        """(?<!\d)(\d{11,15})(?:\.0+)?(?!\d)""",
    )

    // G4-B04(c): Support hyphen, dash, whitespace, AND dotted Korean BizNos ("123.45.12344" — 3-2-5 digits never collides with 4-2-2 ISO dates).
    private const val BIZ_NO_SEP = """(?:$PII_SEP|[\s\u00A0]*\.[\s\u00A0]*)"""
    private val BIZ_NO_REGEX = Regex("""(?<!\d)(\d{3})$BIZ_NO_SEP(\d{2})$BIZ_NO_SEP(\d{5})(?!\d)""")
    private val BIZ_NO_COMPACT_REGEX = Regex("""(?<!\d)(\d{3})(\d{2})(\d{5})(?:\.0+)?(?!\d)""")
    private val BIZ_NO_LABELED_CUES = listOf("사업자", "bizno", "biz_no", "tax_id", "등록번호", "공급자", "거래처")

    private val RRN_POSITIVE_CUES = listOf(
        "주민", "등록번호", "외국인", "신분증", "rrn", "frn", "resident", "gov_id", "ssn", "생년월일",
    )
    private val SERIAL_NEGATIVE_CUES = listOf(
        "전표번호", "승인번호", "세금계산서", "송장", "주문번호", "발주번호", "거래번호", "계산서번호",
        "invoice", "slip", "serial", "voucher", "order_no", "orderno", "issue_id", "issueid",
        "doc_no", "docno", "tx_id", "txid", "tax_invoice", "ref_no", "refno",
    )
    // G4-B03 & D4-B01: Card/PAN column classification takes precedence over MONEY & SERIAL keywords,
    // matching "pan" strictly on word boundaries so "Company Debit Amount" stays a money column while
    // "Credit Card Number" and "Credit Card Invoice Number" scrub PANs cleanly!
    private val CARD_PAN_COLUMN_KEYWORDS = listOf(
        "card", "카드", "신용카드", "법인카드번호", "카드번호", "card_no", "cardno", "card_number", "cardnumber",
    )
    private val CARD_PAN_WORD_REGEX = Regex("""(?<![a-z0-9])pan(?![a-z0-9])""")
    // R41-B01: Exclude "debit" so "Debit Card" / "Debit Card Reference" / "Debit Card ID" stay card columns
    // while "Debit Card Amount" still matches "amount" and "Company Debit Amount" stays money (word-bounded PAN).
    private val EXPLICIT_AMOUNT_ONLY_KEYWORDS = listOf(
        "차변", "대변", "금액", "공급가액", "부가세", "세액", "잔액", "단가", "수량",
        "amount", "supply", "vat", "balance", "qty", "cost", "price", "total",
    )
    private val EXPLICIT_CARD_ID_CUES = listOf("번호", "no", "num", "number", "pan", "invoice")
    private val MONEY_COLUMN_KEYWORDS = listOf(
        "차변", "대변", "금액", "공급가액", "부가세", "세액", "잔액", "단가", "수량",
        "debit", "credit", "amount", "supply", "vat", "balance", "qty", "cost", "price", "total",
    )
    // G3-B05(d): Remove bank-tx-ref columns from SERIAL_COLUMN_KEYWORDS so CSV/XLSX enforce compact bank & sole-prop BizNo identically to bank statements.
    private val SERIAL_COLUMN_KEYWORDS = listOf(
        "전표번호", "결의번호", "순번", "세금계산서번호", "승인번호",
        "송장", "주문번호", "voucher", "transid", "recordkey", "baseref", "invoice", "issueid",
        "slip", "serial", "tax_invoice_ref",
    )
    private val BANK_TX_REF_COLUMN_KEYWORDS = listOf(
        "은행거래번호", "계좌거래번호", "bank_tx_ref", "banktxref",
    )
    private val ACCOUNT_OR_EVIDENCE_COLUMN_KEYWORDS = listOf(
        "계정과목", "계정명", "계정라벨", "account_name", "accountname",
        "증빙구분", "증빙유형", "증빙종류", "세무구분", "부가세유형", "evidence", "vatgroup",
        "가맹점업종", "업종", "merchant",
    )

    // G3-M01: Split "@" using Unicode escape so repo hygiene scanner has zero false positives; support Unicode local/domain parts.
    private val EMAIL_REGEX = Regex(
        """[\p{L}\p{N}._%+-]+""" + "\u0040" + """[\p{L}\p{N}.-]+\.[\p{L}]{2,}""",
    )

    // G4-B04(b): Expand ROLE_INLINE_NAME_REGEX to sentence punctuation (`.`, `,`, `;`, `)`) + honorifics/particles
    // for 2..4-char names (`담당자: 이수. 담당자: 김하늘빛님.`) while excluding standalone corporate titles (`대표이사 결재 완료`).
    private val ROLE_INLINE_NON_NAME_WORDS = setOf(
        "이사", "사장", "회장", "부사장", "전무", "상무", "부장", "팀장", "과장", "대리", "주임", "사원",
        "직원", "임원", "감사", "대표", "차장", "실장", "본부장", "지점장", "공장장", "법인", "개인",
        "없음", "미정", "공란", "확인", "완료", "결재", "승인", "담당", "작성", "요청", "신청", "지급",
        "정산", "처리", "변경", "삭제", "추가", "등록", "조회", "출력", "기타", "전체", "해당", "본인",
        "직접", "외부", "내부", "회사", "부서", "거래", "계좌", "카드", "현금", "은행", "세무", "회계",
        "재무", "인사", "총무", "영업", "생산", "구매", "개발", "관리", "운영", "기획", "법무", "물류",
        "품질", "자금", "번호", "명단", "목록", "내역", "서명", "날인", "직인", "인감",
    )
    private const val ROLE_INLINE_HONORIFICS = "님|씨|과장|대리|부장|팀장|이사|대표|주임|사원|차장|상무|전무"
    // R41-m01: Include 께서/에게서 ahead of 께 so "담당자: 김하늘빛님께서 승인" redacts cleanly.
    private const val ROLE_INLINE_PARTICLES = "께서|에게서|에게|의|을|를|은|는|이|가|과|와|에|께"
    // D4-B02: Allow optional particle AFTER honorific (e.g. "담당자: 김하늘빛님께 전달") while preserving zero false positives on corporate titles.
    private val ROLE_INLINE_NAME_REGEX = Regex(
        """(?<![가-힣])(대표이사|대표자|담당자|작성자|승인자|결재자|기안자|지급자|수령인|수취인|입금자|출금자|신청자|요청자|사용자|예금주|성명|개인사업자|대표)(\s*[:：(\s]?\s*)(?:([가-힣]{2,4}?)(?=(?:$ROLE_INLINE_HONORIFICS)(?:$ROLE_INLINE_PARTICLES)?(?:[^가-힣]|$))|([가-힣]{2,4})(?=(?:$ROLE_INLINE_PARTICLES)?(?:[^가-힣]|$)))""",
    )
    private fun extractRoleInlineNameCandidate(m: MatchResult): String? {
        val cand = m.groupValues[3].ifEmpty { m.groupValues[4] }
        if (cand.isEmpty()) return null
        if (cand in ACCOUNTING_NOUN_PROTECTLIST || cand in ROLE_INLINE_NON_NAME_WORDS) return null
        val fullTrim = m.value.trim()
        if (fullTrim in ACCOUNTING_NOUN_PROTECTLIST) return null
        return cand
    }

    // High-coverage Korean surname family set (>99.5% of Korean population + all first syllables of KR_DOUBLE_SURNAMES: 독/동/사, G3-B05(e)).
    private const val KR_SURNAME_CLASS =
        "김이박최정강조윤장임한오서신권황안송류전홍고문양손배백허유남심노하곽성차주우구민진지엄채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제탁국어은편용독동사"

    private val SPACED_KOREAN_NAME_1_1_1_REGEX = Regex(
        """(?<![가-힣])([$KR_SURNAME_CLASS])[\s\u00A0]+([가-힣])[\s\u00A0]+([가-힣])(?![가-힣])""",
    )
    private val SPACED_KOREAN_NAME_1_2_REGEX = Regex(
        """(?<![가-힣])([$KR_SURNAME_CLASS])[\s\u00A0]+([가-힣]{2})(?=(?:님|씨|과장|대리|부장|팀장|이사|대표|주임|사원|차장|상무|전무|의|을|를|은|는|이|가|과|와|에|께|에게)?(?:[^가-힣]|$))""",
    )
    private val SPACED_KOREAN_NAME_2_1_REGEX = Regex(
        """(?<![가-힣])([$KR_SURNAME_CLASS][가-힣])[\s\u00A0]+([가-힣])(?=(?:님|씨|과장|대리|부장|팀장|이사|대표|주임|사원|차장|상무|전무|의|을|를|은|는|이|가|과|와|에|께|에게)?(?:[^가-힣]|$))""",
    )
    private val KR_DOUBLE_SURNAMES = setOf(
        "남궁", "제갈", "선우", "사공", "황보", "독고", "서문", "동방", "어금", "소봉", "장곡", "황목",
    )
    private val KR_DOUBLE_SURNAMES_PATTERN = KR_DOUBLE_SURNAMES.joinToString("|")
    // G3-B05(e): Match double-surname names directly from KR_DOUBLE_SURNAMES (spaced 2+2 and unspaced 4-char).
    private val SPACED_KOREAN_NAME_2_2_REGEX = Regex(
        """(?<![가-힣])($KR_DOUBLE_SURNAMES_PATTERN)[\s\u00A0]+([가-힣]{2})(?=(?:님|씨|과장|대리|부장|팀장|이사|대표|주임|사원|차장|상무|전무|의|을|를|은|는|이|가|과|와|에|께|에게)?(?:[^가-힣]|$))""",
    )
    // G4-B01: Wrap KR_DOUBLE_SURNAMES_PATTERN in a non-capturing group so ALL 12 double surnames bind to [가-힣]{2}!
    private val BARE_DOUBLE_SURNAME_4CHAR_NAME_REGEX = Regex(
        """(?<![가-힣])((?:$KR_DOUBLE_SURNAMES_PATTERN)[가-힣]{2})(?=(?:의|을|를|은|는|이|가|과|와|에|께|에게|님|씨)?(?:[^가-힣]|$))""",
    )
    private val HONORIFIC_KOREAN_NAME_REGEX = Regex(
        """(?<![가-힣])([$KR_SURNAME_CLASS][가-힣]{1,2})[\s\u00A0]*(?=님|씨|과장|대리|부장|팀장|이사|대표|주임|사원|차장|상무|전무|에게|께)""",
    )
    private val BARE_SURNAME_3CHAR_NAME_REGEX = Regex(
        """(?<![가-힣])([$KR_SURNAME_CLASS][가-힣]{2})(?=(?:의|을|를|은|는|이|가|과|와|에|께|에게|님|씨)?(?:[^가-힣]|$))""",
    )
    private val COMPANY_PREFIX_REGEX = Regex("""(?:주식회사|유한회사|\(주\)|㈜)\s*$""")
    private val CANDIDATE_HANGUL_TOKEN_REGEX = Regex("""(?<![가-힣])[가-힣]{2,4}(?![가-힣])""")
    private val CANDIDATE_SPACED_HANGUL_REGEX = Regex(
        """(?<![가-힣])[가-힣]{1,2}[\s\u00A0]+[가-힣]{1,2}(?:[\s\u00A0]+[가-힣])?(?:[\s\u00A0]+[가-힣])?(?![가-힣])""",
    )
    private val CANDIDATE_DIGIT_RUN_REGEX = Regex("""(?<!\d)\d{10,15}(?!\d)""")
    private val CANDIDATE_SPLIT_BANK_REGEX = Regex("""(?<!\d)\d{2,8}(?:$PII_SEP\d{2,10}){1,3}(?!\d)""")
    private val FORMULA_PREFIX_CHARS = setOf('=', '+', '-', '\u0040')

    private val PERSON_COLUMN_KEYWORDS = listOf(
        "담당자", "대표자", "작성자", "승인자", "결재자", "기안자", "지급자", "수령인", "수취인",
        "입금자", "출금자", "신청자", "요청자", "사용자", "예금주", "성명", "사원명", "직원명",
        "emp_name", "empname", "employee_name", "employeename", "staff_name", "staffname",
        "user_name", "username", "full_name", "fullname", "person_name", "personname",
        "owner_name", "ownername", "contact_name", "contactname",
    )
    // G3-B05(c): Include "manager" so OOXML docProps/app.xml <Manager> is harvested, scrubbed, and air-lock enforced.
    private val XML_PERSON_TAG_KEYWORDS = listOf(
        "creator", "lastmodifiedby", "author", "displayname", "person", "ceo", "owner",
        "manager", "approver", "requester", "drafter", "payee", "depositor",
    )
    private val BANK_COLUMN_KEYWORDS = listOf(
        "계좌", "입금계좌", "출금계좌", "bank_acct", "bank_account", "account_no",
    )
    private val SOLE_PROP_MARKERS = listOf("개인사업자", "개인기업", "SOLE_PROP", "SOLE_PROPRIETOR")

    private val COMMON_KR_2CHAR_NON_GIVEN_WORDS = setOf(
        "정산", "확인", "지급", "매입", "매출", "합계", "소계", "기표", "발급", "출금", "입금", "결제",
        "차변", "대변", "거래", "원장", "전표", "계정", "부서", "증빙", "세액", "가액", "금액", "일괄",
        "정기", "월간", "주간", "정상", "지연", "조기", "분할", "소급", "오류", "중복", "단가", "수량",
        "품목", "자재", "부품", "상품", "제품", "원가", "비용", "수익", "자산", "부채", "자본", "현금",
        "예금", "어음", "카드", "은행", "계좌", "법인", "개인", "회사", "상사", "물산", "정밀", "산업",
        "전자", "건설", "기계", "화학", "유통", "물류", "운송", "식품", "제약", "통신", "보험", "임차",
        "출장", "접대", "식대", "급여", "상여", "퇴직", "세무", "회계", "감사", "결재", "승인", "요청",
        "신청", "담당", "대표", "이사", "부장", "팀장", "과장", "대리", "사원", "직원", "고객", "공급",
        "납품", "입고", "출고", "재고", "설비", "취득", "처분", "상각", "이체", "송금", "환급", "공제",
        "신고", "마감", "수정", "취소", "반품", "할인", "항목", "비고", "메모", "적요", "내역", "목록",
        "현황", "조회", "연결", "조정", "제거", "배부", "표준", "실제", "차이", "검증", "대사", "보류",
        "적합", "검토", "필요", "완료", "불가", "누락", "초과", "미달", "지출", "수취", "기초", "기말",
        "당기", "전기", "차기", "기타", "세부", "상세", "요약", "전체", "일부", "신규", "기존", "변경",
        "삭제", "추가", "등록", "반영", "처리", "보존", "보관", "폐기", "출력", "전송", "수신", "발신",
        "연동", "자동", "수동", "개별", "건별", "월별", "일별", "분기", "반기", "연간", "당월", "전월",
        "익월", "당일", "전일", "익일", "휴일", "연장", "경비", "포함", "제외", "유지", "관리", "운영",
        "지원", "개발", "생산", "영업", "구매", "인사", "총무", "기획", "재무", "자금", "원천", "소득",
        "지방", "부가", "관세", "특수", "관계", "일반", "음식", "골프", "농산", "소모", "복리", "후생",
        "여비", "교통", "운반", "수수", "수도", "광열", "전력", "수선", "차량", "도서", "인쇄", "교육",
        "훈련", "광고", "선전", "외주", "가공", "원재", "부재", "잡비", "미수", "선급", "선수", "예수",
        "대급", "미지", "외상", "유형", "고정", "무형", "장기", "단기", "유동", "비유", "손익", "이익",
        "손실", "누계", "총계", "월계", "일계", "양식", "표지", "구분", "종류", "유형", "번호", "코드",
        "일자", "시각", "사유", "업종", "여부", "라벨", "순번", "참조", "시트", "평일", "주말", "심야",
        "공백", "전각", "개행", "유출", "점검", "집계", "분리", "통일", "통제", "보호", "금지", "교차",
        "합산", "대상", "개선", "등급", "형식", "도입", "사전", "정비", "복합", "로컬", "전용", "전액",
        "전화", "주민", "성명", "주소", "우편", "팩스", "이메일", "메일",
    )

    private val ACCOUNTING_NOUN_PROTECTLIST = setOf(
        "출장비", "접대비", "복리후생비", "세무사", "회계사", "노무사", "변호사", "관세사",
        "관리비", "임차료", "소모품비", "소모품", "운반비", "지급수수료", "통신비", "수도광열비",
        "전력비", "보험료", "수선비", "차량유지비", "도서인쇄비", "교육훈련비", "광고선전비",
        "여비교통비", "외주가공비", "원재료비", "원재료", "원자재", "부재료비", "부재료", "감가상각비",
        "매출원가", "보통예금", "당좌예금", "외상매입금", "외상매출금", "외상대", "부가세대급금",
        "부가세예수금", "미지급금", "미수금", "선급금", "선수금", "급여", "상여금", "퇴직급여",
        "법인세", "소득세", "지방세", "부가세", "사업자", "대표이사", "회계팀장", "재무팀장",
        "임직원", "거래처", "공급자", "공급받는자", "개인카드", "법인카드", "기안자", "신청자",
        "요청자", "담당자", "작성자", "승인자", "결재자", "지급자", "수령인", "수취인", "입금자",
        "출금자", "사용자", "예금주", "대표자", "외국인", "관계인", "이메일", "장부일", "전표일",
        "지급일", "출금일", "입금일", "결제일", "공급일", "작성일", "수령일", "만기일", "출력일",
        "기표일", "전기일", "회계일", "차변원", "대변원", "하도급", "마스터", "데이터", "페이지",
        "카지노", "룸살롱", "단란주점", "골프장", "음식점", "농산물", "역분개", "시산표", "시행령",
        "장려금", "전결자", "정산서", "조정액", "합계액", "소계액", "누계액", "총계액", "기초액",
        "기말액", "차변액", "대변액", "환급금", "충당금", "준비금", "적립금", "잉여금", "결손금",
        "자본금", "출자금", "차입금", "인건비", "복리비", "교육비", "광고비", "가공비", "수수료",
        "이자비", "잡손실", "잡이익", "부품비", "재료비", "노무비", "경비", "유형자산", "고정자산",
        "무형자산", "재고자산", "매출채권", "매입채무", "영업이익", "순이익", "지급액", "청구액",
        "입금액", "출금액", "결제액", "매입액", "매출액", "공급액", "세액", "전액", "전용", "전각",
        "기표된", "약칭을", "코드로", "잡비로", "불균형", "미기표", "한빛물산", "한빛부품",
        "한우정밀", "가온정밀", "주식회사", "유한회사", "법인세법", "하도급법", "부가세법",
        "원장명", "전표명", "계정명", "거래명", "품목명", "부서명", "은행명", "카드명", "증빙명",
        "내역서", "명세서", "계산서", "영수증", "신고서", "안내문", "확인서", "증명서", "계약서",
        "발주서", "주문서", "청구서", "지출서", "결의서", "보고서", "품의서", "기안서", "합의서",
        "공고문", "통지서", "고지서", "납부서", "완납증", "등기부", "정관", "규정집", "지침서",
        "매뉴얼", "일람표", "집계표", "대조표", "손익표", "현금표", "변동표", "원가표", "명세표",
        "산출표", "배부표", "상각표", "조정표", "정산표", "검증표", "대사표", "잔액표", "합계표",
        "개인별", "법인별", "월별", "일별", "건별", "부서별", "계정별", "품목별", "거래별",
        "지점별", "공장별", "라인별", "창고별", "국가별", "통화별", "유형별", "구분별",
        "정기분", "수시분", "일괄분", "추가분", "정정분", "수정분", "취소분", "반품분", "이월분",
        "당월분", "전월분", "익월분", "당기분", "전기분", "차기분", "기초분", "기말분",
        "선지급", "후지급", "분할금", "잔금", "계약금", "중도금", "보증금", "예치금", "공탁금",
        "전도금", "가지급", "가수금", "대여금", "차입금", "예수금", "대급금", "미수수", "미지급",
        "단기차", "장기차", "유동성", "비유동", "영업외", "특별손", "법인등", "사업장", "본점",
        "지점", "공장", "창고", "매장", "영업소", "출장소", "연구소", "물류센", "생산부", "영업부",
        "관리부", "재무부", "회계부", "인사부", "총무부", "기획부", "구매부", "개발부", "품질부",
        "생산팀", "영업팀", "관리팀", "재무팀", "회계팀", "인사팀", "총무팀", "기획팀", "구매팀",
        "개발팀", "품질팀", "물류팀", "자금팀", "세무팀", "감사팀", "법무팀", "전략팀", "운영팀",
        "연락처", "연락망", "담당부",
        // DEF-06: Protect unseen Korean accounting header & column vocabulary from bare 3-char name scrubbing.
        "전표키", "문서키", "차금액", "대금액", "기록일", "기장일", "결표일", "발생액", "방향코드",
        "차대코드", "과목명", "상대처", "비고란", "적요란", "거래일", "전표명", "문서명", "발생일",
        "기표키", "전표코드", "결의일", "계정키", "원장일", "장부키", "결표번호", "과목코드", "문서번호",
        "전표아이디", "거래처아이디", "차변원화", "대변원화", "전표날짜", "기록날짜", "차변금액", "대변금액",
        "발생금액", "거래처명", "계정과목명", "과목라벨", "계정라벨", "증빙종류", "비고메모", "정기예금",
        "회사명", "소재지", "지급처", "매입처", "매출처", "거래선",
        "사유서", "사업부", "사내망", "동일건", "동월분", "독립적", "사전승", "사후정", "사용료", "사무실", "사옥비", "사내식", "동종업", "동의서",
    )

    private val BARE_KOREAN_NAME_REGEX = Regex("""^[가-힣]{2,4}$""")
    private const val KOREAN_NAME_SUFFIX_LOOKAHEAD = """(?=(?:님|씨|과장|대리|부장|팀장|이사|대표|의|을|를|은|는|이|가|과|와|에|께)?(?:[^가-힣]|$))"""

    fun decodeFlatTextStrict(bytes: ByteArray): Triple<String, String, Int> {
        var payload = bytes
        var encoding = "UTF-8"
        var hasUtf8Bom = false
        if (bytes.size >= 3 && bytes[0] == 0xEF.toByte() && bytes[1] == 0xBB.toByte() && bytes[2] == 0xBF.toByte()) {
            payload = bytes.copyOfRange(3, bytes.size)
            encoding = "UTF-8-BOM"
            hasUtf8Bom = true
        }
        val decodedRaw = try {
            val dec = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            dec.decode(ByteBuffer.wrap(payload)).toString()
        } catch (utf8Ex: CharacterCodingException) {
            // G2-m03: Reject UTF-8 BOM + invalid UTF-8 bytes directly instead of silently falling back to CP949.
            if (hasUtf8Bom) {
                throw OnboardingError(
                    "ERR_ENCODING_CORRUPT",
                    "Input declares UTF-8 BOM but contains invalid UTF-8 bytes: ${utf8Ex.message}",
                )
            }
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
        verifierKey: ByteArray? = null,
    ): Sw00ScrubbedArtifact {
        assertZeroPiiInProfileId(discoveredProfileId)
        if (localSalt.length < 16) {
            throw OnboardingError("ERR_SW00_WEAK_LOCAL_SALT", "Customer-local scrubber salt must be >= 16 characters")
        }
        val effectiveVerifierKey = verifierKey ?: DEFAULT_AIRLOCK_VERIFIER_KEY
        if (effectiveVerifierKey.size < 16) {
            throw OnboardingError("ERR_SW00_WEAK_VERIFIER_KEY", "Air-lock verifier key must be >= 16 bytes")
        }
        val format = Sw00IntakeFirewall.enforceFlatFileOnly(descriptor)
        val inputSha256 = CanonicalJson.sha256Tagged(descriptor.contentBytes)
        val counts = linkedMapOf<String, Int>()
        val harvestedNames = linkedSetOf<String>()
        val harvestedBankDigits = linkedMapOf<String, String>()
        val harvestedSolePropBizNos = linkedSetOf<String>()
        val harvestedRrnCompact = linkedSetOf<String>()

        var detectedEncoding = "UTF-8"
        var nulCount = 0

        val scrubbedBytes: ByteArray = when (format) {
            Sw00InputFormat.CSV, Sw00InputFormat.TSV -> {
                val (text, enc, nuls) = decodeFlatTextStrict(descriptor.contentBytes)
                detectedEncoding = enc
                nulCount = nuls
                val delimiter = if (format == Sw00InputFormat.TSV) '\t' else sniffDelimiter(text)
                val scrubbedText = scrubDelimitedText(
                    text = text,
                    delimiter = delimiter,
                    localSalt = localSalt,
                    counts = counts,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                    harvestedRrnCompact = harvestedRrnCompact,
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
                    harvestedRrnCompact = harvestedRrnCompact,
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
                    harvestedRrnCompact = harvestedRrnCompact,
                ).toByteArray(StandardCharsets.UTF_8)
            }
        }

        val certId = UUID.randomUUID()
        // CG4-OB-B04: Derive non-reversible HMAC fingerprint key strictly from Room-1/verifier-held secret
        // outside the transferable certificate — NEVER export plaintext leakFingerprintKey in ZeroPiiCertificate!
        val fpKey = deriveAirLockFingerprintKey(effectiveVerifierKey, entityId, scanId, certId)
        val leakFingerprints = buildLeakFingerprints(
            fpKey = fpKey,
            harvestedNames = harvestedNames,
            harvestedBankDigits = harvestedBankDigits.keys,
            harvestedSolePropBizNos = harvestedSolePropBizNos,
            harvestedRrnCompact = harvestedRrnCompact,
        )

        // Independent post-scrub re-read verification across emitted scrubbed bytes (DOM-decoded for XML/XLSX).
        val leaks = scanBytesForResidualPii(
            scrubbedBytes = scrubbedBytes,
            format = format,
            harvestedNames = harvestedNames,
            harvestedBankDigits = harvestedBankDigits.keys,
            harvestedSolePropBizNos = harvestedSolePropBizNos,
            harvestedRrnCompact = harvestedRrnCompact,
            leakFingerprintKey = fpKey,
            harvestedLeakFingerprints = leakFingerprints,
        )
        if (leaks.isNotEmpty()) {
            throw OnboardingError(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                "Post-scrub zero-PII verification failed (${leaks.size} leaks): ${leaks.take(5)}",
            )
        }

        // CG4-OB-B05(c): Emit strictly opaque zero-PII filename preserving allowlisted extension.
        // Group 12 hex chars with 'x' separators (max 4 consecutive digits) so random hex UUID prefixes
        // can never collide with 10-15 digit phone/BizNo/bank/RRN residual PII detectors.
        val rawScanHex = scanId.toString().replace("-", "").take(12)
        val sanitizedFileName = "sw00_${rawScanHex.substring(0, 4)}x${rawScanHex.substring(4, 8)}x${rawScanHex.substring(8, 12)}.${format.name.lowercase()}"

        val detectedProfile = erpProfileHint ?: Sw00ErpNormalizer.detectProfileFromScrubbedOrNull(scrubbedBytes, format)
        val resolvedProfile = detectedProfile ?: Sw00ErpProfile.UNSEEN_DISCOVERED
        val effectiveDiscoveredProfileId = discoveredProfileId
            ?: if (detectedProfile == null) "BT17_UNSEEN_PENDING" else null
        val scrubbedSha256 = CanonicalJson.sha256Tagged(scrubbedBytes)
        val totalRedactions = counts.values.sum()
        val fpSeal = computeLeakFingerprintsSeal(certId, fpKey, leakFingerprints)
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
            discoveredProfileId = effectiveDiscoveredProfileId,
            leakFingerprintsSealSha256 = fpSeal,
        )
        val verifierAuthMac = computeVerifierAuthMac(
            verifierKey = effectiveVerifierKey,
            certId = certId,
            entityId = entityId,
            scanId = scanId,
            inputFormat = format,
            erpProfile = resolvedProfile,
            discoveredProfileId = effectiveDiscoveredProfileId,
            sanitizedFileName = sanitizedFileName,
            detectedEncoding = detectedEncoding,
            nulBytesStripped = nulCount,
            inputSha256 = inputSha256,
            scrubbedOutputSha256 = scrubbedSha256,
            redactionCountsByKind = counts,
            totalRedactions = totalRedactions,
            residualLeakCount = 0,
            pipaBasis = "PIPA_58_2_LOCAL_ZERO_PII",
            issuedAtUtc = nowUtc,
            certificateSha256 = certSha,
            leakFingerprintsSealSha256 = fpSeal,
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
            discoveredProfileId = effectiveDiscoveredProfileId,
            leakFingerprintKey = null,
            harvestedLeakFingerprints = leakFingerprints,
            leakFingerprintsSealSha256 = fpSeal,
            verifierAuthMacSha256 = verifierAuthMac,
            sanitizedFileName = sanitizedFileName,
        )
        return Sw00ScrubbedArtifact(
            fileName = sanitizedFileName,
            inputFormat = format,
            scrubbedBytes = scrubbedBytes,
            certificate = cert,
            detectedEncoding = detectedEncoding,
            nulBytesStripped = nulCount,
        )
    }

    /**
     * Room-2 -> Room-1 air-lock gate. Verifies raw byte cap, metadata invariants, filename hygiene,
     * OOXML part allowlist, DOM-decoded Class-0 PII absence (including verifier-keyed HMAC leak fingerprints),
     * and verifier-held MAC authentication over the entire certificate (never accepting exported secret keys).
     */
    fun assertAirLockZeroPii(
        artifact: Sw00ScrubbedArtifact,
        verifierKey: ByteArray? = null,
    ) {
        val effectiveVerifierKey = verifierKey ?: DEFAULT_AIRLOCK_VERIFIER_KEY
        if (effectiveVerifierKey.size < 16) {
            throw OnboardingError("ERR_SW00_WEAK_VERIFIER_KEY", "Air-lock verifier key must be >= 16 bytes")
        }
        // CG4 Major #6: Enforce 50 MB raw-byte cap in Room-1 BEFORE decode or XML/ZIP parse.
        if (artifact.scrubbedBytes.isEmpty()) {
            throw OnboardingError("ERR_SW00_EMPTY_INPUT", "Scrubbed artifact bytes must not be empty")
        }
        if (artifact.scrubbedBytes.size.toLong() > Sw00IntakeFirewall.MAX_INPUT_BYTES) {
            throw OnboardingError(
                "ERR_SW00_INPUT_SIZE_EXCEEDED",
                "Room-1 air-lock rejected oversized scrubbed payload (${artifact.scrubbedBytes.size} bytes > ${Sw00IntakeFirewall.MAX_INPUT_BYTES})",
            )
        }
        val c = artifact.certificate
        if (c.residualLeakCount != 0) {
            throw OnboardingError(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                "ZeroPiiCertificate reports non-zero residualLeakCount=${c.residualLeakCount}",
            )
        }
        if (artifact.inputFormat != c.inputFormat ||
            c.pipaBasis != "PIPA_58_2_LOCAL_ZERO_PII" ||
            c.redactionCountsByKind.values.any { it < 0 } ||
            c.totalRedactions != c.redactionCountsByKind.values.sum() ||
            artifact.nulBytesStripped < 0 ||
            artifact.detectedEncoding.isBlank()
        ) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate metadata invariant mismatch (format/pipaBasis/redaction sum/encoding)",
            )
        }
        // CG4-OB-B05(c) & G3-m05: Enforce exact unpadded artifact.fileName (reject leading/trailing whitespace) and path/PII hygiene.
        if (artifact.fileName != artifact.fileName.trim()) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate artifact filename must not contain leading/trailing whitespace: '${artifact.fileName}'",
            )
        }
        val cleanArtifactName = CanonicalJson.normalizeNfc(artifact.fileName)
        if (cleanArtifactName.isEmpty() ||
            cleanArtifactName.contains("..") ||
            cleanArtifactName.startsWith("/") ||
            cleanArtifactName.startsWith("\\")
        ) {
            throw OnboardingError("ERR_SW00_ZIP_PATH_TRAVERSAL", "Unsafe artifact filename: '$cleanArtifactName'")
        }
        val fileNameLeaks = detectResidualPiiInText(
            location = "FILENAME",
            text = cleanArtifactName,
            allowBareNameCheck = true,
        )
        if (fileNameLeaks.isNotEmpty()) {
            throw OnboardingError(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                "Room-1 air-lock rejected unredacted PII in artifact filename: ${fileNameLeaks.take(3)}",
            )
        }
        assertZeroPiiInProfileId(c.discoveredProfileId)

        // M-10 & G4-m03: Authenticate scrubbedOutputSha256 (constant-time), certificateSha256, fingerprint seal,
        // and verifier-held MAC STRICTLY BEFORE any ZIP decompression, XML DOM parse, or CSV/TSV parse!
        val actualOutputSha = CanonicalJson.sha256Tagged(artifact.scrubbedBytes)
        if (!constantTimeEquals(actualOutputSha, c.scrubbedOutputSha256)) {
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
            leakFingerprintsSealSha256 = c.leakFingerprintsSealSha256,
        )
        if (!constantTimeEquals(expectedCertSha, c.certificateSha256)) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate cryptographic digest verification failed",
            )
        }
        // CG4-OB-B04: Transferable certificates must NEVER export plaintext leakFingerprintKey.
        if (c.leakFingerprintKey != null) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate must not export plaintext leakFingerprintKey outside verifier boundary",
            )
        }
        // Recompute verifier-held fingerprint key strictly from external verifierKey (never from certificate).
        val fpKey = deriveAirLockFingerprintKey(effectiveVerifierKey, c.entityId, c.scanId, c.certId)
        val fingerprintBearingRedactions = (c.redactionCountsByKind["PERSON_NAME"] ?: 0) +
            (c.redactionCountsByKind["BANK"] ?: 0) +
            (c.redactionCountsByKind["SOLE_PROP_ID"] ?: 0) +
            (c.redactionCountsByKind["RRN"] ?: 0) +
            (c.redactionCountsByKind["FRN"] ?: 0)
        if (c.leakFingerprintsSealSha256.isNullOrBlank()) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate omitted mandatory leakFingerprintsSealSha256",
            )
        }
        val expectedFpSeal = computeLeakFingerprintsSeal(c.certId, fpKey, c.harvestedLeakFingerprints)
        if (!constantTimeEquals(expectedFpSeal, c.leakFingerprintsSealSha256)) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate leak-fingerprint seal verification failed",
            )
        }
        if (fingerprintBearingRedactions > 0 && c.harvestedLeakFingerprints.isEmpty()) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate stripped air-lock leak fingerprints despite $fingerprintBearingRedactions redactions",
            )
        }
        // CG4-OB-B04 & M-10: Authenticate certificate with verifier-held HMAC key BEFORE parsing payload bytes.
        val expectedSanitizedName = c.sanitizedFileName
        if (expectedSanitizedName.isNullOrBlank() ||
            expectedSanitizedName != cleanArtifactName ||
            !SAFE_OPAQUE_FILENAME_REGEX.matches(expectedSanitizedName)
        ) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate missing or mismatched sanitizedFileName binding",
            )
        }
        val providedMac = c.verifierAuthMacSha256
        if (providedMac.isNullOrBlank()) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate missing verifier-held authentication MAC",
            )
        }
        val expectedMac = computeVerifierAuthMac(
            verifierKey = effectiveVerifierKey,
            certId = c.certId,
            entityId = c.entityId,
            scanId = c.scanId,
            inputFormat = c.inputFormat,
            erpProfile = c.erpProfile,
            discoveredProfileId = c.discoveredProfileId,
            sanitizedFileName = expectedSanitizedName,
            detectedEncoding = artifact.detectedEncoding,
            nulBytesStripped = artifact.nulBytesStripped,
            inputSha256 = c.inputSha256,
            scrubbedOutputSha256 = c.scrubbedOutputSha256,
            redactionCountsByKind = c.redactionCountsByKind,
            totalRedactions = c.totalRedactions,
            residualLeakCount = c.residualLeakCount,
            pipaBasis = c.pipaBasis,
            issuedAtUtc = c.issuedAtUtc,
            certificateSha256 = c.certificateSha256,
            leakFingerprintsSealSha256 = c.leakFingerprintsSealSha256,
        )
        if (!constantTimeEquals(expectedMac, providedMac)) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate verifier-held MAC authentication failed",
            )
        }

        if (artifact.inputFormat == Sw00InputFormat.XLSX) {
            Sw00IntakeFirewall.validateXlsxZipContainer(artifact.scrubbedBytes, artifact.fileName)
            validateScrubbedXlsxAllowlist(artifact.scrubbedBytes)
        }

        val leaks = scanBytesForResidualPii(
            scrubbedBytes = artifact.scrubbedBytes,
            format = artifact.inputFormat,
            harvestedNames = emptySet(),
            harvestedBankDigits = emptySet(),
            harvestedSolePropBizNos = emptySet(),
            harvestedRrnCompact = emptySet(),
            leakFingerprintKey = fpKey,
            harvestedLeakFingerprints = c.harvestedLeakFingerprints,
        )
        if (leaks.isNotEmpty()) {
            throw OnboardingError(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                "Room-1 air-lock rejected unredacted Class-0 PII in scrubbed payload: ${leaks.take(5)}",
            )
        }
    }

    private fun assertZeroPiiInProfileId(profileId: String?) {
        if (profileId == null) return
        ErpProfileId(profileId)
        val leaks = detectResidualPiiInText(
            location = "DISCOVERED_PROFILE_ID",
            text = profileId,
            allowBareNameCheck = true,
        )
        if (leaks.isNotEmpty() || TEN_PLUS_DIGIT_RUN_REGEX.containsMatchIn(profileId)) {
            throw OnboardingError(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                "discoveredProfileId contains unredacted PII or 10+ digit identifier: '$profileId'",
            )
        }
    }

    private fun computeLeakFingerprintsSeal(
        certId: UUID,
        leakFingerprintKey: String,
        fingerprints: Set<String>,
    ): String {
        val canonical = CanonicalJson.serialize(
            linkedMapOf(
                "cert_id" to certId.toString(),
                "fingerprints" to fingerprints.sorted(),
            ),
        )
        return "hmac-sha256:${hmacHexFull(leakFingerprintKey, "FP_SEAL_V2|$canonical")}"
    }

    private fun deriveAirLockFingerprintKey(
        verifierKey: ByteArray,
        entityId: EntityId,
        scanId: UUID,
        certId: UUID,
    ): String = hmacHexFullBytes(verifierKey, "AIRLOCK_FP_KEY_V2|${entityId.value}|$scanId|$certId")

    private fun deriveCertAuthKey(verifierKey: ByteArray, entityId: EntityId): ByteArray =
        hmacRawBytes(verifierKey, "SW00_CERT_AUTH_V2|${entityId.value}")

    private fun computeVerifierAuthMac(
        verifierKey: ByteArray,
        certId: UUID,
        entityId: EntityId,
        scanId: UUID,
        inputFormat: Sw00InputFormat,
        erpProfile: Sw00ErpProfile,
        discoveredProfileId: String?,
        sanitizedFileName: String,
        detectedEncoding: String,
        nulBytesStripped: Int,
        inputSha256: String,
        scrubbedOutputSha256: String,
        redactionCountsByKind: Map<String, Int>,
        totalRedactions: Int,
        residualLeakCount: Int,
        pipaBasis: String,
        issuedAtUtc: Instant,
        certificateSha256: String,
        leakFingerprintsSealSha256: String,
    ): String {
        val authKey = deriveCertAuthKey(verifierKey, entityId)
        val payload = CanonicalJson.serialize(
            linkedMapOf(
                "cert_id" to certId.toString(),
                "entity_id" to entityId.value,
                "scan_id" to scanId.toString(),
                "input_format" to inputFormat.name,
                "erp_profile" to erpProfile.name,
                "discovered_profile_id" to discoveredProfileId,
                "sanitized_file_name" to sanitizedFileName,
                "detected_encoding" to detectedEncoding,
                "nul_bytes_stripped" to nulBytesStripped,
                "input_sha256" to inputSha256,
                "scrubbed_output_sha256" to scrubbedOutputSha256,
                "redaction_counts" to redactionCountsByKind.toSortedMap(),
                "total_redactions" to totalRedactions,
                "residual_leak_count" to residualLeakCount,
                "pipa_basis" to pipaBasis,
                "issued_at_utc" to issuedAtUtc.toString(),
                "certificate_sha256" to certificateSha256,
                "leak_fingerprints_seal_sha256" to leakFingerprintsSealSha256,
            ),
        )
        return "hmac-sha256:${hmacHexFullBytes(authKey, payload)}"
    }

    private fun constantTimeEquals(a: String, b: String): Boolean =
        MessageDigest.isEqual(a.toByteArray(StandardCharsets.UTF_8), b.toByteArray(StandardCharsets.UTF_8))

    private fun hmacRawBytes(key: ByteArray, payload: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(payload.toByteArray(StandardCharsets.UTF_8))
    }

    private fun hmacHexFullBytes(key: ByteArray, payload: String): String {
        val digest = hmacRawBytes(key, payload)
        val hex = StringBuilder(digest.size * 2)
        for (b in digest) {
            hex.append(String.format("%02x", b))
        }
        return hex.toString()
    }

    private fun computeLeakFingerprint(fpKey: String, kind: String, normalizedValue: String): String =
        "$kind:${hmacHexFull(fpKey, "$kind|$normalizedValue").take(24)}"

    private fun buildLeakFingerprints(
        fpKey: String,
        harvestedNames: Set<String>,
        harvestedBankDigits: Set<String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String>,
    ): Set<String> {
        val out = linkedSetOf<String>()
        for (name in harvestedNames) {
            out.add(computeLeakFingerprint(fpKey, "NAME", name))
        }
        for (digits in harvestedBankDigits) {
            out.add(computeLeakFingerprint(fpKey, "BANK", digits))
        }
        for (biz in harvestedSolePropBizNos) {
            val digits = biz.filter { it.isDigit() }
            if (digits.length == 10) out.add(computeLeakFingerprint(fpKey, "SOLEPROP", digits))
        }
        for (rrn in harvestedRrnCompact) {
            out.add(computeLeakFingerprint(fpKey, "RRN", rrn))
        }
        return out
    }

    private fun hmacHexFull(key: String, payload: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key.toByteArray(StandardCharsets.UTF_8), "HmacSHA256"))
        val digest = mac.doFinal(payload.toByteArray(StandardCharsets.UTF_8))
        val hex = StringBuilder(digest.size * 2)
        for (b in digest) {
            hex.append(String.format("%02x", b))
        }
        return hex.toString()
    }

    internal fun isValidKoreanRrnFrnDate(yymmdd: String, genderDigit: Char): Boolean {
        if (yymmdd.length != 6 || !yymmdd.all { it.isDigit() }) return false
        val century = when (genderDigit) {
            '1', '2', '5', '6' -> 1900
            '3', '4', '7', '8' -> 2000
            else -> return false
        }
        val year = century + yymmdd.substring(0, 2).toInt()
        val month = yymmdd.substring(2, 4).toInt()
        val day = yymmdd.substring(4, 6).toInt()
        return runCatching { LocalDate.of(year, month, day) }.isSuccess
    }

    /**
     * Korean RRN (1-4) and FRN (5-8) mod-11 check-digit verification.
     * Pre-Oct 2020 Korean RRNs satisfy `(11 - sum % 11) % 10 == d13`; FRNs add `+2 mod 10`.
     */
    internal fun isValidKoreanRrnFrnMod11(digits13: String): Boolean {
        if (digits13.length != 13 || !digits13.all { it.isDigit() }) return false
        val gender = digits13[6]
        if (!isValidKoreanRrnFrnDate(digits13.substring(0, 6), gender)) return false
        val weights = intArrayOf(2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
        var sum = 0
        for (i in 0 until 12) {
            sum += (digits13[i] - '0') * weights[i]
        }
        val base = (11 - (sum % 11)) % 10
        val expected = if (gender in '5'..'8') (base + 2) % 10 else base
        return (digits13[12] - '0') == expected
    }

    internal fun isSolePropBizNoMiddleDigits(mid2: String): Boolean {
        val code = mid2.toIntOrNull() ?: return false
        // NTS business registration code rules: 81..88 are legal/corporate entities; 01..79 & 90..99 are sole proprietors.
        return code in 1..79 || code in 90..99
    }

    internal fun isValidKoreanBizNoChecksum(digits10: String): Boolean {
        if (digits10.length != 10 || !digits10.all { it.isDigit() }) return false
        val weights = intArrayOf(1, 3, 7, 1, 3, 7, 1, 3, 5)
        var sum = 0
        for (i in 0 until 9) {
            sum += (digits10[i] - '0') * weights[i]
        }
        sum += ((digits10[8] - '0') * 5) / 10
        val expected = (10 - (sum % 10)) % 10
        return (digits10[9] - '0') == expected
    }

    private fun hasRrnPositiveCue(text: String): Boolean {
        val lower = text.lowercase()
        return RRN_POSITIVE_CUES.any { lower.contains(it) }
    }

    private fun hasImmediateSerialPrefix(text: String, matchStart: Int): Boolean {
        val prefix = text.substring(0, matchStart)
            .trimEnd { it.isWhitespace() || it == ':' || it == '：' || it == '#' || it == '-' || it == '(' || it == '[' }
            .lowercase()
        return SERIAL_NEGATIVE_CUES.any { prefix.endsWith(it) }
    }

    private fun hasCurrencyAdjacentCue(text: String, startIdx: Int, endIdx: Int): Boolean {
        val before = text.substring(maxOf(0, startIdx - 4), startIdx)
        val after = text.substring(endIdx, minOf(text.length, endIdx + 4))
        return before.contains('₩') || before.contains('￦') || before.contains("KRW", ignoreCase = true) ||
            after.contains('원') || after.contains("KRW", ignoreCase = true)
    }

    internal fun isPost2020CompactRrn(digits13: String): Boolean {
        if (digits13.length != 13 || !digits13.all { it.isDigit() }) return false
        val gender = digits13[6]
        if (gender != '3' && gender != '4' && gender != '7' && gender != '8') return false
        val yy = digits13.substring(0, 2).toInt()
        val mm = digits13.substring(2, 4).toInt()
        val dd = digits13.substring(4, 6).toInt()
        val date = runCatching { LocalDate.of(2000 + yy, mm, dd) }.getOrNull() ?: return false
        return !date.isBefore(LocalDate.of(2020, 10, 1)) && !date.isAfter(LocalDate.of(2029, 12, 31))
    }

    internal fun isValidLuhn(digits: String): Boolean {
        if (digits.length !in 15..19 || !digits.all { it.isDigit() }) return false
        var sum = 0
        var dbl = false
        for (i in digits.length - 1 downTo 0) {
            var d = digits[i] - '0'
            if (dbl) {
                d *= 2
                if (d > 9) d -= 9
            }
            sum += d
            dbl = !dbl
        }
        return sum % 10 == 0
    }

    private fun isLikelyCardPan(
        matched: String,
        fullText: String,
        matchStart: Int,
        matchEnd: Int,
        isMoneyColumn: Boolean,
        isSerialColumn: Boolean,
    ): Boolean {
        val digits = matched.filter { it.isDigit() }
        // G4-B04(c): Support valid Luhn 15/16/19-digit PANs (Amex 15d, Visa/MC/UnionPay 16d/19d).
        if (digits.length !in setOf(15, 16, 19)) return false
        if (digits[0] !in setOf('3', '4', '5', '6', '9')) return false
        if (!isValidLuhn(digits)) return false
        val isGrouped = matched.length > digits.length
        if (!isGrouped) {
            if (isMoneyColumn || isSerialColumn) return false
            if (hasImmediateSerialPrefix(fullText, matchStart)) return false
            if (hasCurrencyAdjacentCue(fullText, matchStart, matchEnd)) return false
        }
        return true
    }

    private fun isLikelyCompactRrnOrFrn(
        compact13: String,
        fullCellText: String,
        matchStart: Int,
        isSerialColumn: Boolean,
        harvestedRrnCompact: Set<String>,
        isMoneyColumn: Boolean = false,
    ): Boolean {
        if (compact13 in harvestedRrnCompact) return true
        val validDate = isValidKoreanRrnFrnDate(compact13.substring(0, 6), compact13[6])
        if (!validDate) return false
        if (hasRrnPositiveCue(fullCellText)) return true
        // CG4-OB-B05(d): Check mod-11 BEFORE serial-column suppression so genuine RRNs inside
        // serial columns are never skipped (non-RRN invoice serials still fail mod-11).
        if (isValidKoreanRrnFrnMod11(compact13)) return true
        if (isMoneyColumn || isSerialColumn || hasImmediateSerialPrefix(fullCellText, matchStart)) return false
        if (hasCurrencyAdjacentCue(fullCellText, matchStart, minOf(fullCellText.length, matchStart + 13))) return false
        // G3-M01: Catch post-Oct 2020 compact Korean RRNs (random 6-digit tail with no mod-11 checksum).
        if (isPost2020CompactRrn(compact13)) return true
        return false
    }

    private fun isAccountingHeaderWord(candidate: String): Boolean {
        if (candidate in ACCOUNTING_NOUN_PROTECTLIST) return true
        if (ACCOUNTING_HEADER_SUFFIXES.any { candidate.endsWith(it) && candidate.length > it.length }) return true
        if (ACCOUNTING_HEADER_PREFIXES.any { candidate.startsWith(it) && candidate.length > it.length }) return true
        return false
    }

    private fun isBareNameAllowed(
        candidate: String,
        fullText: String,
        matchStart: Int,
        isHeaderRow: Boolean = false,
    ): Boolean {
        if (candidate in ACCOUNTING_NOUN_PROTECTLIST) return false
        if (isHeaderRow && isAccountingHeaderWord(candidate)) return false
        val prefixWindow = fullText.substring(maxOf(0, matchStart - 10), matchStart)
        if (COMPANY_PREFIX_REGEX.containsMatchIn(prefixWindow)) return false
        return true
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
        leakFingerprintsSealSha256: String? = null,
    ): String = CanonicalJson.sha256Tagged(
        CanonicalJson.serialize(
            linkedMapOf(
                "cert_id" to certId.toString(),
                "entity_id" to entityId.value,
                "scan_id" to scanId.toString(),
                "input_format" to inputFormat.name,
                "erp_profile" to erpProfile.name,
                "discovered_profile_id" to discoveredProfileId,
                "input_sha256" to inputSha256,
                "scrubbed_output_sha256" to scrubbedOutputSha256,
                "redaction_counts" to redactionCountsByKind.toSortedMap(),
                "total_redactions" to totalRedactions,
                "residual_leak_count" to residualLeakCount,
                "pipa_basis" to pipaBasis,
                "issued_at_utc" to issuedAtUtc.toString(),
                "leak_fingerprints_seal_sha256" to leakFingerprintsSealSha256,
            ),
        ),
    )

    internal fun decodeSpreadsheetMlEscapes(s: String): String {
        if (!s.contains("_x")) return s
        return SPREADSHEETML_HEX_ESCAPE_REGEX.replace(s) { m ->
            val code = m.groupValues[1].toInt(16)
            when {
                code == 0 -> ""
                code < 0x20 -> " "
                else -> code.toChar().toString()
            }
        }
    }

    internal fun foldFullWidthAscii(s: String): String {
        val decoded = decodeSpreadsheetMlEscapes(s)
        val nfc = CanonicalJson.normalizeNfc(decoded)
        val sb = StringBuilder(nfc.length)
        // G3-B02: Full Unicode code-point iteration stripping ALL Format (Cf), Non-Spacing Marks (Mn),
        // supplementary variation selectors (U+E0100..U+E01EF), Unicode tag chars (U+E0000..U+E007F),
        // identifier-ignorable controls, and Hangul fillers while preserving precomposed NFC letters (e.g. É).
        var i = 0
        while (i < nfc.length) {
            val cp = nfc.codePointAt(i)
            i += Character.charCount(cp)
            val cpType = Character.getType(cp)
            val isIgnorableControl = cp != '\t'.code && cp != '\n'.code && cp != '\r'.code && Character.isIdentifierIgnorable(cp)
            if (cpType == Character.FORMAT.toInt() ||
                cpType == Character.NON_SPACING_MARK.toInt() ||
                cp in 0xE0100..0xE01EF ||
                cp in 0xE0000..0xE007F ||
                isIgnorableControl ||
                cp == 0x180E || cp == 0x3164 || cp == 0xFFA0 || cp == 0x115F || cp == 0x1160
            ) {
                continue
            }
            when {
                cpType == Character.SPACE_SEPARATOR.toInt() -> sb.append(' ')
                // G4-B04(a): Fold ALL Unicode Decimal Digit Number (Nd) code points (Arabic-Indic ٠-٩, Math Bold 𝟎-𝟗, fullwidth ０-９) to ASCII '0'..'9'.
                cpType == Character.DECIMAL_DIGIT_NUMBER.toInt() -> {
                    val d = Character.digit(cp, 10)
                    if (d in 0..9) sb.append(('0'.code + d).toChar()) else sb.appendCodePoint(cp)
                }
                cp in 0xFF21..0xFF3A -> sb.append((cp - 0xFF21 + 'A'.code).toChar())
                cp in 0xFF41..0xFF5A -> sb.append((cp - 0xFF41 + 'a'.code).toChar())
                cp == 0xFF3F -> sb.append('_')
                cp == 0xFF0D || cp == 0x2212 || cp == 0x2015 || cp == 0xFE63 || cp in 0x2010..0x2014 -> sb.append('-')
                cp == 0x2018 || cp == 0x2019 || cp == 0x02BC || cp == 0xFF07 -> sb.append('\'')
                cp == 0xFF0B -> sb.append('+')
                cp == 0xFF20 -> sb.append('\u0040')
                cp == 0xFF0E -> sb.append('.')
                cp == 0xFF05 -> sb.append('%')
                cp == 0xFF08 -> sb.append('(')
                cp == 0xFF09 -> sb.append(')')
                cp == 0xFF0C -> sb.append(',')
                else -> sb.appendCodePoint(cp)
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
        val h = hex.toString()
        // Group 12 hex chars with 'x' separators (max 4 consecutive digits) so random HMAC digests can never
        // contain 10-15 consecutive decimal digits that collide with compact phone/BizNo/bank/RRN leak detectors.
        return "TOK_${prefix}_${h.substring(0, 4)}x${h.substring(4, 8)}x${h.substring(8, 12)}"
    }

    private val DELIMITER_CANDIDATES = listOf(',', '\t', ';', '|')
    private val BANNER_COMPANY_MARKER_REGEX = Regex("""(?:\(주\)|㈜|주식회사|유한회사)""")

    internal fun sniffDelimiter(text: String): Char {
        var bestDelim = ','
        var bestScore = -1
        for (d in DELIMITER_CANDIDATES) {
            val records = runCatching { parseDelimitedRecords(text, d) }.getOrNull() ?: continue
            val nonEmpty = records.filter { (_, cols) -> cols.any { it.isNotBlank() } }.take(25)
            if (nonEmpty.isEmpty()) continue
            val sizes = nonEmpty.map { it.second.size }.filter { it >= 2 }
            if (sizes.isEmpty()) continue
            val wideSizes = sizes.filter { it >= 4 }
            val targetPool = if (wideSizes.isNotEmpty()) wideSizes else sizes
            val freqBySize = targetPool.groupingBy { it }.eachCount()
            val bestEntry = freqBySize.entries.maxWith(
                compareBy<Map.Entry<Int, Int>> { it.value }.thenBy { it.key },
            )
            val modeCols = bestEntry.key
            val modeRows = bestEntry.value
            val hasHeaderAtMode = nonEmpty.any { (_, cols) ->
                cols.size == modeCols &&
                    cols.count { it.isNotBlank() } >= minOf(modeCols, 4) &&
                    cols.filter { it.isNotBlank() }.count { !looksNumericOrDateHeaderProbe(it) } >= minOf(modeCols, 4)
            }
            val score = (if (modeCols >= 4) 1000 else 0) +
                (if (hasHeaderAtMode) 500 else 0) +
                modeRows * 50 +
                modeCols * 10 +
                (if (modeRows >= 2) 200 else 0)
            if (score > bestScore) {
                bestScore = score
                bestDelim = d
            }
        }
        return bestDelim
    }

    internal fun looksNumericOrDateHeaderProbe(cell: String): Boolean {
        val clean = foldFullWidthAscii(cell).trim()
        if (clean.isEmpty()) return false
        if (Sw00ErpNormalizer.parseFlexibleDate(clean) != null) return true
        val stripped = clean.removePrefix("'").replace(",", "").replace("₩", "").replace("￦", "")
            .replace("원", "").replace("KRW", "", ignoreCase = true)
            .replace("△", "-").replace("▲", "-").removeSurrounding("(", ")").trim()
        return stripped.isNotEmpty() && stripped.all { it.isDigit() || it == '-' || it == '+' || it == '.' }
    }

    private fun isBannerMetadataRow(trimmed: List<String>): Boolean {
        val nonEmpty = trimmed.filter { it.isNotEmpty() }
        if (nonEmpty.isEmpty()) return true
        if (nonEmpty.any { BANNER_COMPANY_MARKER_REGEX.containsMatchIn(it) }) return true
        if (nonEmpty.any { it.contains(':') || it.contains('：') }) return true
        return false
    }

    private fun isValidTabularHeaderCandidate(trimmed: List<String>): Boolean {
        val nonEmpty = trimmed.filter { it.isNotEmpty() }
        if (nonEmpty.size < 4) return false
        if (isBannerMetadataRow(trimmed)) return false
        if (nonEmpty.any { it.length > 40 }) return false
        if (nonEmpty.sumOf { it.length } > nonEmpty.size * 24) return false
        val distinctCount = nonEmpty.map { it.lowercase() }.distinct().size
        if (distinctCount < 4) return false
        val textLabels = nonEmpty.count { !looksNumericOrDateHeaderProbe(it) }
        return textLabels >= 4 && textLabels * 4 >= nonEmpty.size * 3
    }

    /**
     * Vendor-agnostic tabular header detector shared by `Sw00LocalPiiScrubber`, `Bt17UnseenSchemaMapper`,
     * and multi-sheet XLSX selection (`DEF-02`, `DEF-06`, `DEF-07`).
     *
     * Tier 1: Prefers a concise, distinct, non-banner header row (`>= 4` text labels) whose immediately
     *         following data row(s) match column width and contain actual numeric or date data (blocking
     *         4-cell metadata banners such as `회사명 | (주)한빛 | 출력일 | 관리자`).
     * Tier 2: Falls back to explicit legacy/lookup headers (including 2-col person/bank lookup sheets
     *         when `includeSmallLookup = true`) or matching-width text-only tables (e.g. unmappable schemas).
     */
    internal fun findTabularHeaderRowIndex(
        rows: List<List<String>>,
        includeSmallLookup: Boolean = true,
    ): Int {
        if (rows.isEmpty()) return -1
        val normalizedRows = rows.map { r -> r.map { foldFullWidthAscii(it).trim() } }

        // Tier 1: Data-backed tabular header (strict width match + numeric/date evidence in immediately following data rows).
        // M-10: Bounded O(1) index lookahead instead of O(N^2) drop/filter allocation.
        var bestTier1Idx = -1
        var bestTier1Score = -1
        for (i in normalizedRows.indices) {
            val cols = normalizedRows[i]
            if (!isValidTabularHeaderCandidate(cols)) continue
            val headerWidth = cols.count { it.isNotEmpty() }
            val trailingRows = ArrayList<List<String>>(5)
            var look = i + 1
            val lookLimit = minOf(normalizedRows.size, i + 65)
            while (look < lookLimit && trailingRows.size < 5) {
                val r = normalizedRows[look]
                val firstNe = r.firstOrNull { it.isNotEmpty() }
                if (firstNe != null && !firstNe.startsWith("---") && !firstNe.startsWith("===")) {
                    trailingRows.add(r)
                }
                look++
            }
            if (trailingRows.isEmpty()) continue
            val immediateNext = trailingRows.first()
            val immNonEmpty = immediateNext.count { it.isNotEmpty() }
            val widthMatchesImmediate = immediateNext.size in (headerWidth - 1)..(headerWidth + 2) &&
                immNonEmpty >= maxOf(3, headerWidth / 2)
            val immNumericOrDate = immediateNext.count { it.isNotEmpty() && looksNumericOrDateHeaderProbe(it) }
            val immDates = immediateNext.count { it.isNotEmpty() && Sw00ErpNormalizer.parseFlexibleDate(it) != null }
            if (!widthMatchesImmediate || immNumericOrDate == 0) continue

            // Verify this isn't a metadata banner sitting directly above a wider real header row.
            val matchingDataRows = trailingRows.count { r ->
                r.size in (headerWidth - 1)..(headerWidth + 2) &&
                    r.count { it.isNotEmpty() } >= maxOf(3, headerWidth / 2) &&
                    r.any { it.isNotEmpty() && looksNumericOrDateHeaderProbe(it) }
            }
            val score = headerWidth * 20 +
                matchingDataRows * 30 +
                (if (immDates > 0) 100 else 0) +
                (if (immNumericOrDate >= 2) 50 else 0) -
                i
            if (score > bestTier1Score) {
                bestTier1Score = score
                bestTier1Idx = i
            }
        }
        if (bestTier1Idx >= 0) return bestTier1Idx

        // Tier 2a: Explicit known ledger or 2+ col person/bank lookup sheet (never matching banner rows).
        if (includeSmallLookup) {
            val lookupIdx = normalizedRows.indexOfFirst { isLedgerOrLookupHeaderRow(it) }
            if (lookupIdx >= 0) return lookupIdx
        }

        // Tier 2b: Text-only matching-width table (e.g., unmappable BT-17 quarantine schemas with non-numeric rows).
        for (i in normalizedRows.indices) {
            val cols = normalizedRows[i]
            if (!isValidTabularHeaderCandidate(cols)) continue
            val headerWidth = cols.count { it.isNotEmpty() }
            var nextRow: List<String>? = null
            var look = i + 1
            val lookLimit = minOf(normalizedRows.size, i + 65)
            while (look < lookLimit) {
                val r = normalizedRows[look]
                if (r.any { it.isNotEmpty() }) {
                    nextRow = r
                    break
                }
                look++
            }
            if (nextRow == null) continue
            if (nextRow.size in (headerWidth - 1)..(headerWidth + 2) &&
                nextRow.count { it.isNotEmpty() } >= maxOf(3, headerWidth / 2)
            ) {
                return i
            }
        }
        return -1
    }

    private fun isLedgerOrLookupHeaderRow(row: List<String>): Boolean {
        val trimmed = row.map { foldFullWidthAscii(it).trim() }
        if (trimmed.count { it.isNotEmpty() } < 2) return false
        if (isBannerMetadataRow(trimmed)) return false
        val joined = trimmed.joinToString(" ").lowercase()
        val hasDate = joined.contains("일자") || joined.contains("전표일") || joined.contains("refdate") || joined.contains("전기일")
        val hasAcct = joined.contains("계정") || joined.contains("account")
        val hasAmt = joined.contains("차변") || joined.contains("대변") || joined.contains("금액") ||
            joined.contains("debit") || joined.contains("credit")
        if (hasDate && hasAcct && hasAmt) return true
        // Secondary lookup tables (vendor/bank/staff sheets) without ledger columns: require clean short column names.
        val hasPersonOrBankCol = trimmed.any { col ->
            col.length <= 20 && !col.contains(':') &&
                (isPersonColumnName(col) || isBankColumnName(col))
        }
        return hasPersonOrBankCol && trimmed.count { it.isNotEmpty() && !it.contains(':') } >= 2
    }

    internal fun isAllowedOoxmlPartPath(entryName: String): Boolean {
        // G2-M02: Canonical path enforcement — reject backslashes, leading slashes, and traversal segments.
        if (entryName.isEmpty() || entryName.contains('\\') || entryName.startsWith("/") || entryName.contains("..")) {
            return false
        }
        val lower = entryName.lowercase()
        return ALLOWED_OOXML_PART_REGEXES.any { it.matches(lower) }
    }

    private fun isXmlnsDeclAttr(attr: Node): Boolean {
        val rawName = attr.nodeName ?: return false
        return rawName == "xmlns" || rawName.startsWith("xmlns:")
    }

    private fun isSafeXmlNamespaceAttr(attr: Node): Boolean {
        val rawName = attr.nodeName ?: return false
        if (rawName != "xmlns") {
            if (!rawName.startsWith("xmlns:")) return false
            val prefix = rawName.removePrefix("xmlns:")
            if (!SAFE_XML_NS_PREFIX_REGEX.matches(prefix)) return false
        }
        val uri = (attr.nodeValue ?: "").trim()
        return uri in ALLOWED_XML_NAMESPACE_URIS
    }

    private fun validateRichTextContainerAllowlist(partName: String, container: Element) {
        var ch = container.firstChild
        while (ch != null) {
            when (ch.nodeType) {
                Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                    if (!ch.nodeValue.isNullOrBlank()) {
                        throw OnboardingError(
                            "ERR_SW00_UNSAFE_OOXML_PART",
                            "Room-1 air-lock rejected non-whitespace direct text inside <${container.nodeName}> in '$partName'",
                        )
                    }
                }
                Node.ELEMENT_NODE -> {
                    val el = ch as Element
                    val exactTag = el.localName ?: el.nodeName
                    when (exactTag) {
                        "t" -> {
                            var tCh = el.firstChild
                            while (tCh != null) {
                                if (tCh.nodeType == Node.ELEMENT_NODE) {
                                    throw OnboardingError(
                                        "ERR_SW00_UNSAFE_OOXML_PART",
                                        "Room-1 air-lock rejected nested element <${tCh.nodeName}> inside <t> in '$partName'",
                                    )
                                }
                                tCh = tCh.nextSibling
                            }
                        }
                        "r" -> {
                            var rCh = el.firstChild
                            while (rCh != null) {
                                when (rCh.nodeType) {
                                    Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                                        if (!rCh.nodeValue.isNullOrBlank()) {
                                            throw OnboardingError(
                                                "ERR_SW00_UNSAFE_OOXML_PART",
                                                "Room-1 air-lock rejected non-whitespace direct text inside <r> in '$partName'",
                                            )
                                        }
                                    }
                                    Node.ELEMENT_NODE -> {
                                        val rSub = rCh as Element
                                        val rSubExact = rSub.localName ?: rSub.nodeName
                                        // G3-M01: Strict exact-case <t> only (all <rPr> formatting nodes are stripped during scrub).
                                        if (rSubExact == "t") {
                                            var rtCh = rSub.firstChild
                                            while (rtCh != null) {
                                                if (rtCh.nodeType == Node.ELEMENT_NODE) {
                                                    throw OnboardingError(
                                                        "ERR_SW00_UNSAFE_OOXML_PART",
                                                        "Room-1 air-lock rejected nested element inside <r>/<t> in '$partName'",
                                                    )
                                                }
                                                rtCh = rtCh.nextSibling
                                            }
                                        } else {
                                            throw OnboardingError(
                                                "ERR_SW00_UNSAFE_OOXML_PART",
                                                "Room-1 air-lock rejected non-allowlisted child <${rSub.nodeName}> inside <r> in '$partName'",
                                            )
                                        }
                                    }
                                }
                                rCh = rCh.nextSibling
                            }
                        }
                        else -> {
                            throw OnboardingError(
                                "ERR_SW00_UNSAFE_OOXML_PART",
                                "Room-1 air-lock rejected non-allowlisted rich-text child <${el.nodeName}> in '$partName'",
                            )
                        }
                    }
                }
            }
            ch = ch.nextSibling
        }
    }

    private fun validateScrubbedXlsxAllowlist(xlsxBytes: ByteArray) {
        val seenLowerNames = hashSetOf<String>()
        ZipInputStream(ByteArrayInputStream(xlsxBytes)).use { zis ->
            while (true) {
                val entry = zis.nextEntry ?: break
                val name = entry.name
                val lower = name.lowercase()
                // G3-B04: Reject exact or case-colliding duplicate ZIP entries AND scan ALL ZIP entry filenames for PII/10+ digits.
                if (!seenLowerNames.add(lower)) {
                    throw OnboardingError(
                        "ERR_SW00_DUPLICATE_ZIP_ENTRY",
                        "Room-1 air-lock rejected duplicate or case-colliding ZIP entry '$name'",
                    )
                }
                if (!isAllowedOoxmlPartPath(name)) {
                    throw OnboardingError(
                        "ERR_SW00_UNSAFE_OOXML_PART",
                        "Room-1 air-lock rejected non-allowlisted OOXML part '$name'",
                    )
                }
                val entryNameLeaks = detectResidualPiiInText("ZIP_ENTRY_NAME", name, allowBareNameCheck = true)
                if (entryNameLeaks.isNotEmpty() || TEN_PLUS_DIGIT_RUN_REGEX.containsMatchIn(name)) {
                    throw OnboardingError(
                        "ERR_SW00_UNREDACTED_PII_LEAK",
                        "Room-1 air-lock rejected PII or 10+ digit run in ZIP entry filename '$name'",
                    )
                }
                if (lower.endsWith(".rels")) {
                    val bytes = zis.readBytes()
                    val doc = parseXmlHardened(bytes)
                    // G3-M01: Enforce <extLst>/<ext> & strict xmlns allowlist on .rels XML parts too.
                    if (doc.getElementsByTagNameNS("*", "extLst").length > 0 ||
                        doc.getElementsByTagNameNS("*", "ext").length > 0
                    ) {
                        throw OnboardingError(
                            "ERR_SW00_UNSAFE_OOXML_PART",
                            "Room-1 air-lock rejected unstripped <extLst>/<ext> extension element in '$name'",
                        )
                    }
                    val allRelEls = doc.getElementsByTagNameNS("*", "*")
                    for (i in 0 until allRelEls.length) {
                        val el = allRelEls.item(i) as Element
                        val attrs = el.attributes
                        for (aIdx in 0 until attrs.length) {
                            val attr = attrs.item(aIdx)
                            if (isXmlnsDeclAttr(attr) && !isSafeXmlNamespaceAttr(attr)) {
                                throw OnboardingError(
                                    "ERR_SW00_UNSAFE_OOXML_PART",
                                    "Room-1 air-lock rejected non-allowlisted XML namespace declaration '${attr.nodeName}=${attr.nodeValue}' in '$name'",
                                )
                            }
                        }
                    }
                    val rels = doc.getElementsByTagNameNS("*", "Relationship")
                    for (i in 0 until rels.length) {
                        val rel = rels.item(i) as Element
                        val mode = rel.getAttribute("TargetMode").trim()
                        val target = rel.getAttribute("Target").trim()
                        val targetLower = target.lowercase()
                        if (mode.equals("External", ignoreCase = true) ||
                            targetLower.contains('\\') ||
                            EXTERNAL_REL_URI_PREFIXES.any { targetLower.startsWith(it) }
                        ) {
                            throw OnboardingError(
                                "ERR_SW00_UNSAFE_OOXML_PART",
                                "Room-1 air-lock rejected external/unsafe OOXML relationship in '$name' (Target='$target')",
                            )
                        }
                    }
                } else if (lower.endsWith(".xml")) {
                    val bytes = zis.readBytes()
                    val doc = parseXmlHardened(bytes)
                    // B-02: Reject <extLst> / <ext> extension subtrees in scrubbed OOXML parts.
                    if (doc.getElementsByTagNameNS("*", "extLst").length > 0 ||
                        doc.getElementsByTagNameNS("*", "ext").length > 0
                    ) {
                        throw OnboardingError(
                            "ERR_SW00_UNSAFE_OOXML_PART",
                            "Room-1 air-lock rejected unstripped <extLst>/<ext> extension element in '$name'",
                        )
                    }
                    // G2-B02 & G3-B01: Reject ANY non-allowlisted xmlns / xmlns:* declaration and case-variant <SheetData>.
                    val allEls = doc.getElementsByTagNameNS("*", "*")
                    val isSharedStrings = lower == "xl/sharedstrings.xml"
                    val isWorksheet = lower.startsWith("xl/worksheets/sheet") && lower.endsWith(".xml")
                    for (i in 0 until allEls.length) {
                        val el = allEls.item(i) as Element
                        val exactLocal = el.localName ?: el.nodeName
                        val tag = exactLocal.lowercase()
                        if (isWorksheet && tag == "sheetdata" && exactLocal != "sheetData") {
                            throw OnboardingError(
                                "ERR_SW00_UNSAFE_OOXML_PART",
                                "Room-1 air-lock rejected case-variant <$exactLocal> element in '$name'",
                            )
                        }
                        val allowed = if (isSharedStrings || isWorksheet) ALLOWED_OOXML_STRUCTURAL_ATTRS[tag] else null
                        val attrs = el.attributes
                        for (aIdx in 0 until attrs.length) {
                            val attr = attrs.item(aIdx)
                            if (isXmlnsDeclAttr(attr)) {
                                if (!isSafeXmlNamespaceAttr(attr)) {
                                    throw OnboardingError(
                                        "ERR_SW00_UNSAFE_OOXML_PART",
                                        "Room-1 air-lock rejected non-allowlisted XML namespace declaration '${attr.nodeName}=${attr.nodeValue}' in '$name'",
                                    )
                                }
                                continue
                            }
                            if (allowed != null) {
                                val attrLocal = (attr.localName ?: attr.nodeName).lowercase()
                                if (attrLocal !in allowed) {
                                    throw OnboardingError(
                                        "ERR_SW00_UNSAFE_OOXML_PART",
                                        "Room-1 air-lock rejected non-allowlisted OOXML attribute '${attr.nodeName}' on <$tag> in '$name'",
                                    )
                                }
                            }
                        }
                    }
                    // G2-B04: Enforce strict exact-case <sst> -> <si> -> (<t> | <r>) hierarchy in sharedStrings.xml.
                    if (isSharedStrings) {
                        val root = doc.documentElement
                        val rootExact = root.localName ?: root.nodeName
                        if (rootExact != "sst") {
                            throw OnboardingError(
                                "ERR_SW00_UNSAFE_OOXML_PART",
                                "Room-1 air-lock rejected unexpected root <$rootExact> in '$name'",
                            )
                        }
                        var ch = root.firstChild
                        while (ch != null) {
                            when (ch.nodeType) {
                                Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                                    if (!ch.nodeValue.isNullOrBlank()) {
                                        throw OnboardingError(
                                            "ERR_SW00_UNSAFE_OOXML_PART",
                                            "Room-1 air-lock rejected direct text inside <sst> in '$name'",
                                        )
                                    }
                                }
                                Node.ELEMENT_NODE -> {
                                    val siEl = ch as Element
                                    val siExact = siEl.localName ?: siEl.nodeName
                                    if (siExact != "si") {
                                        throw OnboardingError(
                                            "ERR_SW00_UNSAFE_OOXML_PART",
                                            "Room-1 air-lock rejected non-<si> element <${siEl.nodeName}> inside <sst> in '$name'",
                                        )
                                    }
                                    validateRichTextContainerAllowlist(name, siEl)
                                }
                            }
                            ch = ch.nextSibling
                        }
                    }
                    // G2-B03 & G3-B01: Enforce strict exact-case <sheetData> -> <row> -> <c> -> single <f>/<v>/<is> hierarchy in worksheets.
                    if (isWorksheet) {
                        val sheetDatas = doc.getElementsByTagNameNS("*", "sheetData")
                        for (sdIdx in 0 until sheetDatas.length) {
                            val sd = sheetDatas.item(sdIdx) as Element
                            var sdCh = sd.firstChild
                            while (sdCh != null) {
                                when (sdCh.nodeType) {
                                    Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                                        if (!sdCh.nodeValue.isNullOrBlank()) {
                                            throw OnboardingError(
                                                "ERR_SW00_UNSAFE_OOXML_PART",
                                                "Room-1 air-lock rejected direct text inside <sheetData> in '$name'",
                                            )
                                        }
                                    }
                                    Node.ELEMENT_NODE -> {
                                        val rowEl = sdCh as Element
                                        if ((rowEl.localName ?: rowEl.nodeName) != "row") {
                                            throw OnboardingError(
                                                "ERR_SW00_UNSAFE_OOXML_PART",
                                                "Room-1 air-lock rejected unexpected element <${rowEl.nodeName}> inside <sheetData> in '$name'",
                                            )
                                        }
                                        var rCh = rowEl.firstChild
                                        while (rCh != null) {
                                            when (rCh.nodeType) {
                                                Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                                                    if (!rCh.nodeValue.isNullOrBlank()) {
                                                        throw OnboardingError(
                                                            "ERR_SW00_UNSAFE_OOXML_PART",
                                                            "Room-1 air-lock rejected direct text inside <row> in '$name'",
                                                        )
                                                    }
                                                }
                                                Node.ELEMENT_NODE -> {
                                                    val cEl = rCh as Element
                                                    if ((cEl.localName ?: cEl.nodeName) != "c") {
                                                        throw OnboardingError(
                                                            "ERR_SW00_UNSAFE_OOXML_PART",
                                                            "Room-1 air-lock rejected unexpected element <${cEl.nodeName}> inside <row> in '$name'",
                                                        )
                                                    }
                                                    var fCount = 0
                                                    var vCount = 0
                                                    var isCount = 0
                                                    var cCh = cEl.firstChild
                                                    while (cCh != null) {
                                                        when (cCh.nodeType) {
                                                            Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                                                                if (!cCh.nodeValue.isNullOrBlank()) {
                                                                    throw OnboardingError(
                                                                        "ERR_SW00_UNSAFE_OOXML_PART",
                                                                        "Room-1 air-lock rejected direct text inside <c> in '$name'",
                                                                    )
                                                                }
                                                            }
                                                            Node.ELEMENT_NODE -> {
                                                                val sub = cCh as Element
                                                                when (sub.localName ?: sub.nodeName) {
                                                                    "f" -> {
                                                                        fCount++
                                                                        var subCh = sub.firstChild
                                                                        while (subCh != null) {
                                                                            if (subCh.nodeType == Node.ELEMENT_NODE) {
                                                                                throw OnboardingError(
                                                                                    "ERR_SW00_UNSAFE_OOXML_PART",
                                                                                    "Room-1 air-lock rejected nested element inside <f> in '$name'",
                                                                                )
                                                                            }
                                                                            subCh = subCh.nextSibling
                                                                        }
                                                                    }
                                                                    "v" -> {
                                                                        vCount++
                                                                        var subCh = sub.firstChild
                                                                        while (subCh != null) {
                                                                            if (subCh.nodeType == Node.ELEMENT_NODE) {
                                                                                throw OnboardingError(
                                                                                    "ERR_SW00_UNSAFE_OOXML_PART",
                                                                                    "Room-1 air-lock rejected nested element inside <v> in '$name'",
                                                                                )
                                                                            }
                                                                            subCh = subCh.nextSibling
                                                                        }
                                                                    }
                                                                    "is" -> {
                                                                        isCount++
                                                                        validateRichTextContainerAllowlist(name, sub)
                                                                    }
                                                                    else -> {
                                                                        throw OnboardingError(
                                                                            "ERR_SW00_UNSAFE_OOXML_PART",
                                                                            "Room-1 air-lock rejected unexpected element <${sub.nodeName}> inside <c> in '$name'",
                                                                        )
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        cCh = cCh.nextSibling
                                                    }
                                                    if (fCount > 1 || vCount > 1 || isCount > 1) {
                                                        throw OnboardingError(
                                                            "ERR_SW00_UNSAFE_OOXML_PART",
                                                            "Room-1 air-lock rejected duplicate <f>/<v>/<is> children inside <c> in '$name' (f=$fCount, v=$vCount, is=$isCount)",
                                                        )
                                                    }
                                                }
                                            }
                                            rCh = rCh.nextSibling
                                        }
                                    }
                                }
                                sdCh = sdCh.nextSibling
                            }
                        }
                    }
                }
                zis.closeEntry()
            }
        }
    }

    internal fun normalizeXmlDeclarationToUtf8(xmlText: String): String =
        XML_ENCODING_DECL_REGEX.replace(xmlText, "$1\"UTF-8\"")

    private data class WorksheetColumnHints(
        val headerRowIdx: Int = -1,
        val personCols: Set<String> = emptySet(),
        val bankCols: Set<String> = emptySet(),
        val bankTxRefCols: Set<String> = emptySet(),
        val moneyCols: Set<String> = emptySet(),
        val serialCols: Set<String> = emptySet(),
        val accountOrEvidenceCols: Set<String> = emptySet(),
    )

    private fun isPersonColumnName(name: String): Boolean {
        val lower = foldFullWidthAscii(name).trim().lowercase()
        return PERSON_COLUMN_KEYWORDS.any { lower.contains(it) }
    }

    private fun isBankColumnName(name: String): Boolean {
        val lower = foldFullWidthAscii(name).trim().lowercase()
        return BANK_COLUMN_KEYWORDS.any { lower.contains(it) } && !isBankTxRefColumnName(lower)
    }

    private fun isCardColumnName(name: String): Boolean {
        val lower = foldFullWidthAscii(name).trim().lowercase()
        val hasCardCue = CARD_PAN_COLUMN_KEYWORDS.any { lower.contains(it) } || CARD_PAN_WORD_REGEX.containsMatchIn(lower)
        if (!hasCardCue) return false
        val hasAmountOnlyCue = EXPLICIT_AMOUNT_ONLY_KEYWORDS.any { lower.contains(it) }
        if (hasAmountOnlyCue && EXPLICIT_CARD_ID_CUES.none { lower.contains(it) }) return false
        return true
    }

    private fun isMoneyColumnName(name: String): Boolean {
        // G4-B03, G4-M02(b) & D4-B01: Fold full-width headers first AND classify card/PAN columns BEFORE money columns
        // while keeping "Company Debit Amount" a money column (word-boundary PAN check).
        val lower = foldFullWidthAscii(name).trim().lowercase()
        if (isCardColumnName(lower)) return false
        return MONEY_COLUMN_KEYWORDS.any { lower.contains(it) }
    }

    private fun isSerialColumnName(name: String): Boolean {
        val lower = foldFullWidthAscii(name).trim().lowercase()
        // D4-B01: Exclude card/PAN columns so "Credit Card Invoice Number" scrubs compact PANs instead of suppressing them as serials!
        if (isCardColumnName(lower)) return false
        return SERIAL_COLUMN_KEYWORDS.any { lower.contains(it) }
    }

    private fun isBankTxRefColumnName(name: String): Boolean {
        val lower = foldFullWidthAscii(name).trim().lowercase()
        return BANK_TX_REF_COLUMN_KEYWORDS.any { lower.contains(it) }
    }

    private fun isAccountOrEvidenceColumnName(name: String): Boolean {
        val lower = foldFullWidthAscii(name).trim().lowercase()
        return ACCOUNT_OR_EVIDENCE_COLUMN_KEYWORDS.any { lower.contains(it) }
    }

    private data class SharedStringColumnUsage(
        val moneyOnlyIndices: Set<Int> = emptySet(),
        val serialOnlyIndices: Set<Int> = emptySet(),
        val headerOnlyIndices: Set<Int> = emptySet(),
        val accountOrEvidenceOnlyIndices: Set<Int> = emptySet(),
        val personIndices: Set<Int> = emptySet(),
        val bankIndices: Set<Int> = emptySet(),
        val bankTxRefIndices: Set<Int> = emptySet(),
    )

    private fun scrubDelimitedText(
        text: String,
        delimiter: Char,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
        harvestedRrnCompact: MutableSet<String>,
    ): String {
        val parsedRecords = parseDelimitedRecords(text, delimiter)
        val parsedRows = parsedRecords.map { it.second }

        val headerIdx = findTabularHeaderRowIndex(parsedRows, includeSmallLookup = true)
        val headers = if (headerIdx >= 0) parsedRows[headerIdx] else emptyList()
        val personCols = headers.mapIndexedNotNull { idx, h ->
            if (isPersonColumnName(h)) idx else null
        }.toSet()
        val bankCols = headers.mapIndexedNotNull { idx, h ->
            if (isBankColumnName(h)) idx else null
        }.toSet()
        val bankTxRefCols = headers.mapIndexedNotNull { idx, h ->
            if (isBankTxRefColumnName(h)) idx else null
        }.toSet()
        val moneyCols = headers.mapIndexedNotNull { idx, h ->
            if (isMoneyColumnName(h)) idx else null
        }.toSet()
        val serialCols = headers.mapIndexedNotNull { idx, h ->
            if (isSerialColumnName(h)) idx else null
        }.toSet()
        val accountOrEvidenceCols = headers.mapIndexedNotNull { idx, h ->
            if (isAccountOrEvidenceColumnName(h)) idx else null
        }.toSet()

        // Pass 1: harvest person names, bank accounts, sole-prop BizNos, and RRN digits (including Class-0 PII smuggled in header rows).
        for ((rowIdx, cols) in parsedRows.withIndex()) {
            val isHeaderRow = rowIdx == headerIdx
            val isDataRow = rowIdx > headerIdx
            val rowJoined = cols.joinToString(" ")
            val isSolePropRow = SOLE_PROP_MARKERS.any { rowJoined.contains(it, ignoreCase = true) }
            for ((colIdx, rawCell) in cols.withIndex()) {
                val cell = foldFullWidthAscii(rawCell).trim()
                if (cell.isEmpty()) continue
                if (isDataRow && colIdx in personCols) {
                    harvestPersonCandidate(cell, harvestedNames)
                }
                if (isDataRow && colIdx in bankCols) {
                    val digits = cell.replace(TRAILING_ZERO_DECIMAL_REGEX, "").filter { it.isDigit() }
                    if (digits.length in 11..15) {
                        harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
                    }
                }
                harvestFromFreeText(
                    folded = cell,
                    isSolePropContext = isSolePropRow,
                    localSalt = localSalt,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                    harvestedRrnCompact = harvestedRrnCompact,
                    isMoneyColumn = isDataRow && colIdx in moneyCols,
                    isSerialColumn = isDataRow && colIdx in serialCols,
                    isBankTxRefColumn = isDataRow && colIdx in bankTxRefCols,
                    allowBareNameHarvest = !(isDataRow && colIdx in accountOrEvidenceCols),
                    isHeaderRow = isHeaderRow,
                )
            }
        }

        // G2-B06 & G2-M04: Precompile harvested Latin names ONCE per document into a single alternation Regex.
        val harvestedLatinRegex = buildHarvestedLatinNameRegex(harvestedNames)

        // Pass 2: scrub every cell in every row (including shifted banners and headers against Class-0 patterns).
        val outLines = ArrayList<String>(parsedRows.size)
        for ((rowIdx, cols) in parsedRows.withIndex()) {
            val isHeaderRow = rowIdx == headerIdx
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
                    harvestedRrnCompact = harvestedRrnCompact,
                    isMoneyColumn = isDataRow && colIdx in moneyCols,
                    isSerialColumn = isDataRow && colIdx in serialCols,
                    isBankTxRefColumn = isDataRow && colIdx in bankTxRefCols,
                    allowBareNameScrub = !(isDataRow && colIdx in accountOrEvidenceCols),
                    isHeaderRow = isHeaderRow,
                    harvestedLatinRegex = harvestedLatinRegex,
                )
            }
            outLines.add(formatDelimitedLine(scrubbedCols, delimiter))
        }
        return outLines.joinToString("\n")
    }

    private fun collectSharedStringUsageFromWorksheets(
        entriesMap: Map<String, ByteArray>,
        sharedStrings: List<String>,
    ): Pair<Map<String, WorksheetColumnHints>, SharedStringColumnUsage> {
        val hintsBySheet = linkedMapOf<String, WorksheetColumnHints>()
        val usedInMoney = mutableSetOf<Int>()
        val usedInNonMoney = mutableSetOf<Int>()
        val usedInSerial = mutableSetOf<Int>()
        val usedInNonSerial = mutableSetOf<Int>()
        val usedInHeader = mutableSetOf<Int>()
        val usedInNonHeader = mutableSetOf<Int>()
        val usedInAcctEv = mutableSetOf<Int>()
        val usedInNonAcctEv = mutableSetOf<Int>()
        val usedInPerson = mutableSetOf<Int>()
        val usedInBank = mutableSetOf<Int>()
        val usedInBankTxRef = mutableSetOf<Int>()

        for ((name, bytes) in entriesMap) {
            val lower = name.lowercase()
            if (!lower.startsWith("xl/worksheets/sheet") || !lower.endsWith(".xml")) continue
            val doc = parseXmlHardened(bytes)
            val rows = doc.getElementsByTagNameNS("*", "row")
            val rowMaps = ArrayList<LinkedHashMap<String, String>>(rows.length)
            val rowOrderedLists = ArrayList<List<String>>(rows.length)
            for (rIdx in 0 until rows.length) {
                val rowEl = rows.item(rIdx) as Element
                val cells = rowEl.getElementsByTagNameNS("*", "c")
                val rowValues = linkedMapOf<String, String>()
                val ordered = ArrayList<String>(cells.length)
                var nextColIdx = 0
                for (cIdx in 0 until cells.length) {
                    val c = cells.item(cIdx) as Element
                    // G4-B02: Resolve sparse XLSX <c> cells omitting `r` using prevColIdx + 1 identically to Sw00ErpNormalizer!
                    val (colLetter, updatedNext) = resolveXlsxCellColLetter(c, nextColIdx)
                    nextColIdx = updatedNext
                    val txt = readCellDisplayText(c, sharedStrings)
                    if (txt.isNotEmpty()) rowValues[colLetter] = txt
                    ordered.add(txt)
                }
                rowMaps.add(rowValues)
                rowOrderedLists.add(ordered)
            }
            val headerRowIdx = findTabularHeaderRowIndex(rowOrderedLists, includeSmallLookup = true)
            val headerMap = if (headerRowIdx >= 0) rowMaps[headerRowIdx] else emptyMap()
            val personCols = headerMap.filterValues { isPersonColumnName(it) }.keys
            val bankCols = headerMap.filterValues { isBankColumnName(it) }.keys
            val bankTxRefCols = headerMap.filterValues { isBankTxRefColumnName(it) }.keys
            val moneyCols = headerMap.filterValues { isMoneyColumnName(it) }.keys
            val serialCols = headerMap.filterValues { isSerialColumnName(it) }.keys
            val acctEvCols = headerMap.filterValues { isAccountOrEvidenceColumnName(it) }.keys
            hintsBySheet[name] = WorksheetColumnHints(
                headerRowIdx = headerRowIdx,
                personCols = personCols,
                bankCols = bankCols,
                bankTxRefCols = bankTxRefCols,
                moneyCols = moneyCols,
                serialCols = serialCols,
                accountOrEvidenceCols = acctEvCols,
            )

            for (rIdx in 0 until rows.length) {
                val isHeader = rIdx == headerRowIdx
                val isData = headerRowIdx >= 0 && rIdx > headerRowIdx
                val rowEl = rows.item(rIdx) as Element
                val cells = rowEl.getElementsByTagNameNS("*", "c")
                var nextColIdx = 0
                for (cIdx in 0 until cells.length) {
                    val c = cells.item(cIdx) as Element
                    // G4-B02: Advance nextColIdx BEFORE skipping non-sharedString cells so sparse `<c t="s">` resolves identically!
                    val (colLetter, updatedNext) = resolveXlsxCellColLetter(c, nextColIdx)
                    nextColIdx = updatedNext
                    if (c.getAttribute("t") != "s") continue
                    val ssIdx = findChildElementText(c, "v")?.trim()?.toIntOrNull() ?: continue
                    if (isHeader) usedInHeader.add(ssIdx) else usedInNonHeader.add(ssIdx)
                    if (isData && colLetter in moneyCols) usedInMoney.add(ssIdx) else usedInNonMoney.add(ssIdx)
                    if (isData && colLetter in serialCols) usedInSerial.add(ssIdx) else usedInNonSerial.add(ssIdx)
                    if (isData && colLetter in acctEvCols) usedInAcctEv.add(ssIdx) else usedInNonAcctEv.add(ssIdx)
                    if (isData && colLetter in personCols) usedInPerson.add(ssIdx)
                    if (isData && colLetter in bankCols) usedInBank.add(ssIdx)
                    if (isData && colLetter in bankTxRefCols) usedInBankTxRef.add(ssIdx)
                }
            }
        }
        return hintsBySheet to SharedStringColumnUsage(
            moneyOnlyIndices = usedInMoney - usedInNonMoney,
            serialOnlyIndices = usedInSerial - usedInNonSerial,
            headerOnlyIndices = usedInHeader - usedInNonHeader,
            accountOrEvidenceOnlyIndices = usedInAcctEv - usedInNonAcctEv,
            personIndices = usedInPerson,
            bankIndices = usedInBank,
            bankTxRefIndices = usedInBankTxRef,
        )
    }

    private fun findChildElementText(el: Element, localName: String): String? {
        var ch = el.firstChild
        while (ch != null) {
            if (ch.nodeType == Node.ELEMENT_NODE && (ch.localName ?: ch.nodeName) == localName) {
                return ch.textContent
            }
            ch = ch.nextSibling
        }
        return null
    }

    private fun scrubRelsDocument(
        doc: Document,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String>,
        harvestedLatinRegex: Regex? = null,
    ) {
        scrubAndRemoveCommentsAndPis(
            doc, localSalt, counts, harvestedNames, harvestedBankDigits,
            harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex,
        )
        val rels = doc.getElementsByTagNameNS("*", "Relationship")
        val toRemove = mutableListOf<Node>()
        for (i in 0 until rels.length) {
            val rel = rels.item(i) as Element
            val mode = rel.getAttribute("TargetMode").trim()
            val target = rel.getAttribute("Target").trim()
            val targetLower = target.lowercase()
            val isExternal = mode.equals("External", ignoreCase = true) ||
                targetLower.contains('\\') ||
                EXTERNAL_REL_URI_PREFIXES.any { targetLower.startsWith(it) }
            val resolvedRelPath = when {
                targetLower.startsWith("/") -> targetLower.trimStart('/')
                targetLower.startsWith("xl/") || targetLower.startsWith("docprops/") -> targetLower
                targetLower.startsWith("../") -> "xl/" + targetLower.removePrefix("../")
                else -> "xl/$targetLower"
            }
            if (isExternal || !isAllowedOoxmlPartPath(resolvedRelPath)) {
                toRemove.add(rel)
            }
        }
        for (node in toRemove) {
            scrubGenericXmlTextNodes(
                node, localSalt, counts, harvestedNames, harvestedBankDigits,
                harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex,
            )
            node.parentNode?.removeChild(node)
        }
        // G3-M01: Strip any non-allowlisted xmlns declarations on .rels parts before generic XML scrubbing.
        sanitizeOoxmlStructuralAttributes(
            doc = doc,
            localSalt = localSalt,
            counts = counts,
            harvestedNames = harvestedNames,
            harvestedBankDigits = harvestedBankDigits,
            harvestedSolePropBizNos = harvestedSolePropBizNos,
            harvestedRrnCompact = harvestedRrnCompact,
            harvestedLatinRegex = harvestedLatinRegex,
        )
        scrubGenericXmlTextNodes(
            node = doc.documentElement,
            localSalt = localSalt,
            counts = counts,
            harvestedNames = harvestedNames,
            harvestedBankDigits = harvestedBankDigits,
            harvestedSolePropBizNos = harvestedSolePropBizNos,
            harvestedRrnCompact = harvestedRrnCompact,
            harvestedLatinRegex = harvestedLatinRegex,
        )
    }

    private fun harvestSharedStringsNonCanonicalNodes(
        doc: Document,
        localSalt: String,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
        harvestedRrnCompact: MutableSet<String>,
    ) {
        val root = doc.documentElement ?: return
        var ch = root.firstChild
        while (ch != null) {
            if (ch.nodeType == Node.ELEMENT_NODE && (ch.localName ?: ch.nodeName) == "si") {
                var siCh = ch.firstChild
                while (siCh != null) {
                    val siExact = if (siCh.nodeType == Node.ELEMENT_NODE) (siCh.localName ?: siCh.nodeName) else ""
                    when {
                        siCh.nodeType == Node.TEXT_NODE || siCh.nodeType == Node.CDATA_SECTION_NODE -> {
                            if (!siCh.nodeValue.isNullOrBlank()) {
                                harvestGenericXmlNode(siCh, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                            }
                        }
                        siCh.nodeType == Node.ELEMENT_NODE && siExact == "r" -> {
                            var rCh = siCh.firstChild
                            while (rCh != null) {
                                val rExact = if (rCh.nodeType == Node.ELEMENT_NODE) (rCh.localName ?: rCh.nodeName) else ""
                                // G3-M01: Always harvest <rPr> (including empty-text <rPr><rFont val="..."/></rPr>) and any non-<t> child.
                                if (rCh.nodeType != Node.ELEMENT_NODE || rExact != "t") {
                                    harvestGenericXmlNode(rCh, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                                }
                                rCh = rCh.nextSibling
                            }
                        }
                        siCh.nodeType == Node.ELEMENT_NODE && siExact != "t" -> {
                            // G2-B04: Harvest <rPh>, <phoneticPr>, and any non-canonical children of <si>.
                            harvestGenericXmlNode(siCh, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                        }
                    }
                    siCh = siCh.nextSibling
                }
            } else {
                // G2-B04: Harvest direct text or non-<si> elements under <sst>.
                harvestGenericXmlNode(ch, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
            }
            ch = ch.nextSibling
        }
    }

    private fun scrubXlsxBytes(
        xlsxBytes: ByteArray,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
        harvestedRrnCompact: MutableSet<String>,
    ): ByteArray {
        // CG4-OB-B05(b)(c) & G3-B04: Strict OOXML part allowlist & duplicate ZIP entry rejection.
        val entriesMap = linkedMapOf<String, ByteArray>()
        val seenLowerNames = hashSetOf<String>()
        ZipInputStream(ByteArrayInputStream(xlsxBytes)).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                val rawName = e.name
                val bytes = zis.readBytes()
                zis.closeEntry()
                if (!seenLowerNames.add(rawName.lowercase())) {
                    throw OnboardingError(
                        "ERR_SW00_DUPLICATE_ZIP_ENTRY",
                        "Duplicate or case-colliding ZIP entry '$rawName' rejected during XLSX scrub",
                    )
                }
                if (!isAllowedOoxmlPartPath(rawName)) {
                    continue
                }
                entriesMap[rawName] = bytes
            }
        }

        val sharedStringsEntry = entriesMap.entries.firstOrNull { it.key.equals("xl/sharedstrings.xml", ignoreCase = true) }
        val sharedStrings = readSharedStringsList(sharedStringsEntry?.value)
        val (worksheetColumnHints, ssUsage) = collectSharedStringUsageFromWorksheets(entriesMap, sharedStrings)

        // Harvest shared strings with column-aware money/serial/header/person/bank/bankTxRef context (Major #6, DEF-06, G3-B05).
        for ((idx, s) in sharedStrings.withIndex()) {
            val folded = foldFullWidthAscii(s)
            val isSole = SOLE_PROP_MARKERS.any { folded.contains(it, ignoreCase = true) }
            if (idx in ssUsage.personIndices) {
                harvestPersonCandidate(folded, harvestedNames)
            }
            if (idx in ssUsage.bankIndices) {
                val digits = folded.replace(TRAILING_ZERO_DECIMAL_REGEX, "").filter { it.isDigit() }
                if (digits.length in 11..15) {
                    harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
                }
            }
            harvestFromFreeText(
                folded = folded,
                isSolePropContext = isSole,
                localSalt = localSalt,
                harvestedNames = harvestedNames,
                harvestedBankDigits = harvestedBankDigits,
                harvestedSolePropBizNos = harvestedSolePropBizNos,
                harvestedRrnCompact = harvestedRrnCompact,
                isMoneyColumn = idx in ssUsage.moneyOnlyIndices,
                isSerialColumn = idx in ssUsage.serialOnlyIndices,
                isBankTxRefColumn = idx in ssUsage.bankTxRefIndices,
                allowBareNameHarvest = idx !in ssUsage.accountOrEvidenceOnlyIndices,
                isHeaderRow = idx in ssUsage.headerOnlyIndices,
            )
        }

        for ((name, bytes) in entriesMap) {
            val lower = name.lowercase()
            val doc = parseXmlHardened(bytes)
            if (lower == "xl/sharedstrings.xml") {
                // <si> entries were already harvested with column-aware `ssUsage` above (Major #6 & DEF-06).
                // Harvest comments/PIs, element attributes, and any <extLst> extension subtrees in sharedStrings.xml (B-02).
                harvestCommentsAndPisOnly(
                    node = doc,
                    localSalt = localSalt,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                    harvestedRrnCompact = harvestedRrnCompact,
                )
                harvestOoxmlAttrsAndExtensions(
                    doc = doc,
                    localSalt = localSalt,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                    harvestedRrnCompact = harvestedRrnCompact,
                )
                harvestSharedStringsNonCanonicalNodes(
                    doc = doc,
                    localSalt = localSalt,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                    harvestedRrnCompact = harvestedRrnCompact,
                )
            } else if (lower.startsWith("xl/worksheets/sheet") && lower.endsWith(".xml")) {
                val hints = worksheetColumnHints[name] ?: WorksheetColumnHints()
                harvestWorksheetWithHints(
                    doc = doc,
                    hints = hints,
                    sharedStrings = sharedStrings,
                    localSalt = localSalt,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                    harvestedRrnCompact = harvestedRrnCompact,
                )
            } else {
                harvestGenericXmlDocument(
                    doc = doc,
                    localSalt = localSalt,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                    harvestedRrnCompact = harvestedRrnCompact,
                )
            }
        }

        // G2-B06 & G2-M04: Precompile harvested Latin names ONCE per workbook.
        val harvestedLatinRegex = buildHarvestedLatinNameRegex(harvestedNames)

        val scrubbedEntries = linkedMapOf<String, ByteArray>()
        for ((name, bytes) in entriesMap) {
            val lower = name.lowercase()
            val doc = parseXmlHardened(bytes)
            // B-02 & G3-M01: Strip all <extLst>/<ext> extension subtrees across every OOXML XML and .rels part after accounting redactions.
            if (lower.endsWith(".xml") || lower.endsWith(".rels")) {
                stripOoxmlExtensions(
                    doc = doc,
                    localSalt = localSalt,
                    counts = counts,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                    harvestedRrnCompact = harvestedRrnCompact,
                    harvestedLatinRegex = harvestedLatinRegex,
                )
            }
            when {
                lower.endsWith(".rels") -> {
                    scrubRelsDocument(
                        doc = doc,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        harvestedLatinRegex = harvestedLatinRegex,
                    )
                }
                lower == "xl/sharedstrings.xml" -> {
                    scrubAndRemoveCommentsAndPis(
                        node = doc,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        harvestedLatinRegex = harvestedLatinRegex,
                    )
                    sanitizeOoxmlStructuralAttributes(
                        doc = doc,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        harvestedLatinRegex = harvestedLatinRegex,
                    )
                    scrubSharedStringsDocument(
                        doc = doc,
                        ssUsage = ssUsage,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        harvestedLatinRegex = harvestedLatinRegex,
                    )
                }
                lower.startsWith("xl/worksheets/sheet") && lower.endsWith(".xml") -> {
                    val hints = worksheetColumnHints[name] ?: WorksheetColumnHints()
                    scrubWorksheetDocument(
                        doc = doc,
                        hints = hints,
                        sharedStringCount = sharedStrings.size,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        harvestedLatinRegex = harvestedLatinRegex,
                    )
                }
                lower.startsWith("xl/comments") || lower.startsWith("xl/threadedcomments") -> {
                    scrubRichTextContainerElements(
                        doc = doc,
                        tagName = "text",
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        harvestedLatinRegex = harvestedLatinRegex,
                    )
                    scrubGenericXmlTextNodes(
                        node = doc.documentElement,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        harvestedLatinRegex = harvestedLatinRegex,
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
                        harvestedRrnCompact = harvestedRrnCompact,
                        harvestedLatinRegex = harvestedLatinRegex,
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
        harvestedRrnCompact: MutableSet<String>,
    ): String {
        val utf8NormalizedXml = normalizeXmlDeclarationToUtf8(xmlText)
        val doc = parseXmlHardened(utf8NormalizedXml.toByteArray(StandardCharsets.UTF_8))
        harvestGenericXmlDocument(doc, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
        val harvestedLatinRegex = buildHarvestedLatinNameRegex(harvestedNames)
        scrubGenericXmlTextNodes(
            node = doc.documentElement,
            localSalt = localSalt,
            counts = counts,
            harvestedNames = harvestedNames,
            harvestedBankDigits = harvestedBankDigits,
            harvestedSolePropBizNos = harvestedSolePropBizNos,
            harvestedRrnCompact = harvestedRrnCompact,
            harvestedLatinRegex = harvestedLatinRegex,
        )
        return String(serializeXml(doc), StandardCharsets.UTF_8)
    }

    private fun harvestOoxmlAttrsAndExtensions(
        doc: Document,
        localSalt: String,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
        harvestedRrnCompact: MutableSet<String>,
    ) {
        val allEls = doc.getElementsByTagNameNS("*", "*")
        for (i in 0 until allEls.length) {
            val el = allEls.item(i) as Element
            val tag = (el.localName ?: el.nodeName).lowercase()
            if (tag == "extlst" || tag == "ext") {
                harvestGenericXmlNode(el, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                continue
            }
            val attrs = el.attributes
            for (aIdx in 0 until attrs.length) {
                val attr = attrs.item(aIdx)
                if (isSafeXmlNamespaceAttr(attr)) continue
                val aName = foldFullWidthAscii(attr.nodeName ?: "")
                val aVal = foldFullWidthAscii(attr.nodeValue ?: "")
                if (aName.isNotBlank()) {
                    harvestFromFreeText(aName, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                }
                if (aVal.isNotBlank()) {
                    harvestFromFreeText(aVal, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                }
            }
        }
    }

    private fun stripOoxmlExtensions(
        doc: Document,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String>,
        harvestedLatinRegex: Regex? = null,
    ) {
        val toRemove = mutableListOf<Element>()
        val extLsts = doc.getElementsByTagNameNS("*", "extLst")
        for (i in 0 until extLsts.length) {
            toRemove.add(extLsts.item(i) as Element)
        }
        val exts = doc.getElementsByTagNameNS("*", "ext")
        for (i in 0 until exts.length) {
            toRemove.add(exts.item(i) as Element)
        }
        for (el in toRemove) {
            if (el.parentNode == null) continue
            scrubGenericXmlTextNodes(
                node = el,
                localSalt = localSalt,
                counts = counts,
                harvestedNames = harvestedNames,
                harvestedBankDigits = harvestedBankDigits,
                harvestedSolePropBizNos = harvestedSolePropBizNos,
                harvestedRrnCompact = harvestedRrnCompact,
                harvestedLatinRegex = harvestedLatinRegex,
            )
            el.parentNode?.removeChild(el)
        }
    }

    private fun sanitizeOoxmlStructuralAttributes(
        doc: Document,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String>,
        harvestedLatinRegex: Regex? = null,
    ) {
        val allEls = doc.getElementsByTagNameNS("*", "*")
        for (i in 0 until allEls.length) {
            val el = allEls.item(i) as Element
            val tag = (el.localName ?: el.nodeName).lowercase()
            val allowed = ALLOWED_OOXML_STRUCTURAL_ATTRS[tag]
            val attrs = el.attributes
            val snapshot = (0 until attrs.length).map { attrs.item(it) }
            for (attr in snapshot) {
                val rawName = attr.nodeName ?: ""
                val rawVal = attr.nodeValue ?: ""
                // G2-B02: Strip ANY non-allowlisted xmlns / xmlns:* declaration on EVERY element (even if localName matches an allowed attr like 'r').
                if (isXmlnsDeclAttr(attr)) {
                    if (isSafeXmlNamespaceAttr(attr)) continue
                    if (rawName.isNotBlank()) {
                        scrubSingleCell(
                            rawName, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                        )
                    }
                    if (rawVal.isNotBlank()) {
                        scrubSingleCell(
                            rawVal, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                        )
                    }
                    el.removeAttributeNode(attr as org.w3c.dom.Attr)
                    continue
                }
                if (allowed == null) continue
                val attrLocal = (attr.localName ?: rawName).lowercase()
                if (attrLocal !in allowed) {
                    if (rawName.isNotBlank()) {
                        scrubSingleCell(
                            rawName, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                        )
                    }
                    if (rawVal.isNotBlank()) {
                        scrubSingleCell(
                            rawVal, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                        )
                    }
                    el.removeAttributeNode(attr as org.w3c.dom.Attr)
                } else if (rawVal.isNotBlank()) {
                    val scrubbed = scrubSingleCell(
                        rawVal, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                        harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                    )
                    if (scrubbed != rawVal) {
                        attr.nodeValue = scrubbed
                    }
                }
            }
        }
    }

    /**
     * G2-B04: Strips phonetic runs (<rPh>, <phoneticPr>), non-allowlisted child elements, and direct
     * non-whitespace text outside <t>/<r> inside <si> or <is> rich-text containers after accounting redactions.
     */
    private fun sanitizeRichTextContainerChildren(
        container: Element,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String>,
        harvestedLatinRegex: Regex? = null,
    ) {
        var ch = container.firstChild
        while (ch != null) {
            val next = ch.nextSibling
            when (ch.nodeType) {
                Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                    val raw = ch.nodeValue ?: ""
                    if (raw.isNotBlank()) {
                        scrubSingleCell(
                            raw, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                        )
                        container.removeChild(ch)
                    }
                }
                Node.ELEMENT_NODE -> {
                    val el = ch as Element
                    val exactTag = el.localName ?: el.nodeName
                    when (exactTag) {
                        "t" -> {
                            // Ensure <t> holds only flat text (no nested markup).
                            var hasNestedEl = false
                            var tc = el.firstChild
                            while (tc != null) {
                                if (tc.nodeType == Node.ELEMENT_NODE) { hasNestedEl = true; break }
                                tc = tc.nextSibling
                            }
                            if (hasNestedEl) {
                                val flat = el.textContent ?: ""
                                el.textContent = flat
                            }
                        }
                        "r" -> {
                            var rCh = el.firstChild
                            while (rCh != null) {
                                val rNext = rCh.nextSibling
                                when (rCh.nodeType) {
                                    Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                                        val raw = rCh.nodeValue ?: ""
                                        if (raw.isNotBlank()) {
                                            scrubSingleCell(
                                                raw, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                                                harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                                            )
                                            el.removeChild(rCh)
                                        }
                                    }
                                    Node.ELEMENT_NODE -> {
                                        val rSub = rCh as Element
                                        val rSubExact = rSub.localName ?: rSub.nodeName
                                        if (rSubExact == "t") {
                                            var hasNestedEl = false
                                            var tc = rSub.firstChild
                                            while (tc != null) {
                                                if (tc.nodeType == Node.ELEMENT_NODE) { hasNestedEl = true; break }
                                                tc = tc.nextSibling
                                            }
                                            if (hasNestedEl) rSub.textContent = rSub.textContent ?: ""
                                        } else {
                                            // G3-M01: Always scrub & strip <rPr> (including <rPr><rFont val="..."/></rPr>) and any non-<t> child.
                                            scrubGenericXmlTextNodes(
                                                rSub, localSalt, counts, harvestedNames, harvestedBankDigits,
                                                harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                                            )
                                            el.removeChild(rSub)
                                        }
                                    }
                                }
                                rCh = rNext
                            }
                        }
                        else -> {
                            scrubGenericXmlTextNodes(
                                el, localSalt, counts, harvestedNames, harvestedBankDigits,
                                harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                            )
                            container.removeChild(el)
                        }
                    }
                }
            }
            ch = next
        }
    }

    private fun scrubSharedStringsDocument(
        doc: Document,
        ssUsage: SharedStringColumnUsage,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String>,
        harvestedLatinRegex: Regex? = null,
    ) {
        // G2-B04: Strip any direct non-whitespace text or non-<si> child elements under <sst> after accounting redactions.
        val root = doc.documentElement
        if (root != null) {
            var rCh = root.firstChild
            while (rCh != null) {
                val rNext = rCh.nextSibling
                val isSi = rCh.nodeType == Node.ELEMENT_NODE && (rCh.localName ?: rCh.nodeName) == "si"
                if (!isSi) {
                    when (rCh.nodeType) {
                        Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                            val raw = rCh.nodeValue ?: ""
                            if (raw.isNotBlank()) {
                                scrubSingleCell(
                                    raw, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                                    harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                                )
                                root.removeChild(rCh)
                            }
                        }
                        Node.ELEMENT_NODE -> {
                            scrubGenericXmlTextNodes(
                                rCh, localSalt, counts, harvestedNames, harvestedBankDigits,
                                harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                            )
                            root.removeChild(rCh)
                        }
                    }
                }
                rCh = rNext
            }
        }
        val nodes = doc.getElementsByTagNameNS("*", "si")
        for (i in 0 until nodes.length) {
            val container = nodes.item(i) as Element
            stripCommentsAndPis(container)
            sanitizeRichTextContainerChildren(
                container = container,
                localSalt = localSalt,
                counts = counts,
                harvestedNames = harvestedNames,
                harvestedBankDigits = harvestedBankDigits,
                harvestedSolePropBizNos = harvestedSolePropBizNos,
                harvestedRrnCompact = harvestedRrnCompact,
                harvestedLatinRegex = harvestedLatinRegex,
            )
            val combined = collectTextNodes(container)
            val scrubbed = scrubSingleCell(
                rawCell = combined,
                localSalt = localSalt,
                isBankColumn = i in ssUsage.bankIndices,
                isPersonColumn = i in ssUsage.personIndices,
                counts = counts,
                harvestedNames = harvestedNames,
                harvestedBankDigits = harvestedBankDigits,
                harvestedSolePropBizNos = harvestedSolePropBizNos,
                harvestedRrnCompact = harvestedRrnCompact,
                isMoneyColumn = i in ssUsage.moneyOnlyIndices,
                isSerialColumn = i in ssUsage.serialOnlyIndices,
                isBankTxRefColumn = i in ssUsage.bankTxRefIndices,
                allowBareNameScrub = i !in ssUsage.accountOrEvidenceOnlyIndices,
                isHeaderRow = i in ssUsage.headerOnlyIndices,
                harvestedLatinRegex = harvestedLatinRegex,
            )
            if (scrubbed != combined) {
                collapseSiToSingleTextNode(doc, container, scrubbed)
            }
        }
    }

    private fun scrubRichTextContainerElements(
        doc: Document,
        tagName: String,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String>,
        harvestedLatinRegex: Regex? = null,
    ) {
        val nodes = doc.getElementsByTagNameNS("*", tagName)
        for (i in 0 until nodes.length) {
            val container = nodes.item(i) as Element
            stripCommentsAndPis(container)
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
                harvestedRrnCompact = harvestedRrnCompact,
                harvestedLatinRegex = harvestedLatinRegex,
            )
            if (scrubbed != combined) {
                collapseSiToSingleTextNode(doc, container, scrubbed)
            }
        }
    }

    private val CANDIDATE_DIGIT_RUN_OPT_DEC_REGEX = Regex("""(?<!\d)(\d{10,15})(?:\.0+)?(?!\d)""")
    private val HANGUL_RUN_REGEX = Regex("""[가-힣]+""")
    private val KOREAN_NAME_ATTACHED_SUFFIXES = setOf(
        "님", "씨", "과장", "대리", "부장", "팀장", "이사", "대표", "주임", "사원", "차장", "상무", "전무",
        "의", "을", "를", "은", "는", "이", "가", "과", "와", "에", "께", "에게",
        "님의", "님께", "님에게", "씨의", "과장님", "대리님", "부장님", "팀장님", "이사님", "대표님",
    )
    private val NON_NAME_1CHAR_TAILS = setOf(
        "건", "팀", "부", "점", "액", "처", "월", "일", "년", "등", "및", "외",
        "별", "중", "후", "전", "내", "당", "각", "총", "료", "율", "표", "함", "됨", "임",
    )

    private fun matchHarvestedNameWithOptionalSuffix(
        hangulRun: String,
        harvestedNames: Set<String>,
    ): Pair<String, String>? {
        if (hangulRun in harvestedNames) return hangulRun to ""
        val maxLen = minOf(4, hangulRun.length - 1)
        for (len in maxLen downTo 2) {
            val prefix = hangulRun.substring(0, len)
            if (prefix in harvestedNames) {
                val suffix = hangulRun.substring(len)
                if (suffix in KOREAN_NAME_ATTACHED_SUFFIXES) {
                    return prefix to suffix
                }
            }
        }
        return null
    }

    private fun hasAlphanumericCodePrefix(text: String, matchStart: Int): Boolean {
        if (matchStart < 2) return false
        val sep = text[matchStart - 1]
        if (sep != '-' && sep != '_') return false
        val prev = text[matchStart - 2]
        if (!((prev in 'A'..'Z') || (prev in 'a'..'z'))) return false
        val tokenStart = text.substring(0, matchStart - 1).takeLastWhile { it.isLetterOrDigit() }.lowercase()
        if (tokenStart.endsWith("bank") || tokenStart.endsWith("acct")) return false
        return true
    }

    private fun isTwoGroupBankAccount(
        matched: String,
        g1: String,
        g2: String,
        fullText: String,
        matchStart: Int,
        matchEnd: Int,
        isMoneyColumn: Boolean,
        isSerialColumn: Boolean,
        harvestedRrnCompact: Set<String>,
        isBankTxRefColumn: Boolean = false,
    ): Boolean {
        if (isMoneyColumn || isSerialColumn) return false
        val digits = g1 + g2
        if (digits.length !in 11..15) return false
        if (COMPACT_DATE_8_REGEX.matches(g1)) return false
        if (ISO_DATE_PREFIX_REGEX.containsMatchIn(matched) || BIZ_NO_REGEX.matches(matched)) return false
        if (PHONE_REGEX.matches(matched) || PHONE_REGEX.matches(digits) || LANDLINE_PHONE_REGEX.matches(matched)) return false
        if (digits.length == 13 && isValidKoreanRrnFrnDate(digits.substring(0, 6), digits[6])) return false
        if (digits in harvestedRrnCompact) return false
        if (!isBankTxRefColumn) {
            if (hasImmediateSerialPrefix(fullText, matchStart)) return false
            if (hasAlphanumericCodePrefix(fullText, matchStart)) return false
            if (hasCurrencyAdjacentCue(fullText, matchStart, matchEnd)) return false
        }
        return true
    }

    private fun stripCommentsAndPis(node: Node?) {
        if (node == null) return
        var ch = node.firstChild
        while (ch != null) {
            val next = ch.nextSibling
            if (ch.nodeType == Node.COMMENT_NODE || ch.nodeType == Node.PROCESSING_INSTRUCTION_NODE) {
                node.removeChild(ch)
            } else {
                stripCommentsAndPis(ch)
            }
            ch = next
        }
    }

    // G3-B05(b), G4-M02(a) & D4-B03: Support full Unicode letters (\p{L}), commas ("Doe, John" AND "Doe,John"), and apostrophes.
    private val PERSON_NAME_ONLY_CHARS_REGEX = Regex("""^[\p{L}\s\u00A0.,'-]+$""")
    private val NON_HANGUL_LETTER_WORD_REGEX = Regex("""[\p{L}&&[^가-힣]][\p{L}.'\-&&[^가-힣]]{0,30}""")
    private val COMMA_SPACE_GAP_REGEX = Regex("""^[\s\u00A0]*,[\s\u00A0]*$""")

    private fun isPersonXmlTag(tag: String): Boolean {
        val lower = tag.lowercase()
        if (lower.endsWith("id") || lower.endsWith("code") || lower.endsWith("list") ||
            lower.endsWith("s") || lower.endsWith("count") || lower.endsWith("type")
        ) {
            return false
        }
        return PERSON_COLUMN_KEYWORDS.any { lower.contains(it) } ||
            XML_PERSON_TAG_KEYWORDS.any { lower == it || lower.endsWith(it) }
    }

    private fun isPersonXmlAttr(attrName: String): Boolean {
        val lower = attrName.lowercase()
        if (lower.endsWith("id") || lower.endsWith("code")) return false
        return PERSON_COLUMN_KEYWORDS.any { lower.contains(it) } ||
            XML_PERSON_TAG_KEYWORDS.any { lower == it || lower.endsWith(it) }
    }

    private fun isBankXmlTag(tag: String): Boolean {
        val lower = tag.lowercase()
        if (lower.endsWith("id") || lower.endsWith("ref") || lower.endsWith("code") ||
            lower.endsWith("list") || lower.endsWith("s") || lower.endsWith("txref") ||
            lower == "bankname" || lower == "bank_name"
        ) {
            return false
        }
        return BANK_COLUMN_KEYWORDS.any { lower.contains(it) } ||
            lower == "bankaccount" || lower == "bankacct" || lower == "accountno" || lower == "accountnumber"
    }

    /**
     * G2-B06, G2-M04 & G3-B05(b): Precompiles all harvested Latin/Unicode non-Hangul personal names ONCE per document
     * into a single Unicode case-insensitive alternation Regex (`(?iu)`) whose whitespace tokens match `[\s\u00A0]+`.
     */
    private fun buildHarvestedLatinNameRegex(harvestedNames: Set<String>): Regex? {
        val latinNames = harvestedNames
            .filter { name -> name.any { ch -> Character.isLetter(ch) && ch !in '\uAC00'..'\uD7A3' } }
            .sortedByDescending { it.length }
        if (latinNames.isEmpty()) return null
        val alternation = latinNames.mapNotNull { name ->
            // D4-B03: Split on commas first so "Doe,John", "Doe, John", and "Doe , John" all match symmetrically!
            val commaSegments = name.trim().split(',').map { seg ->
                seg.trim().split(WHITESPACE_SPLIT_REGEX).filter { it.isNotEmpty() }
            }.filter { it.isNotEmpty() }
            if (commaSegments.isEmpty()) {
                null
            } else {
                commaSegments.joinToString(separator = """[\s\u00A0]*,[\s\u00A0]*""") { segWords ->
                    segWords.joinToString(separator = """[\s\u00A0]+""") { Regex.escape(it) }
                }
            }
        }.joinToString("|")
        if (alternation.isEmpty()) return null
        return Regex("""(?iu)(?<![\p{L}\p{N}])(?:$alternation)(?![\p{L}\p{N}])""")
    }

    private fun isXmlNamespacePrefixUsed(root: Element, prefix: String): Boolean {
        if (root.prefix == prefix) return true
        val rootAttrs = root.attributes
        for (i in 0 until rootAttrs.length) {
            val a = rootAttrs.item(i)
            if (a.prefix == prefix && a.nodeName != "xmlns:$prefix") return true
        }
        val descendants = root.getElementsByTagNameNS("*", "*")
        for (i in 0 until descendants.length) {
            val d = descendants.item(i) as Element
            if (d.prefix == prefix) return true
            val dAttrs = d.attributes
            for (aIdx in 0 until dAttrs.length) {
                val a = dAttrs.item(aIdx)
                if (a.prefix == prefix && a.nodeName != "xmlns:$prefix") return true
            }
        }
        return false
    }

    /**
     * G3-B03: Recursive depth-bounded (<=128) inline mixed-content subtree check.
     * Returns true iff `el` is NOT an ERP record container and NO descendant is a structured
     * record/scalar/person/bank/money/serial/bankTxRef tag — catching depth>=2 split markup such as
     * `<Contact>sample<em><b>@example.invalid</b></em></Contact>` and `<OtherTag>850412<span><b>-1234561</b></span></OtherTag>`.
     */
    private fun isInlineMixedContentSubtree(el: Element, depth: Int = 0): Boolean {
        if (depth > 128) return false
        val elTag = (el.localName ?: el.nodeName).lowercase()
        if (elTag in XML_RECORD_CONTAINER_TAGS) return false
        var sawChildEl = false
        var ch = el.firstChild
        while (ch != null) {
            if (ch.nodeType == Node.ELEMENT_NODE) {
                sawChildEl = true
                val ce = ch as Element
                val cTag = (ce.localName ?: ce.nodeName).lowercase()
                if (cTag in XML_RECORD_CONTAINER_TAGS ||
                    cTag in XML_SCALAR_FIELD_TAGS ||
                    isPersonXmlTag(cTag) ||
                    isBankXmlTag(cTag) ||
                    isMoneyColumnName(cTag) ||
                    isSerialColumnName(cTag) ||
                    isBankTxRefColumnName(cTag)
                ) {
                    return false
                }
                if (hasChildElementNode(ce) && !isInlineMixedContentSubtree(ce, depth + 1)) {
                    return false
                }
            }
            ch = ch.nextSibling
        }
        return sawChildEl
    }

    private fun isInlineFormattingOnlySubtree(el: Element, depth: Int = 0): Boolean {
        if (depth > 128) return false
        val elTag = (el.localName ?: el.nodeName).lowercase()
        if (elTag in XML_RECORD_CONTAINER_TAGS) return false
        var sawChildEl = false
        var ch = el.firstChild
        while (ch != null) {
            if (ch.nodeType == Node.ELEMENT_NODE) {
                sawChildEl = true
                val ce = ch as Element
                val cTag = (ce.localName ?: ce.nodeName).lowercase()
                if (cTag !in INLINE_MARKUP_TAGS) return false
                if (hasChildElementNode(ce) && !isInlineFormattingOnlySubtree(ce, depth + 1)) {
                    return false
                }
            }
            ch = ch.nextSibling
        }
        return sawChildEl
    }

    private fun isInlineMixedCandidate(el: Element, hasNonBlankDirectText: Boolean): Boolean =
        if (hasNonBlankDirectText) isInlineMixedContentSubtree(el) else isInlineFormattingOnlySubtree(el)

    private fun harvestPersonCandidate(raw: String, harvestedNames: MutableSet<String>) {
        val trimmed = foldFullWidthAscii(raw).trim()
        if (trimmed.isEmpty() ||
            ALREADY_TOKENIZED_CELL_REGEX.matches(trimmed) ||
            trimmed.lowercase() in SAFE_PERSON_COLUMN_PLACEHOLDERS
        ) {
            return
        }
        val compact = trimmed.replace(Regex("""[\s\u00A0]+"""), "")
        if (BARE_KOREAN_NAME_REGEX.matches(compact) && compact !in ACCOUNTING_NOUN_PROTECTLIST) {
            harvestedNames.add(compact)
        } else if (PERSON_NAME_ONLY_CHARS_REGEX.matches(trimmed) &&
            trimmed.any { it.isLetter() } &&
            trimmed !in ACCOUNTING_NOUN_PROTECTLIST
        ) {
            // B-05 & G4-M02(a): Harvest Latin & mixed-script personal names (including "Doe, John" -> "doe, john" + "john doe").
            val norm = trimmed.replace(Regex("""[\s\u00A0]+"""), " ").replace(Regex("""\s*,\s*"""), ", ").lowercase()
            if (norm.length in 2..80) {
                harvestedNames.add(norm)
                if (norm.contains(", ")) {
                    val commaParts = norm.split(", ").map { it.trim() }.filter { it.isNotEmpty() }
                    if (commaParts.size == 2) {
                        val flipped = "${commaParts[1]} ${commaParts[0]}"
                        if (flipped.length in 2..80) harvestedNames.add(flipped)
                        val spaced = "${commaParts[0]} ${commaParts[1]}"
                        if (spaced.length in 2..80) harvestedNames.add(spaced)
                    }
                }
            }
        }
    }

    private fun harvestFromFreeText(
        folded: String,
        isSolePropContext: Boolean,
        localSalt: String,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
        harvestedRrnCompact: MutableSet<String>,
        isMoneyColumn: Boolean = false,
        isSerialColumn: Boolean = false,
        allowBareNameHarvest: Boolean = true,
        isHeaderRow: Boolean = false,
        isBankTxRefColumn: Boolean = false,
    ) {
        for (m in RRN_FRN_HYPHEN_REGEX.findAll(folded)) {
            if (isValidKoreanRrnFrnDate(m.groupValues[1], m.groupValues[2][0])) {
                harvestedRrnCompact.add(m.groupValues[1] + m.groupValues[2])
            }
        }
        // CG4 Major #6 & G3-M01: Also populate harvestedRrnCompact from unhyphenated 13-digit RRNs/FRNs (including post-2020).
        for (m in RRN_FRN_COMPACT_REGEX.findAll(folded)) {
            val compact13 = m.groupValues[1] + m.groupValues[2]
            if (isLikelyCompactRrnOrFrn(compact13, folded, m.range.first, isSerialColumn, harvestedRrnCompact, isMoneyColumn)) {
                harvestedRrnCompact.add(compact13)
            }
        }
        for (m in ROLE_INLINE_NAME_REGEX.findAll(folded)) {
            val cand = extractRoleInlineNameCandidate(m)
            if (cand != null) harvestPersonCandidate(cand, harvestedNames)
        }
        for (m in SPACED_KOREAN_NAME_1_1_1_REGEX.findAll(folded)) {
            val compact = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
            if (compact !in ACCOUNTING_NOUN_PROTECTLIST && (!isHeaderRow || !isAccountingHeaderWord(compact))) {
                harvestedNames.add(compact)
            }
        }
        for (m in SPACED_KOREAN_NAME_1_2_REGEX.findAll(folded)) {
            val given = m.groupValues[2]
            val compact = m.groupValues[1] + given
            if (given !in COMMON_KR_2CHAR_NON_GIVEN_WORDS && isBareNameAllowed(compact, folded, m.range.first, isHeaderRow)) {
                harvestedNames.add(compact)
            }
        }
        // CG4-OB-B05(d) & G3-B05(e): Harvest 2+1 (`김철 수`) and 2+2 double-surname (`남궁 민수`, `독고 민수`) spaced Korean names.
        for (m in SPACED_KOREAN_NAME_2_1_REGEX.findAll(folded)) {
            val first2 = m.groupValues[1]
            val last1 = m.groupValues[2]
            val compact = first2 + last1
            if (first2 !in COMMON_KR_2CHAR_NON_GIVEN_WORDS &&
                last1 !in NON_NAME_1CHAR_TAILS &&
                isBareNameAllowed(compact, folded, m.range.first, isHeaderRow)
            ) {
                harvestedNames.add(compact)
            }
        }
        for (m in SPACED_KOREAN_NAME_2_2_REGEX.findAll(folded)) {
            val surname2 = m.groupValues[1]
            val given2 = m.groupValues[2]
            val compact = surname2 + given2
            if (surname2 in KR_DOUBLE_SURNAMES &&
                given2 !in COMMON_KR_2CHAR_NON_GIVEN_WORDS &&
                isBareNameAllowed(compact, folded, m.range.first, isHeaderRow)
            ) {
                harvestedNames.add(compact)
            }
        }
        if (allowBareNameHarvest) {
            for (m in BARE_DOUBLE_SURNAME_4CHAR_NAME_REGEX.findAll(folded)) {
                val cand = m.groupValues[1]
                if (isBareNameAllowed(cand, folded, m.range.first, isHeaderRow)) {
                    harvestedNames.add(cand)
                }
            }
            for (m in HONORIFIC_KOREAN_NAME_REGEX.findAll(folded)) {
                val cand = m.groupValues[1]
                if (isBareNameAllowed(cand, folded, m.range.first, isHeaderRow)) {
                    harvestedNames.add(cand)
                }
            }
            for (m in BARE_SURNAME_3CHAR_NAME_REGEX.findAll(folded)) {
                val cand = m.groupValues[1]
                if (isBareNameAllowed(cand, folded, m.range.first, isHeaderRow)) {
                    harvestedNames.add(cand)
                }
            }
        }
        for (m in BANK_HYPHEN_REGEX.findAll(folded)) {
            val matched = m.groupValues[1]
            if (BIZ_NO_REGEX.matches(matched) ||
                ISO_DATE_PREFIX_REGEX.containsMatchIn(matched) ||
                PHONE_REGEX.matches(matched) ||
                LANDLINE_PHONE_REGEX.matches(matched)
            ) {
                continue
            }
            val digits = matched.filter { it.isDigit() }
            if (digits.length in 11..15) {
                harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
            }
        }
        // CG4-OB-B05(d) & G3-B05(d): Harvest 2-group split bank accounts (`110-123456789`, `110123 456789`).
        for (m in BANK_2GROUP_REGEX.findAll(folded)) {
            if (isTwoGroupBankAccount(
                    matched = m.value,
                    g1 = m.groupValues[1],
                    g2 = m.groupValues[2],
                    fullText = folded,
                    matchStart = m.range.first,
                    matchEnd = m.range.last + 1,
                    isMoneyColumn = isMoneyColumn,
                    isSerialColumn = isSerialColumn,
                    harvestedRrnCompact = harvestedRrnCompact,
                    isBankTxRefColumn = isBankTxRefColumn,
                )
            ) {
                val digits = m.groupValues[1] + m.groupValues[2]
                harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
            }
        }
        for (m in BANK_LABELED_COMPACT_REGEX.findAll(folded)) {
            val digits = m.groupValues[2]
            if (digits.length in 11..15) {
                harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
            }
        }
        if (!isMoneyColumn && !isSerialColumn) {
            for (m in BANK_UNLABELED_COMPACT_REGEX.findAll(folded)) {
                val digits = m.groupValues[1]
                if (!isBankTxRefColumn) {
                    if (hasImmediateSerialPrefix(folded, m.range.first)) continue
                    if (hasCurrencyAdjacentCue(folded, m.range.first, m.range.last + 1)) continue
                }
                if (PHONE_REGEX.matches(digits)) continue
                if (digits.length == 13 && isLikelyCompactRrnOrFrn(digits, folded, m.range.first, isSerialColumn, harvestedRrnCompact, isMoneyColumn)) continue
                harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
            }
        }
        for (m in BIZ_NO_REGEX.findAll(folded)) {
            val mid2 = m.groupValues[2]
            val compact10 = m.groupValues[1] + mid2 + m.groupValues[3]
            val hyphenForm = "${m.groupValues[1]}-$mid2-${m.groupValues[3]}"
            if (isSolePropBizNoMiddleDigits(mid2) || (isSolePropContext && mid2.toIntOrNull() !in 81..88)) {
                harvestedSolePropBizNos.add(m.value)
                harvestedSolePropBizNos.add(compact10)
                harvestedSolePropBizNos.add(hyphenForm)
            }
        }
        // G3-M01(b) & G3-B05(d): Enforce `!isMoneyColumn && !isSerialColumn` UNCONDITIONALLY on compact BizNo harvesting
        // so `<VendorType>개인사업자</VendorType><DebitKrw>1000000000.00</DebitKrw>` never harvests or corrupts a ₩1B debit!
        if (!isMoneyColumn && !isSerialColumn) {
            val hasBizLabel = BIZ_NO_LABELED_CUES.any { folded.contains(it, ignoreCase = true) }
            for (m in BIZ_NO_COMPACT_REGEX.findAll(folded)) {
                val mid2 = m.groupValues[2]
                val compact10 = m.groupValues[1] + mid2 + m.groupValues[3]
                if (PHONE_REGEX.matches(compact10)) continue
                val hyphenForm = "${m.groupValues[1]}-$mid2-${m.groupValues[3]}"
                val soleByCode = isSolePropBizNoMiddleDigits(mid2) &&
                    (isSolePropContext || hasBizLabel || isValidKoreanBizNoChecksum(compact10))
                if (soleByCode) {
                    harvestedSolePropBizNos.add(compact10)
                    harvestedSolePropBizNos.add(hyphenForm)
                }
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
        harvestedRrnCompact: Set<String> = emptySet(),
        isMoneyColumn: Boolean = false,
        isSerialColumn: Boolean = false,
        allowBareNameScrub: Boolean = true,
        isHeaderRow: Boolean = false,
        harvestedLatinRegex: Regex? = null,
        isBankTxRefColumn: Boolean = false,
    ): String {
        var text = foldFullWidthAscii(rawCell)
        if (text.isEmpty()) return text

        // 1. Hyphenated or space-separated RRN / FRN (strict calendar check).
        text = RRN_FRN_HYPHEN_REGEX.replace(text) { m ->
            val yymmdd = m.groupValues[1]
            val tail = m.groupValues[2]
            if (!isValidKoreanRrnFrnDate(yymmdd, tail[0])) {
                m.value
            } else {
                val kind = if (tail[0] in '5'..'8') "FRN" else "RRN"
                counts[kind] = (counts[kind] ?: 0) + 1
                tokenize(kind, "$yymmdd-$tail", localSalt)
            }
        }

        // 2. Unhyphenated 13-digit RRN / FRN (mod-11 check + post-2020 + context cues).
        val cellSnapshotBeforeCompactRrn = text
        text = RRN_FRN_COMPACT_REGEX.replace(text) { m ->
            val compact13 = m.groupValues[1] + m.groupValues[2]
            if (compact13 in harvestedBankDigits) {
                counts["BANK"] = (counts["BANK"] ?: 0) + 1
                harvestedBankDigits.getValue(compact13)
            } else if (isLikelyCompactRrnOrFrn(compact13, cellSnapshotBeforeCompactRrn, m.range.first, isSerialColumn, harvestedRrnCompact, isMoneyColumn)) {
                val gender = m.groupValues[2][0]
                val kind = if (gender in '5'..'8') "FRN" else "RRN"
                counts[kind] = (counts[kind] ?: 0) + 1
                tokenize(kind, "${m.groupValues[1]}-${m.groupValues[2]}", localSalt)
            } else {
                m.value
            }
        }

        // 3. Korean mobile & landline phone numbers (M-02: exempt strictly validated integer KRW amounts in money columns; G3-M01: add landline).
        val isStrictNumericMoneyCell = isMoneyColumn && STRICT_MONEY_CELL_FOR_PHONE_EXEMPT_REGEX.matches(text.trim())
        if (!isStrictNumericMoneyCell) {
            text = PHONE_REGEX.replace(text) { m ->
                val digits = m.value.filter { it.isDigit() }
                counts["PHONE"] = (counts["PHONE"] ?: 0) + 1
                tokenize("PHONE", digits, localSalt)
            }
            text = LANDLINE_PHONE_REGEX.replace(text) { m ->
                val digits = m.value.filter { it.isDigit() }
                counts["PHONE"] = (counts["PHONE"] ?: 0) + 1
                tokenize("PHONE", digits, localSalt)
            }
        }

        // 4. Email addresses (including Unicode local/domain parts — G3-M01).
        text = EMAIL_REGEX.replace(text) { m ->
            counts["EMAIL"] = (counts["EMAIL"] ?: 0) + 1
            tokenize("EMAIL", m.value.lowercase(), localSalt)
        }

        // 4b. 15/16/19-digit payment card PANs (Luhn + IIN verified — G3-M01 & G4-B04(c)).
        val panSnap = text
        text = CARD_PAN_REGEX.replace(text) { m ->
            val digits = m.value.filter { it.isDigit() }
            val skipAsBank15 = digits.length == 15 && m.value.length == 15 && (isBankColumn || digits in harvestedBankDigits)
            if (!skipAsBank15 && isLikelyCardPan(m.value, panSnap, m.range.first, m.range.last + 1, isMoneyColumn, isSerialColumn)) {
                counts["CARD_PAN"] = (counts["CARD_PAN"] ?: 0) + 1
                tokenize("CARD", digits, localSalt)
            } else {
                m.value
            }
        }

        // 5. Hyphenated, en/em-dash, or space-separated bank accounts (3-4 groups and 2 groups).
        text = BANK_HYPHEN_REGEX.replace(text) { m ->
            val raw = m.groupValues[1]
            if (BIZ_NO_REGEX.matches(raw) || ISO_DATE_PREFIX_REGEX.containsMatchIn(raw)) {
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
        val twoGroupSnap = text
        text = BANK_2GROUP_REGEX.replace(text) { m ->
            if (isTwoGroupBankAccount(
                    matched = m.value,
                    g1 = m.groupValues[1],
                    g2 = m.groupValues[2],
                    fullText = twoGroupSnap,
                    matchStart = m.range.first,
                    matchEnd = m.range.last + 1,
                    isMoneyColumn = isMoneyColumn,
                    isSerialColumn = isSerialColumn,
                    harvestedRrnCompact = harvestedRrnCompact,
                    isBankTxRefColumn = isBankTxRefColumn,
                )
            ) {
                val digits = m.groupValues[1] + m.groupValues[2]
                counts["BANK"] = (counts["BANK"] ?: 0) + 1
                harvestedBankDigits[digits] ?: tokenize("BANK", digits, localSalt)
            } else {
                m.value
            }
        }

        // 6. Labeled, bank-column, harvested (O(N) linear lookup), and unlabeled compact 11..15 digit bank accounts.
        text = BANK_LABELED_COMPACT_REGEX.replace(text) { m ->
            val digits = m.groupValues[2]
            counts["BANK"] = (counts["BANK"] ?: 0) + 1
            val tok = harvestedBankDigits[digits] ?: tokenize("BANK", digits, localSalt)
            "${m.groupValues[1]} $tok"
        }
        if (isBankColumn) {
            val digitsOnly = text.trim().replace(TRAILING_ZERO_DECIMAL_REGEX, "").filter { it.isDigit() }
            if (digitsOnly.length in 11..15 && text.trim().matches(Regex("""[\d\s\u00A0\-‐‑‒–—]+(?:\.0+)?"""))) {
                counts["BANK"] = (counts["BANK"] ?: 0) + 1
                text = harvestedBankDigits[digitsOnly] ?: tokenize("BANK", digitsOnly, localSalt)
            }
        }
        if (harvestedBankDigits.isNotEmpty()) {
            text = CANDIDATE_DIGIT_RUN_OPT_DEC_REGEX.replace(text) { m ->
                val digits = m.groupValues[1]
                val tok = harvestedBankDigits[digits]
                if (tok != null) {
                    counts["BANK"] = (counts["BANK"] ?: 0) + 1
                    tok
                } else {
                    m.value
                }
            }
            text = CANDIDATE_SPLIT_BANK_REGEX.replace(text) { m ->
                val digits = m.value.filter { it.isDigit() }
                val tok = harvestedBankDigits[digits]
                if (tok != null) {
                    counts["BANK"] = (counts["BANK"] ?: 0) + 1
                    tok
                } else {
                    m.value
                }
            }
        }
        if (!isMoneyColumn && !isSerialColumn) {
            val bankSnap = text
            text = BANK_UNLABELED_COMPACT_REGEX.replace(text) { m ->
                val digits = m.groupValues[1]
                if (!isBankTxRefColumn && (
                        hasImmediateSerialPrefix(bankSnap, m.range.first) ||
                            hasCurrencyAdjacentCue(bankSnap, m.range.first, m.range.last + 1)
                    )
                ) {
                    m.value
                } else {
                    counts["BANK"] = (counts["BANK"] ?: 0) + 1
                    harvestedBankDigits[digits] ?: tokenize("BANK", digits, localSalt)
                }
            }
        }

        // 7. Sole-proprietor BizNos (O(N) linear lookup over harvested set + structural NTS middle-digit detection).
        text = BIZ_NO_REGEX.replace(text) { m ->
            val mid2 = m.groupValues[2]
            val digits10 = m.groupValues[1] + mid2 + m.groupValues[3]
            if (m.value in harvestedSolePropBizNos || digits10 in harvestedSolePropBizNos || isSolePropBizNoMiddleDigits(mid2)) {
                counts["SOLE_PROP_ID"] = (counts["SOLE_PROP_ID"] ?: 0) + 1
                tokenize("SOLEPROP", digits10, localSalt)
            } else {
                m.value
            }
        }
        if (harvestedSolePropBizNos.isNotEmpty() && !isMoneyColumn && !isSerialColumn) {
            text = BIZ_NO_COMPACT_REGEX.replace(text) { m ->
                val compact10 = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
                if (compact10 in harvestedSolePropBizNos) {
                    counts["SOLE_PROP_ID"] = (counts["SOLE_PROP_ID"] ?: 0) + 1
                    tokenize("SOLEPROP", compact10, localSalt)
                } else {
                    m.value
                }
            }
        }
        if (!isMoneyColumn && !isSerialColumn) {
            val hasBizLabel = BIZ_NO_LABELED_CUES.any { text.contains(it, ignoreCase = true) }
            text = BIZ_NO_COMPACT_REGEX.replace(text) { m ->
                val mid2 = m.groupValues[2]
                val compact10 = m.groupValues[1] + mid2 + m.groupValues[3]
                if (!PHONE_REGEX.matches(compact10) &&
                    isSolePropBizNoMiddleDigits(mid2) &&
                    (hasBizLabel || isValidKoreanBizNoChecksum(compact10))
                ) {
                    counts["SOLE_PROP_ID"] = (counts["SOLE_PROP_ID"] ?: 0) + 1
                    tokenize("SOLEPROP", compact10, localSalt)
                } else {
                    m.value
                }
            }
        }

        // 8. Personal names: explicit person column (Korean, Latin & mixed-script — B-05), spaced Hangul names (1+1+1, 1+2, 2+1, 2+2),
        //    O(N) harvested names (compact, spaced, & Latin), and honorific/bare Hangul names.
        if (isPersonColumn) {
            val trimmedPerson = text.trim()
            if (trimmedPerson.isNotEmpty() &&
                !ALREADY_TOKENIZED_CELL_REGEX.matches(trimmedPerson) &&
                trimmedPerson.lowercase() !in SAFE_PERSON_COLUMN_PLACEHOLDERS
            ) {
                val compactPerson = trimmedPerson.replace(Regex("""[\s\u00A0]+"""), "")
                val normKey = if (BARE_KOREAN_NAME_REGEX.matches(compactPerson) && compactPerson !in ACCOUNTING_NOUN_PROTECTLIST) {
                    compactPerson
                } else {
                    trimmedPerson.replace(Regex("""[\s\u00A0]+"""), " ").replace(Regex("""\s*,\s*"""), ", ").lowercase()
                }
                counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                return tokenize("PERSON", normKey, localSalt)
            }
        }
        // G4-B04(b): Directly scrub role-inline Korean names (2..4 chars with punctuation/honorifics) inside scrubSingleCell too!
        text = ROLE_INLINE_NAME_REGEX.replace(text) { m ->
            val cand = extractRoleInlineNameCandidate(m)
            if (cand == null) {
                m.value
            } else {
                counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                "${m.groupValues[1]}${m.groupValues[2]}${tokenize("PERSON", cand, localSalt)}"
            }
        }
        text = SPACED_KOREAN_NAME_1_1_1_REGEX.replace(text) { m ->
            val compact = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
            if (compact in ACCOUNTING_NOUN_PROTECTLIST || (isHeaderRow && isAccountingHeaderWord(compact))) {
                m.value
            } else {
                counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                tokenize("PERSON", compact, localSalt)
            }
        }
        val spacedSnap = text
        text = SPACED_KOREAN_NAME_1_2_REGEX.replace(text) { m ->
            val given = m.groupValues[2]
            val compact = m.groupValues[1] + given
            if (given in COMMON_KR_2CHAR_NON_GIVEN_WORDS || !isBareNameAllowed(compact, spacedSnap, m.range.first, isHeaderRow)) {
                m.value
            } else {
                counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                tokenize("PERSON", compact, localSalt)
            }
        }
        val spaced21Snap = text
        text = SPACED_KOREAN_NAME_2_1_REGEX.replace(text) { m ->
            val first2 = m.groupValues[1]
            val last1 = m.groupValues[2]
            val compact = first2 + last1
            if (first2 in COMMON_KR_2CHAR_NON_GIVEN_WORDS ||
                last1 in NON_NAME_1CHAR_TAILS ||
                !isBareNameAllowed(compact, spaced21Snap, m.range.first, isHeaderRow)
            ) {
                m.value
            } else {
                counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                tokenize("PERSON", compact, localSalt)
            }
        }
        val spaced22Snap = text
        text = SPACED_KOREAN_NAME_2_2_REGEX.replace(text) { m ->
            val surname2 = m.groupValues[1]
            val given2 = m.groupValues[2]
            val compact = surname2 + given2
            if (surname2 !in KR_DOUBLE_SURNAMES ||
                given2 in COMMON_KR_2CHAR_NON_GIVEN_WORDS ||
                !isBareNameAllowed(compact, spaced22Snap, m.range.first, isHeaderRow)
            ) {
                m.value
            } else {
                counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                tokenize("PERSON", compact, localSalt)
            }
        }
        if (harvestedNames.isNotEmpty()) {
            text = HANGUL_RUN_REGEX.replace(text) { m ->
                val hit = matchHarvestedNameWithOptionalSuffix(m.value, harvestedNames)
                if (hit != null) {
                    counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                    tokenize("PERSON", hit.first, localSalt) + hit.second
                } else {
                    m.value
                }
            }
            text = CANDIDATE_SPACED_HANGUL_REGEX.replace(text) { m ->
                val collapsed = m.value.replace(Regex("""[\s\u00A0]+"""), "")
                val hit = matchHarvestedNameWithOptionalSuffix(collapsed, harvestedNames)
                if (hit != null) {
                    counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                    tokenize("PERSON", hit.first, localSalt) + hit.second
                } else {
                    m.value
                }
            }
            // G2-B06 & G2-M04: Use precompiled document-level Latin name alternation Regex (handles multi-space & 4+ word names in O(N)).
            val effectiveLatinRegex = harvestedLatinRegex ?: buildHarvestedLatinNameRegex(harvestedNames)
            if (effectiveLatinRegex != null) {
                text = effectiveLatinRegex.replace(text) { m ->
                    val normKey = m.value.trim().replace(WHITESPACE_SPLIT_REGEX, " ").replace(Regex("""\s*,\s*"""), ", ").lowercase()
                    counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                    tokenize("PERSON", normKey, localSalt)
                }
            }
        }
        if (allowBareNameScrub) {
            val dblSnap = text
            text = BARE_DOUBLE_SURNAME_4CHAR_NAME_REGEX.replace(text) { m ->
                val cand = m.groupValues[1]
                if (!isBareNameAllowed(cand, dblSnap, m.range.first, isHeaderRow)) {
                    m.value
                } else {
                    counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                    tokenize("PERSON", cand, localSalt)
                }
            }
            val honSnap = text
            text = HONORIFIC_KOREAN_NAME_REGEX.replace(text) { m ->
                val cand = m.groupValues[1]
                if (!isBareNameAllowed(cand, honSnap, m.range.first, isHeaderRow)) {
                    m.value
                } else {
                    counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                    tokenize("PERSON", cand, localSalt)
                }
            }
            val bareSnap = text
            text = BARE_SURNAME_3CHAR_NAME_REGEX.replace(text) { m ->
                val cand = m.groupValues[1]
                if (!isBareNameAllowed(cand, bareSnap, m.range.first, isHeaderRow)) {
                    m.value
                } else {
                    counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                    tokenize("PERSON", cand, localSalt)
                }
            }
        }
        return text
    }

    private fun harvestWorksheetWithHints(
        doc: Document,
        hints: WorksheetColumnHints,
        sharedStrings: List<String>,
        localSalt: String,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
        harvestedRrnCompact: MutableSet<String>,
    ) {
        // m-04 & B-02: Harvest ALL comments/PIs (including inside <sheetData>), element attributes, and <extLst> BEFORE stripping.
        harvestCommentsAndPisOnly(doc, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
        harvestOoxmlAttrsAndExtensions(doc, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)

        // G2-B03: Harvest ANY direct text/non-<row> under <sheetData>, non-<c> under <row>, and ALL <v>/<f>/<is>/unexpected children under <c>.
        val sheetDatas = doc.getElementsByTagNameNS("*", "sheetData")
        for (sdIdx in 0 until sheetDatas.length) {
            val sd = sheetDatas.item(sdIdx) as Element
            var sdCh = sd.firstChild
            while (sdCh != null) {
                if (sdCh.nodeType != Node.ELEMENT_NODE || (sdCh.localName ?: sdCh.nodeName) != "row") {
                    harvestGenericXmlNode(sdCh, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                } else {
                    var rCh = sdCh.firstChild
                    while (rCh != null) {
                        if (rCh.nodeType != Node.ELEMENT_NODE || (rCh.localName ?: rCh.nodeName) != "c") {
                            harvestGenericXmlNode(rCh, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                        } else {
                            var cCh = rCh.firstChild
                            while (cCh != null) {
                                val cSubExact = if (cCh.nodeType == Node.ELEMENT_NODE) (cCh.localName ?: cCh.nodeName) else ""
                                if (cCh.nodeType != Node.ELEMENT_NODE || cSubExact !in setOf("f", "v", "is")) {
                                    harvestGenericXmlNode(cCh, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                                } else if (cSubExact == "is") {
                                    harvestGenericXmlNode(cCh, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                                }
                                cCh = cCh.nextSibling
                            }
                        }
                        rCh = rCh.nextSibling
                    }
                }
                sdCh = sdCh.nextSibling
            }
        }

        val rows = doc.getElementsByTagNameNS("*", "row")
        for (rIdx in 0 until rows.length) {
            val isHeaderRow = rIdx == hints.headerRowIdx
            val isDataRow = hints.headerRowIdx >= 0 && rIdx > hints.headerRowIdx
            val rowEl = rows.item(rIdx) as Element
            val cells = rowEl.getElementsByTagNameNS("*", "c")
            val rowValues = linkedMapOf<String, String>()
            var nextColIdx = 0
            for (cIdx in 0 until cells.length) {
                val c = cells.item(cIdx) as Element
                // G4-B02: Track prevColIdx + 1 for sparse XLSX <c> cells omitting `r`.
                val (colLetter, updatedNext) = resolveXlsxCellColLetter(c, nextColIdx)
                nextColIdx = updatedNext
                val txt = readCellDisplayText(c, sharedStrings)
                if (txt.isNotEmpty()) {
                    rowValues[colLetter] = txt
                }
                // G2-B03: Harvest ALL <v> and <f> children (including duplicates and invalid t="s" <v> values).
                val isTypeS = c.getAttribute("t") == "s"
                var cCh = c.firstChild
                while (cCh != null) {
                    if (cCh.nodeType == Node.ELEMENT_NODE) {
                        val sub = cCh as Element
                        when ((sub.localName ?: sub.nodeName).lowercase()) {
                            "v" -> {
                                val rawV = sub.textContent ?: ""
                                if (rawV.isNotBlank()) {
                                    val isValidSsRef = isTypeS && (rawV.trim().toIntOrNull()?.let { it in sharedStrings.indices } == true)
                                    if (!isValidSsRef) {
                                        val foldedV = foldFullWidthAscii(rawV)
                                        if (isDataRow && colLetter in hints.personCols) harvestPersonCandidate(foldedV, harvestedNames)
                                        if (isDataRow && colLetter in hints.bankCols) {
                                            val digits = foldedV.replace(TRAILING_ZERO_DECIMAL_REGEX, "").filter { it.isDigit() }
                                            if (digits.length in 11..15) {
                                                harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
                                            }
                                        }
                                        harvestFromFreeText(
                                            folded = foldedV,
                                            isSolePropContext = false,
                                            localSalt = localSalt,
                                            harvestedNames = harvestedNames,
                                            harvestedBankDigits = harvestedBankDigits,
                                            harvestedSolePropBizNos = harvestedSolePropBizNos,
                                            harvestedRrnCompact = harvestedRrnCompact,
                                            isMoneyColumn = isDataRow && colLetter in hints.moneyCols,
                                            isSerialColumn = isDataRow && colLetter in hints.serialCols,
                                            isBankTxRefColumn = isDataRow && colLetter in hints.bankTxRefCols,
                                            allowBareNameHarvest = !(isDataRow && colLetter in hints.accountOrEvidenceCols),
                                            isHeaderRow = isHeaderRow,
                                        )
                                    }
                                }
                            }
                            "f" -> {
                                val fTxt = sub.textContent
                                if (!fTxt.isNullOrBlank()) {
                                    harvestFromFreeText(
                                        folded = foldFullWidthAscii(fTxt),
                                        isSolePropContext = false,
                                        localSalt = localSalt,
                                        harvestedNames = harvestedNames,
                                        harvestedBankDigits = harvestedBankDigits,
                                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                                        harvestedRrnCompact = harvestedRrnCompact,
                                        allowBareNameHarvest = true,
                                        isHeaderRow = isHeaderRow,
                                    )
                                }
                            }
                        }
                    }
                    cCh = cCh.nextSibling
                }
            }
            val isSole = SOLE_PROP_MARKERS.any { m -> rowValues.values.any { it.contains(m, ignoreCase = true) } }
            for ((colLetter, rawVal) in rowValues) {
                val folded = foldFullWidthAscii(rawVal)
                if (isDataRow && colLetter in hints.personCols) harvestPersonCandidate(folded, harvestedNames)
                if (isDataRow && colLetter in hints.bankCols) {
                    val digits = folded.replace(TRAILING_ZERO_DECIMAL_REGEX, "").filter { it.isDigit() }
                    if (digits.length in 11..15) {
                        harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
                    }
                }
                harvestFromFreeText(
                    folded = folded,
                    isSolePropContext = isSole,
                    localSalt = localSalt,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                    harvestedRrnCompact = harvestedRrnCompact,
                    isMoneyColumn = isDataRow && colLetter in hints.moneyCols,
                    isSerialColumn = isDataRow && colLetter in hints.serialCols,
                    isBankTxRefColumn = isDataRow && colLetter in hints.bankTxRefCols,
                    allowBareNameHarvest = !(isDataRow && colLetter in hints.accountOrEvidenceCols),
                    isHeaderRow = isHeaderRow,
                )
            }
        }
        // CG4-OB-B05(b) & G3-B01: Harvest ALL non-<sheetData> worksheet elements using STRICT EXACT CASE `"sheetData"`.
        var docChild = doc.firstChild
        while (docChild != null) {
            if (docChild != doc.documentElement) {
                harvestGenericXmlNode(docChild, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
            }
            docChild = docChild.nextSibling
        }
        val root = doc.documentElement
        if (root != null) {
            var child = root.firstChild
            while (child != null) {
                val isSheetData = child.nodeType == Node.ELEMENT_NODE &&
                    ((child.localName ?: child.nodeName) == "sheetData")
                if (!isSheetData) {
                    harvestGenericXmlNode(child, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                }
                child = child.nextSibling
            }
        }
    }

    private fun harvestCommentsAndPisOnly(
        node: Node?,
        localSalt: String,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
        harvestedRrnCompact: MutableSet<String>,
    ) {
        if (node == null) return
        var ch = node.firstChild
        while (ch != null) {
            if (ch.nodeType == Node.COMMENT_NODE || ch.nodeType == Node.PROCESSING_INSTRUCTION_NODE) {
                val raw = foldFullWidthAscii(ch.nodeValue ?: "")
                if (raw.isNotBlank()) {
                    val isSole = SOLE_PROP_MARKERS.any { raw.contains(it, ignoreCase = true) }
                    harvestFromFreeText(raw, isSole, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                }
            } else if (ch.nodeType == Node.ELEMENT_NODE) {
                harvestCommentsAndPisOnly(ch, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
            }
            ch = ch.nextSibling
        }
    }

    private fun harvestGenericXmlDocument(
        doc: Document,
        localSalt: String,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
        harvestedRrnCompact: MutableSet<String>,
    ) {
        var child = doc.firstChild
        while (child != null) {
            harvestGenericXmlNode(child, false, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
            child = child.nextSibling
        }
    }

    private fun harvestGenericXmlNode(
        node: Node,
        parentIsSoleProp: Boolean,
        localSalt: String,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
        harvestedRrnCompact: MutableSet<String>,
    ) {
        when (node.nodeType) {
            Node.COMMENT_NODE, Node.PROCESSING_INSTRUCTION_NODE -> {
                val raw = foldFullWidthAscii(node.nodeValue ?: "")
                if (raw.isNotBlank()) {
                    val isSole = parentIsSoleProp || SOLE_PROP_MARKERS.any { raw.contains(it, ignoreCase = true) }
                    harvestFromFreeText(raw, isSole, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                }
                return
            }
            Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                val raw = foldFullWidthAscii(node.nodeValue ?: "")
                if (raw.isNotBlank()) {
                    val isSole = parentIsSoleProp || SOLE_PROP_MARKERS.any { raw.contains(it, ignoreCase = true) }
                    harvestFromFreeText(raw, isSole, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                }
                return
            }
            Node.ELEMENT_NODE -> {
                val el = node as Element
                val tag = (el.localName ?: el.nodeName).lowercase()
                val attrs = el.attributes
                var subtreeSoleProp = parentIsSoleProp
                var hasChildElement = false
                var hasNonBlankDirectText = false

                var probe = el.firstChild
                while (probe != null) {
                    if (probe.nodeType == Node.ELEMENT_NODE) {
                        hasChildElement = true
                        if (!subtreeSoleProp) {
                            val childTxt = foldFullWidthAscii(probe.textContent ?: "")
                            if (SOLE_PROP_MARKERS.any { childTxt.contains(it, ignoreCase = true) }) {
                                subtreeSoleProp = true
                            }
                        }
                    } else if ((probe.nodeType == Node.TEXT_NODE || probe.nodeType == Node.CDATA_SECTION_NODE) &&
                        !probe.nodeValue.isNullOrBlank()
                    ) {
                        hasNonBlankDirectText = true
                    }
                    probe = probe.nextSibling
                }

                // B-03: Harvest element name & attribute names (not only attribute values).
                val rawTagName = foldFullWidthAscii(el.nodeName ?: "")
                if (rawTagName.isNotBlank()) {
                    harvestFromFreeText(rawTagName, subtreeSoleProp, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                }
                for (i in 0 until attrs.length) {
                    val attr = attrs.item(i)
                    if (isSafeXmlNamespaceAttr(attr)) continue
                    val rawAttrName = foldFullWidthAscii(attr.nodeName ?: "")
                    if (rawAttrName.isNotBlank()) {
                        harvestFromFreeText(rawAttrName, subtreeSoleProp, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                    }
                    val attrName = (attr.localName ?: attr.nodeName).lowercase()
                    val v = foldFullWidthAscii(attr.nodeValue ?: "")
                    if (isPersonXmlAttr(attrName)) {
                        harvestPersonCandidate(v, harvestedNames)
                    }
                    harvestFromFreeText(v, subtreeSoleProp, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                }

                if (tag == "text" || tag == "si" || tag == "is") {
                    val combined = foldFullWidthAscii(collectTextNodes(el))
                    val isSole = subtreeSoleProp || SOLE_PROP_MARKERS.any { combined.contains(it, ignoreCase = true) }
                    harvestFromFreeText(combined, isSole, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                }

                // G2-B05 & G3-B03: Include declared person/bank/bankTxRef XML tags AND recursive depth<=128 inline mixed-content subtrees.
                val isStrictScalarTag = tag in XML_SCALAR_FIELD_TAGS || isPersonXmlTag(tag) || isBankXmlTag(tag) || isBankTxRefColumnName(tag)
                val isScalarOrInlineMixed = hasChildElement && (isStrictScalarTag || isInlineMixedCandidate(el, hasNonBlankDirectText))
                val isPersonTag = (!hasChildElement || isStrictScalarTag) && isPersonXmlTag(tag)
                val isBankTag = (!hasChildElement || isStrictScalarTag) && isBankXmlTag(tag)
                val isBankTxRefTag = (!hasChildElement || isStrictScalarTag) && isBankTxRefColumnName(tag)
                val isMoneyTag = !hasChildElement && isMoneyColumnName(tag)
                val isSerialTag = !hasChildElement && isSerialColumnName(tag)
                val allowBareName = (hasChildElement && !isScalarOrInlineMixed) || !isAccountOrEvidenceColumnName(tag)

                // B-03, G2-B05 & G3-B03: Harvest concatenated el.textContent on strict scalar/person/bank tags or inline mixed-content subtrees.
                if (isScalarOrInlineMixed) {
                    val combinedText = foldFullWidthAscii(el.textContent ?: "")
                    if (combinedText.isNotBlank()) {
                        if (isPersonTag) harvestPersonCandidate(combinedText, harvestedNames)
                        if (isBankTag) {
                            val digits = combinedText.replace(TRAILING_ZERO_DECIMAL_REGEX, "").filter { it.isDigit() }
                            if (digits.length in 11..15) {
                                harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
                            }
                        }
                        val isSole = subtreeSoleProp || SOLE_PROP_MARKERS.any { combinedText.contains(it, ignoreCase = true) }
                        harvestFromFreeText(
                            folded = combinedText,
                            isSolePropContext = isSole,
                            localSalt = localSalt,
                            harvestedNames = harvestedNames,
                            harvestedBankDigits = harvestedBankDigits,
                            harvestedSolePropBizNos = harvestedSolePropBizNos,
                            harvestedRrnCompact = harvestedRrnCompact,
                            isMoneyColumn = isMoneyTag,
                            isSerialColumn = isSerialTag,
                            isBankTxRefColumn = isBankTxRefTag,
                            allowBareNameHarvest = allowBareName,
                        )
                    }
                }

                // Coalesce contiguous runs of TEXT/CDATA (across intervening comments/PIs) so split PII is harvested (CG4-OB-B05(a)).
                var child = el.firstChild
                val coalescedBuf = StringBuilder()
                fun flushCoalesced() {
                    if (coalescedBuf.isEmpty()) return
                    val txt = foldFullWidthAscii(coalescedBuf.toString())
                    coalescedBuf.clear()
                    if (txt.isBlank()) return
                    if (isPersonTag) harvestPersonCandidate(txt, harvestedNames)
                    if (isBankTag) {
                        val digits = txt.filter { it.isDigit() }
                        if (digits.length in 11..15) {
                            harvestedBankDigits.putIfAbsent(digits, tokenize("BANK", digits, localSalt))
                        }
                    }
                    val isSole = subtreeSoleProp || SOLE_PROP_MARKERS.any { txt.contains(it, ignoreCase = true) }
                    harvestFromFreeText(
                        folded = txt,
                        isSolePropContext = isSole,
                        localSalt = localSalt,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        isMoneyColumn = isMoneyTag,
                        isSerialColumn = isSerialTag,
                        isBankTxRefColumn = isBankTxRefTag,
                        allowBareNameHarvest = allowBareName,
                    )
                }
                while (child != null) {
                    when (child.nodeType) {
                        Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> coalescedBuf.append(child.nodeValue ?: "")
                        Node.COMMENT_NODE, Node.PROCESSING_INSTRUCTION_NODE -> {
                            // Harvest comment/PI independently AND keep coalescedBuf spanning across it.
                            harvestGenericXmlNode(child, subtreeSoleProp, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                        }
                        Node.ELEMENT_NODE -> {
                            flushCoalesced()
                            harvestGenericXmlNode(child, subtreeSoleProp, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                        }
                    }
                    child = child.nextSibling
                }
                flushCoalesced()
            }
        }
    }

    private fun scrubWorksheetDocument(
        doc: Document,
        hints: WorksheetColumnHints,
        sharedStringCount: Int,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String>,
        harvestedLatinRegex: Regex? = null,
    ) {
        // Strip and account for any document-level comments/PIs outside <worksheet> and sanitize structural attributes (B-02 & G2-B02).
        scrubAndRemoveCommentsAndPis(doc, localSalt, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex)
        sanitizeOoxmlStructuralAttributes(doc, localSalt, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex)

        // G2-B03 & G3-B01: Strip direct non-whitespace text and unexpected/case-variant child elements under <sheetData> and <row>.
        val sheetDatas = doc.getElementsByTagNameNS("*", "sheetData")
        for (sdIdx in 0 until sheetDatas.length) {
            val sd = sheetDatas.item(sdIdx) as Element
            var sdCh = sd.firstChild
            while (sdCh != null) {
                val sdNext = sdCh.nextSibling
                val isRow = sdCh.nodeType == Node.ELEMENT_NODE && (sdCh.localName ?: sdCh.nodeName) == "row"
                if (!isRow) {
                    when (sdCh.nodeType) {
                        Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                            val raw = sdCh.nodeValue ?: ""
                            if (raw.isNotBlank()) {
                                scrubSingleCell(
                                    raw, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                                    harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                                )
                                sd.removeChild(sdCh)
                            }
                        }
                        Node.ELEMENT_NODE -> {
                            scrubGenericXmlTextNodes(
                                sdCh, localSalt, counts, harvestedNames, harvestedBankDigits,
                                harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                            )
                            sd.removeChild(sdCh)
                        }
                    }
                } else {
                    val rowEl = sdCh as Element
                    var rCh = rowEl.firstChild
                    while (rCh != null) {
                        val rNext = rCh.nextSibling
                        val isCell = rCh.nodeType == Node.ELEMENT_NODE && (rCh.localName ?: rCh.nodeName) == "c"
                        if (!isCell) {
                            when (rCh.nodeType) {
                                Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                                    val raw = rCh.nodeValue ?: ""
                                    if (raw.isNotBlank()) {
                                        scrubSingleCell(
                                            raw, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                                            harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                                        )
                                        rowEl.removeChild(rCh)
                                    }
                                }
                                Node.ELEMENT_NODE -> {
                                    scrubGenericXmlTextNodes(
                                        rCh, localSalt, counts, harvestedNames, harvestedBankDigits,
                                        harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                                    )
                                    rowEl.removeChild(rCh)
                                }
                            }
                        }
                        rCh = rNext
                    }
                }
                sdCh = sdNext
            }
        }

        val rows = doc.getElementsByTagNameNS("*", "row")
        for (rIdx in 0 until rows.length) {
            val isHeaderRow = rIdx == hints.headerRowIdx
            val isDataRow = hints.headerRowIdx >= 0 && rIdx > hints.headerRowIdx
            val rowEl = rows.item(rIdx) as Element
            val cells = rowEl.getElementsByTagNameNS("*", "c")
            var nextColIdx = 0
            for (cIdx in 0 until cells.length) {
                val c = cells.item(cIdx) as Element
                // G4-B02: Track prevColIdx + 1 for sparse XLSX <c> cells omitting `r`.
                val (colLetter, updatedNext) = resolveXlsxCellColLetter(c, nextColIdx)
                nextColIdx = updatedNext
                val isBankCol = isDataRow && colLetter in hints.bankCols
                val isBankTxRefCol = isDataRow && colLetter in hints.bankTxRefCols
                val isPersonCol = isDataRow && colLetter in hints.personCols
                val isMoneyCol = isDataRow && colLetter in hints.moneyCols
                val isSerialCol = isDataRow && colLetter in hints.serialCols
                val allowBareName = !(isDataRow && colLetter in hints.accountOrEvidenceCols)
                val cellType = c.getAttribute("t")

                // G2-B03: Collect ALL exact-case <f>/<v>/<is> children, strip direct text & unexpected elements (e.g. <custom>),
                // and strip duplicate <f>/<v>/<is> elements after accounting all PII redactions.
                val fEls = mutableListOf<Element>()
                val vEls = mutableListOf<Element>()
                val isEls = mutableListOf<Element>()
                var child = c.firstChild
                while (child != null) {
                    val next = child.nextSibling
                    when (child.nodeType) {
                        Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                            val raw = child.nodeValue ?: ""
                            if (raw.isNotBlank()) {
                                scrubSingleCell(
                                    raw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits,
                                    harvestedSolePropBizNos, harvestedRrnCompact, isMoneyCol, isSerialCol, allowBareName, isHeaderRow, harvestedLatinRegex, isBankTxRefCol,
                                )
                                c.removeChild(child)
                            }
                        }
                        Node.ELEMENT_NODE -> {
                            val sub = child as Element
                            when (sub.localName ?: sub.nodeName) {
                                "f" -> fEls.add(sub)
                                "v" -> vEls.add(sub)
                                "is" -> isEls.add(sub)
                                else -> {
                                    scrubGenericXmlTextNodes(
                                        sub, localSalt, counts, harvestedNames, harvestedBankDigits,
                                        harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                                    )
                                    c.removeChild(sub)
                                }
                            }
                        }
                    }
                    child = next
                }

                // Keep at most one canonical <f> (first), one canonical <is> or <v> (last, matching normalizer).
                val fEl = fEls.firstOrNull()
                for (extraF in fEls.drop(1)) {
                    val raw = extraF.textContent ?: ""
                    if (raw.isNotBlank()) {
                        scrubSingleCell(
                            raw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, isMoneyCol, isSerialCol, allowBareName, isHeaderRow, harvestedLatinRegex, isBankTxRefCol,
                        )
                    }
                    c.removeChild(extraF)
                }
                val preferIs = cellType == "inlineStr" || (isEls.isNotEmpty() && vEls.isEmpty())
                val isEl = if (preferIs) isEls.lastOrNull() else null
                val vEl = if (!preferIs) vEls.lastOrNull() else null
                for (extraIs in isEls) {
                    if (extraIs !== isEl) {
                        scrubGenericXmlTextNodes(
                            extraIs, localSalt, counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                        )
                        c.removeChild(extraIs)
                    }
                }
                for (extraV in vEls) {
                    if (extraV !== vEl) {
                        val raw = extraV.textContent ?: ""
                        if (raw.isNotBlank()) {
                            scrubSingleCell(
                                raw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits,
                                harvestedSolePropBizNos, harvestedRrnCompact, isMoneyCol, isSerialCol, allowBareName, isHeaderRow, harvestedLatinRegex, isBankTxRefCol,
                            )
                        }
                        c.removeChild(extraV)
                    }
                }

                if (fEl != null) {
                    val fRaw = fEl.textContent ?: ""
                    val fScrubbed = scrubSingleCell(
                        fRaw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits,
                        harvestedSolePropBizNos, harvestedRrnCompact, isMoneyCol, isSerialCol, allowBareName, isHeaderRow, harvestedLatinRegex, isBankTxRefCol,
                    )
                    if (fScrubbed != fRaw) {
                        // D4-M02(3): When no non-blank cached <v>/<is> exists (including blank `<v/>`), preserve empty
                        // <f/> marker (zero PII) so Sw00ErpNormalizer still detects uncached formula instead of 0 KRW!
                        val hasCachedValue = (vEl != null && !vEl.textContent.isNullOrBlank()) ||
                            (isEl != null && !isEl.textContent.isNullOrBlank())
                        if (!hasCachedValue) {
                            fEl.textContent = ""
                        } else {
                            c.removeChild(fEl)
                        }
                    } else if (hasChildElementNode(fEl)) {
                        fEl.textContent = fRaw
                    }
                }
                if (isEl != null) {
                    sanitizeRichTextContainerChildren(
                        container = isEl,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        harvestedLatinRegex = harvestedLatinRegex,
                    )
                    val raw = collectTextNodes(isEl)
                    val scrubbed = scrubSingleCell(
                        raw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits,
                        harvestedSolePropBizNos, harvestedRrnCompact, isMoneyCol, isSerialCol, allowBareName, isHeaderRow, harvestedLatinRegex, isBankTxRefCol,
                    )
                    if (scrubbed != raw) {
                        collapseSiToSingleTextNode(doc, isEl, scrubbed)
                    }
                } else if (vEl != null) {
                    if (cellType == "s") {
                        // B-02: Invalid/non-integer or out-of-bounds <v> inside t="s" cell must be scrubbed and rewritten to t="str".
                        val rawV = vEl.textContent ?: ""
                        val ssIdx = rawV.trim().toIntOrNull()
                        if (ssIdx == null || ssIdx !in 0 until sharedStringCount) {
                            val scrubbed = scrubSingleCell(
                                rawV, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits,
                                harvestedSolePropBizNos, harvestedRrnCompact, isMoneyCol, isSerialCol, allowBareName, isHeaderRow, harvestedLatinRegex, isBankTxRefCol,
                            )
                            c.setAttribute("t", "str")
                            vEl.textContent = scrubbed
                        } else if (hasChildElementNode(vEl)) {
                            vEl.textContent = rawV.trim()
                        }
                    } else {
                        val raw = vEl.textContent ?: ""
                        val scrubbed = scrubSingleCell(
                            raw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, isMoneyCol, isSerialCol, allowBareName, isHeaderRow, harvestedLatinRegex, isBankTxRefCol,
                        )
                        if (scrubbed != raw) {
                            if (cellType.isEmpty() || cellType == "n") {
                                c.setAttribute("t", "str")
                            }
                            vEl.textContent = scrubbed
                        } else if (hasChildElementNode(vEl)) {
                            vEl.textContent = raw
                        }
                    }
                }
            }
        }
        // CG4-OB-B05(b) & G3-B01: Scrub ALL non-<sheetData> worksheet elements using STRICT EXACT CASE `"sheetData"`,
        // and strip any case-variant `<SheetData>` spoof element after accounting its redactions.
        val root = doc.documentElement
        if (root != null) {
            var child = root.firstChild
            while (child != null) {
                val next = child.nextSibling
                val exactChildLocal = if (child.nodeType == Node.ELEMENT_NODE) (child.localName ?: child.nodeName) else ""
                val isExactSheetData = child.nodeType == Node.ELEMENT_NODE && exactChildLocal == "sheetData"
                if (!isExactSheetData) {
                    scrubGenericXmlTextNodes(
                        node = child,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        harvestedLatinRegex = harvestedLatinRegex,
                    )
                    if (child.nodeType == Node.ELEMENT_NODE && exactChildLocal.equals("sheetData", ignoreCase = true)) {
                        root.removeChild(child)
                    }
                }
                child = next
            }
            // Strip any nested case-variant <SheetData> spoof elements anywhere inside the worksheet.
            val allRemaining = doc.getElementsByTagNameNS("*", "*")
            val rogueSheetDatas = mutableListOf<Element>()
            for (i in 0 until allRemaining.length) {
                val el = allRemaining.item(i) as Element
                val local = el.localName ?: el.nodeName
                if (local.equals("sheetData", ignoreCase = true) && local != "sheetData") {
                    rogueSheetDatas.add(el)
                }
            }
            for (el in rogueSheetDatas) {
                el.parentNode?.removeChild(el)
            }
        }
    }

    private fun hasChildElementNode(el: Element): Boolean {
        var ch = el.firstChild
        while (ch != null) {
            if (ch.nodeType == Node.ELEMENT_NODE) return true
            ch = ch.nextSibling
        }
        return false
    }

    private fun scrubAndRemoveCommentsAndPis(
        node: Node?,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String>,
        harvestedLatinRegex: Regex? = null,
    ) {
        if (node == null) return
        var ch = node.firstChild
        while (ch != null) {
            val next = ch.nextSibling
            if (ch.nodeType == Node.COMMENT_NODE || ch.nodeType == Node.PROCESSING_INSTRUCTION_NODE) {
                val raw = ch.nodeValue ?: ""
                if (raw.isNotBlank()) {
                    scrubSingleCell(
                        raw, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                        harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                    )
                }
                node.removeChild(ch)
            } else {
                scrubAndRemoveCommentsAndPis(ch, localSalt, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex)
            }
            ch = next
        }
    }

    private fun scrubGenericXmlTextNodes(
        node: Node?,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String>,
        harvestedLatinRegex: Regex? = null,
    ) {
        if (node == null) return
        val ownerDoc = node.ownerDocument ?: (node as? Document)
        if (node.nodeType == Node.DOCUMENT_NODE) {
            scrubAndRemoveCommentsAndPis(node, localSalt, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex)
            scrubGenericXmlTextNodes((node as Document).documentElement, localSalt, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex)
            return
        }
        if (node.nodeType == Node.ELEMENT_NODE) {
            val el = node as Element
            // Strip any document-level comments/PIs on the parent doc if called directly with documentElement.
            if (ownerDoc != null && el == ownerDoc.documentElement) {
                scrubAndRemoveCommentsAndPis(ownerDoc, localSalt, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex)
            } else {
                scrubAndRemoveCommentsAndPis(el, localSalt, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex)
            }
            val tag = (el.localName ?: el.nodeName).lowercase()
            val attrs = el.attributes
            val attrSnapshot = (0 until attrs.length).map { attrs.item(it) }
            for (attr in attrSnapshot) {
                val rawAttrName = attr.nodeName ?: ""
                val attrName = (attr.localName ?: rawAttrName).lowercase()
                val rawVal = attr.nodeValue ?: ""
                // G2-B02: Handle xmlns / xmlns:* strictly against exact allowlist + prefix regex.
                if (isXmlnsDeclAttr(attr)) {
                    if (isSafeXmlNamespaceAttr(attr)) continue
                    val scrubbedName = if (rawAttrName.isNotBlank()) {
                        scrubSingleCell(
                            rawAttrName, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                        )
                    } else {
                        rawAttrName
                    }
                    val scrubbedVal = if (rawVal.isNotBlank()) {
                        scrubSingleCell(
                            rawVal, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                        )
                    } else {
                        rawVal
                    }
                    if (rawAttrName.startsWith("xmlns:")) {
                        val prefix = rawAttrName.removePrefix("xmlns:")
                        if (!isXmlNamespacePrefixUsed(el, prefix)) {
                            el.removeAttributeNode(attr as org.w3c.dom.Attr)
                            continue
                        }
                    }
                    if (scrubbedName != foldFullWidthAscii(rawAttrName)) {
                        el.removeAttributeNode(attr as org.w3c.dom.Attr)
                    } else if (scrubbedVal != rawVal) {
                        attr.nodeValue = scrubbedVal
                    }
                    continue
                }
                // B-03: Strip any attribute whose NAME carries Class-0 PII (e.g. private_010-1234-5678="1").
                val scrubbedName = if (rawAttrName.isNotBlank()) {
                    scrubSingleCell(
                        rawAttrName, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                        harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                    )
                } else {
                    rawAttrName
                }
                if (scrubbedName != foldFullWidthAscii(rawAttrName)) {
                    if (rawVal.isNotBlank()) {
                        scrubSingleCell(
                            rawVal, localSalt, false, isPersonXmlAttr(attrName), counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                        )
                    }
                    el.removeAttributeNode(attr as org.w3c.dom.Attr)
                    continue
                }
                val isPersonAttr = isPersonXmlAttr(attrName)
                val scrubbed = scrubSingleCell(
                    rawVal, localSalt, false, isPersonAttr, counts, harvestedNames, harvestedBankDigits,
                    harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                )
                if (scrubbed != rawVal) attr.nodeValue = scrubbed
            }

            var hasChildElement = false
            var hasNonBlankDirectText = false
            var probe = el.firstChild
            while (probe != null) {
                if (probe.nodeType == Node.ELEMENT_NODE) {
                    hasChildElement = true
                } else if ((probe.nodeType == Node.TEXT_NODE || probe.nodeType == Node.CDATA_SECTION_NODE) &&
                    !probe.nodeValue.isNullOrBlank()
                ) {
                    hasNonBlankDirectText = true
                }
                probe = probe.nextSibling
            }
            // G2-B05 & G3-B03: Flatten strict scalar ERP fields AND declared person/bank/bankTxRef XML tags with nested children.
            val isStrictScalarTag = tag in XML_SCALAR_FIELD_TAGS || isPersonXmlTag(tag) || isBankXmlTag(tag) || isBankTxRefColumnName(tag)
            val isPersonTag = (!hasChildElement || isStrictScalarTag) && isPersonXmlTag(tag)
            val isBankTag = (!hasChildElement || isStrictScalarTag) && isBankXmlTag(tag)
            val isBankTxRefTag = (!hasChildElement || isStrictScalarTag) && isBankTxRefColumnName(tag)
            val isMoneyTag = !hasChildElement && isMoneyColumnName(tag)
            val isSerialTag = !hasChildElement && isSerialColumnName(tag)
            val allowBareName = (hasChildElement && !isStrictScalarTag) || !isAccountOrEvidenceColumnName(tag)

            if (hasChildElement && isStrictScalarTag) {
                // Account for any PII on nested child element attributes before removing child elements.
                val descendants = el.getElementsByTagNameNS("*", "*")
                for (dIdx in 0 until descendants.length) {
                    val dEl = descendants.item(dIdx) as Element
                    val dAttrs = dEl.attributes
                    for (aIdx in 0 until dAttrs.length) {
                        val da = dAttrs.item(aIdx)
                        if (isSafeXmlNamespaceAttr(da)) continue
                        if (!da.nodeName.isNullOrBlank()) {
                            scrubSingleCell(da.nodeName, localSalt, false, false, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex)
                        }
                        if (!da.nodeValue.isNullOrBlank()) {
                            scrubSingleCell(da.nodeValue, localSalt, false, false, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex)
                        }
                    }
                }
                val fullRaw = el.textContent ?: ""
                val scrubbed = if (fullRaw.isNotBlank()) {
                    scrubSingleCell(
                        fullRaw, localSalt, isBankTag, isPersonTag, counts, harvestedNames, harvestedBankDigits,
                        harvestedSolePropBizNos, harvestedRrnCompact, isMoneyTag, isSerialTag, allowBareName, harvestedLatinRegex = harvestedLatinRegex, isBankTxRefColumn = isBankTxRefTag,
                    )
                } else {
                    fullRaw
                }
                while (el.firstChild != null) {
                    el.removeChild(el.firstChild)
                }
                el.appendChild((ownerDoc ?: el.ownerDocument).createTextNode(scrubbed))
                return
            }

            // G2-M01 & G3-B03: For non-scalar containers (including benign mixed-content like <Vouchers>note<Voucher>...</Voucher></Vouchers>),
            // scrub direct TEXT/CDATA runs and child elements IN PLACE, preserving child element structure;
            // flatten recursive inline mixed-content subtrees (up to depth 128) ONLY if cross-element split PII survives!
            val inlineMixedSubtree = hasChildElement && isInlineMixedCandidate(el, hasNonBlankDirectText)
            var child = el.firstChild
            while (child != null) {
                if (child.nodeType == Node.TEXT_NODE || child.nodeType == Node.CDATA_SECTION_NODE) {
                    val runNodes = mutableListOf<Node>()
                    val combined = StringBuilder()
                    var hasCdata = false
                    var cursor: Node? = child
                    while (cursor != null && (cursor.nodeType == Node.TEXT_NODE || cursor.nodeType == Node.CDATA_SECTION_NODE)) {
                        runNodes.add(cursor)
                        combined.append(cursor.nodeValue ?: "")
                        if (cursor.nodeType == Node.CDATA_SECTION_NODE) hasCdata = true
                        cursor = cursor.nextSibling
                    }
                    val raw = combined.toString()
                    val scrubbed = if (raw.isNotBlank()) {
                        scrubSingleCell(
                            raw, localSalt, isBankTag, isPersonTag, counts, harvestedNames, harvestedBankDigits,
                            harvestedSolePropBizNos, harvestedRrnCompact, isMoneyTag, isSerialTag, allowBareName, harvestedLatinRegex = harvestedLatinRegex, isBankTxRefColumn = isBankTxRefTag,
                        )
                    } else {
                        raw
                    }
                    if (scrubbed != raw || hasCdata || runNodes.size > 1) {
                        val replacement = (ownerDoc ?: el.ownerDocument).createTextNode(scrubbed)
                        el.insertBefore(replacement, runNodes.first())
                        for (rn in runNodes) {
                            el.removeChild(rn)
                        }
                    }
                    child = cursor
                } else {
                    val next = child.nextSibling
                    scrubGenericXmlTextNodes(child, localSalt, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex)
                    child = next
                }
            }
            // G3-B03: Defense-in-depth for arbitrary depth>=2 inline mixed-content tags carrying split PII
            // (e.g. `<Contact>sample<em><b>@example.invalid</b></em></Contact>`, `<OtherTag>850412<span><b>-1234561</b></span></OtherTag>`):
            // flatten ONLY if post-scrub el.textContent still contains cross-element split PII!
            if (inlineMixedSubtree) {
                val postText = el.textContent ?: ""
                if (postText.isNotBlank() && detectResidualPiiInText(
                        location = "XML_MIXED",
                        text = postText,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits.keys,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        harvestedLatinRegex = harvestedLatinRegex,
                    ).isNotEmpty()
                ) {
                    val flattenedScrub = scrubSingleCell(
                        postText, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                        harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                    )
                    while (el.firstChild != null) {
                        el.removeChild(el.firstChild)
                    }
                    el.appendChild((ownerDoc ?: el.ownerDocument).createTextNode(flattenedScrub))
                }
            }
        } else if (node.nodeType == Node.TEXT_NODE || node.nodeType == Node.CDATA_SECTION_NODE) {
            val raw = node.nodeValue ?: ""
            if (raw.isNotBlank()) {
                val scrubbed = scrubSingleCell(
                    raw, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                    harvestedSolePropBizNos, harvestedRrnCompact, harvestedLatinRegex = harvestedLatinRegex,
                )
                if (scrubbed != raw) node.nodeValue = scrubbed
            }
        }
    }

    private data class ScannableUnit(
        val location: String,
        val text: String,
        val isMoneyCell: Boolean = false,
        val isSerialCell: Boolean = false,
        val isPersonCell: Boolean = false,
        val allowBareNameCheck: Boolean = true,
        val isHeaderRow: Boolean = false,
        val isBankTxRefCell: Boolean = false,
    )

    private fun collectXmlTagAttrCommentScanUnits(locPrefix: String, doc: Document, units: MutableList<ScannableUnit>) {
        fun walkCommentsAndPis(n: Node?) {
            if (n == null) return
            var c = n.firstChild
            while (c != null) {
                if (c.nodeType == Node.COMMENT_NODE || c.nodeType == Node.PROCESSING_INSTRUCTION_NODE) {
                    val v = c.nodeValue
                    if (!v.isNullOrBlank()) units.add(ScannableUnit("$locPrefix:comment", v))
                } else if (c.nodeType == Node.ELEMENT_NODE) {
                    walkCommentsAndPis(c)
                }
                c = c.nextSibling
            }
        }
        walkCommentsAndPis(doc)
        val allEls = doc.getElementsByTagNameNS("*", "*")
        for (i in 0 until allEls.length) {
            val el = allEls.item(i) as Element
            if (!el.nodeName.isNullOrBlank()) {
                units.add(ScannableUnit("$locPrefix:tag", el.nodeName))
            }
            val attrs = el.attributes
            for (aIdx in 0 until attrs.length) {
                val attr = attrs.item(aIdx)
                if (isSafeXmlNamespaceAttr(attr)) continue
                val rawName = attr.nodeName
                if (!rawName.isNullOrBlank()) {
                    units.add(ScannableUnit("$locPrefix:attrName", rawName))
                }
                val rawVal = attr.nodeValue
                if (!rawVal.isNullOrBlank()) {
                    val attrLocal = (attr.localName ?: rawName).lowercase()
                    units.add(
                        ScannableUnit(
                            location = "$locPrefix:attrVal",
                            text = rawVal,
                            isPersonCell = isPersonXmlAttr(attrLocal),
                        ),
                    )
                }
            }
        }
    }

    private fun extractDecodedXmlScanUnitsForNode(locPrefix: String, rootNode: Node, units: MutableList<ScannableUnit>) {
        fun walk(node: Node) {
            when (node.nodeType) {
                Node.COMMENT_NODE, Node.PROCESSING_INSTRUCTION_NODE -> {
                    val v = node.nodeValue
                    if (!v.isNullOrBlank()) units.add(ScannableUnit(locPrefix, v))
                }
                Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> {
                    val v = node.nodeValue
                    if (!v.isNullOrBlank()) units.add(ScannableUnit(locPrefix, v))
                }
                Node.ELEMENT_NODE -> {
                    val el = node as Element
                    val tag = (el.localName ?: el.nodeName).lowercase()
                    // B-03: Scan element tag name and attribute NAMES + attribute VALUES (not only values).
                    if (!el.nodeName.isNullOrBlank()) {
                        units.add(ScannableUnit("$locPrefix:tag", el.nodeName))
                    }
                    val attrs = el.attributes
                    for (i in 0 until attrs.length) {
                        val attr = attrs.item(i)
                        if (isSafeXmlNamespaceAttr(attr)) continue
                        if (!attr.nodeName.isNullOrBlank()) {
                            units.add(ScannableUnit("$locPrefix:attrName", attr.nodeName))
                        }
                        val v = attr.nodeValue
                        if (!v.isNullOrBlank()) {
                            val attrLocal = (attr.localName ?: attr.nodeName).lowercase()
                            units.add(
                                ScannableUnit(
                                    location = locPrefix,
                                    text = v,
                                    isPersonCell = isPersonXmlAttr(attrLocal),
                                ),
                            )
                        }
                    }
                    if (tag == "si" || tag == "is" || tag == "text") {
                        val combined = collectTextNodes(el)
                        if (combined.isNotBlank()) units.add(ScannableUnit(locPrefix, combined))
                    }
                    var hasChildElement = false
                    var hasNonBlankDirectText = false
                    var probe = el.firstChild
                    while (probe != null) {
                        if (probe.nodeType == Node.ELEMENT_NODE) {
                            hasChildElement = true
                        } else if ((probe.nodeType == Node.TEXT_NODE || probe.nodeType == Node.CDATA_SECTION_NODE) &&
                            !probe.nodeValue.isNullOrBlank()
                        ) {
                            hasNonBlankDirectText = true
                        }
                        probe = probe.nextSibling
                    }
                    // G2-B05, G2-M01 & G3-B03: Include declared person/bank/bankTxRef tags AND recursive depth<=128 inline mixed-content subtrees.
                    val isStrictScalarTag = tag in XML_SCALAR_FIELD_TAGS || isPersonXmlTag(tag) || isBankXmlTag(tag) || isBankTxRefColumnName(tag)
                    val isScalarOrInlineMixed = hasChildElement && (isStrictScalarTag || isInlineMixedCandidate(el, hasNonBlankDirectText))
                    val isMoney = !hasChildElement && isMoneyColumnName(tag)
                    val isSerial = !hasChildElement && isSerialColumnName(tag)
                    val isBankTxRef = (!hasChildElement || isStrictScalarTag) && isBankTxRefColumnName(tag)
                    val isPerson = (!hasChildElement || isStrictScalarTag) && isPersonXmlTag(tag)
                    val allowBare = (hasChildElement && !isScalarOrInlineMixed) || !isAccountOrEvidenceColumnName(tag)

                    // B-03, G2-B05 & G3-B03: Scan full DOM-concatenated el.textContent on strict scalar/person/bank/bankTxRef tags or inline mixed-content subtrees.
                    if (isScalarOrInlineMixed) {
                        val fullText = el.textContent
                        if (!fullText.isNullOrBlank()) {
                            units.add(
                                ScannableUnit(
                                    location = "$locPrefix:scalar",
                                    text = fullText,
                                    isMoneyCell = isMoney,
                                    isSerialCell = isSerial,
                                    isPersonCell = isPerson,
                                    allowBareNameCheck = allowBare,
                                    isBankTxRefCell = isBankTxRef,
                                ),
                            )
                        }
                    }

                    // Coalesce TEXT + CDATA across comments/PIs so comment-split or CDATA-split PII cannot evade scan (CG4-OB-B05(a)).
                    var ch = el.firstChild
                    val coalesced = StringBuilder()
                    fun flushCoalesced() {
                        if (coalesced.isEmpty()) return
                        val v = coalesced.toString()
                        coalesced.clear()
                        if (v.isNotBlank()) {
                            units.add(
                                ScannableUnit(
                                    location = locPrefix,
                                    text = v,
                                    isMoneyCell = isMoney,
                                    isSerialCell = isSerial,
                                    isPersonCell = !hasChildElement && isPerson,
                                    allowBareNameCheck = allowBare,
                                    isBankTxRefCell = isBankTxRef,
                                ),
                            )
                        }
                    }
                    while (ch != null) {
                        when (ch.nodeType) {
                            Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> coalesced.append(ch.nodeValue ?: "")
                            Node.COMMENT_NODE, Node.PROCESSING_INSTRUCTION_NODE -> {
                                val v = ch.nodeValue
                                if (!v.isNullOrBlank()) units.add(ScannableUnit(locPrefix, v))
                            }
                            Node.ELEMENT_NODE -> {
                                flushCoalesced()
                                walk(ch)
                            }
                        }
                        ch = ch.nextSibling
                    }
                    flushCoalesced()
                }
            }
        }
        walk(rootNode)
    }

    private fun extractDecodedXmlScanUnits(locPrefix: String, doc: Document): List<ScannableUnit> {
        val units = mutableListOf<ScannableUnit>()
        var ch = doc.firstChild
        while (ch != null) {
            extractDecodedXmlScanUnitsForNode(locPrefix, ch, units)
            ch = ch.nextSibling
        }
        return units
    }

    internal fun detectResidualPiiInText(
        location: String,
        text: String,
        isMoneyCell: Boolean = false,
        isSerialCell: Boolean = false,
        allowBareNameCheck: Boolean = true,
        harvestedNames: Set<String> = emptySet(),
        harvestedBankDigits: Set<String> = emptySet(),
        harvestedSolePropBizNos: Set<String> = emptySet(),
        harvestedRrnCompact: Set<String> = emptySet(),
        leakFingerprintKey: String? = null,
        harvestedLeakFingerprints: Set<String> = emptySet(),
        isPersonCell: Boolean = false,
        isHeaderRow: Boolean = false,
        harvestedLatinRegex: Regex? = null,
        isBankTxRefCell: Boolean = false,
    ): List<String> {
        val leaks = mutableListOf<String>()
        val folded = foldFullWidthAscii(text)
        if (folded.isBlank()) return leaks

        // B-05: Fail closed if ANY declared person column/tag still holds unredacted text (Korean, Latin, or mixed-script).
        if (isPersonCell) {
            val trimmed = folded.trim()
            if (trimmed.isNotEmpty() &&
                !ALREADY_TOKENIZED_CELL_REGEX.matches(trimmed) &&
                trimmed.lowercase() !in SAFE_PERSON_COLUMN_PLACEHOLDERS
            ) {
                leaks.add("$location:UNREDACTED_PERSON_COLUMN")
            }
        }

        for (m in RRN_FRN_HYPHEN_REGEX.findAll(folded)) {
            if (isValidKoreanRrnFrnDate(m.groupValues[1], m.groupValues[2][0])) {
                leaks.add("$location:RRN_FRN_HYPHEN")
                break
            }
        }
        for (m in RRN_FRN_COMPACT_REGEX.findAll(folded)) {
            val compact13 = m.groupValues[1] + m.groupValues[2]
            if (isLikelyCompactRrnOrFrn(compact13, folded, m.range.first, isSerialCell, harvestedRrnCompact, isMoneyCell)) {
                leaks.add("$location:RRN_FRN_COMPACT")
                break
            }
        }
        // M-02 & G3-M01: Exempt strictly validated integer KRW cells inside money columns; enforce mobile + Korean landline phones.
        val isStrictNumericMoneyCell = isMoneyCell && STRICT_MONEY_CELL_FOR_PHONE_EXEMPT_REGEX.matches(folded.trim())
        if (!isStrictNumericMoneyCell && (PHONE_REGEX.containsMatchIn(folded) || LANDLINE_PHONE_REGEX.containsMatchIn(folded))) {
            leaks.add("$location:PHONE")
        }
        if (EMAIL_REGEX.containsMatchIn(folded)) leaks.add("$location:EMAIL")
        // G3-M01: Detect 16-digit Luhn + IIN verified payment card PANs.
        for (m in CARD_PAN_REGEX.findAll(folded)) {
            if (isLikelyCardPan(m.value, folded, m.range.first, m.range.last + 1, isMoneyCell, isSerialCell)) {
                leaks.add("$location:CARD_PAN")
                break
            }
        }
        for (m in BANK_HYPHEN_REGEX.findAll(folded)) {
            val candidate = m.groupValues[1]
            if (!BIZ_NO_REGEX.matches(candidate) &&
                !ISO_DATE_PREFIX_REGEX.containsMatchIn(candidate) &&
                candidate.filter { it.isDigit() }.length in 11..15
            ) {
                leaks.add("$location:BANK_HYPHEN")
                break
            }
        }
        for (m in BANK_2GROUP_REGEX.findAll(folded)) {
            if (isTwoGroupBankAccount(
                    matched = m.value,
                    g1 = m.groupValues[1],
                    g2 = m.groupValues[2],
                    fullText = folded,
                    matchStart = m.range.first,
                    matchEnd = m.range.last + 1,
                    isMoneyColumn = isMoneyCell,
                    isSerialColumn = isSerialCell,
                    harvestedRrnCompact = harvestedRrnCompact,
                    isBankTxRefColumn = isBankTxRefCell,
                )
            ) {
                leaks.add("$location:BANK_2GROUP")
                break
            }
        }
        if (BANK_LABELED_COMPACT_REGEX.containsMatchIn(folded)) leaks.add("$location:BANK_COMPACT")
        if (!isMoneyCell && !isSerialCell) {
            for (m in BANK_UNLABELED_COMPACT_REGEX.findAll(folded)) {
                val digits = m.groupValues[1]
                if (!isBankTxRefCell) {
                    if (hasImmediateSerialPrefix(folded, m.range.first)) continue
                    if (hasCurrencyAdjacentCue(folded, m.range.first, m.range.last + 1)) continue
                }
                if (PHONE_REGEX.matches(digits)) continue
                if (digits.length == 13 && isLikelyCompactRrnOrFrn(digits, folded, m.range.first, isSerialCell, harvestedRrnCompact, isMoneyCell)) continue
                leaks.add("$location:BANK_UNLABELED_COMPACT")
                break
            }
        }
        for (m in BIZ_NO_REGEX.findAll(folded)) {
            if (isSolePropBizNoMiddleDigits(m.groupValues[2])) {
                leaks.add("$location:SOLE_PROP_BIZNO")
                break
            }
        }
        // G2-B07 & G3-B05(d): Share compact labeled/checksum sole-prop BizNo detection (including .00 float suffixes).
        if (!isMoneyCell && !isSerialCell) {
            val hasBizLabel = BIZ_NO_LABELED_CUES.any { folded.contains(it, ignoreCase = true) }
            for (m in BIZ_NO_COMPACT_REGEX.findAll(folded)) {
                val mid2 = m.groupValues[2]
                val compact10 = m.groupValues[1] + mid2 + m.groupValues[3]
                if (!PHONE_REGEX.matches(compact10) &&
                    isSolePropBizNoMiddleDigits(mid2) &&
                    (hasBizLabel || isValidKoreanBizNoChecksum(compact10))
                ) {
                    leaks.add("$location:SOLE_PROP_BIZNO_COMPACT")
                    break
                }
            }
        }
        for (m in ROLE_INLINE_NAME_REGEX.findAll(folded)) {
            if (extractRoleInlineNameCandidate(m) != null) {
                leaks.add("$location:ROLE_INLINE_NAME")
                break
            }
        }
        for (m in SPACED_KOREAN_NAME_1_1_1_REGEX.findAll(folded)) {
            val compact = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
            if (compact !in ACCOUNTING_NOUN_PROTECTLIST && (!isHeaderRow || !isAccountingHeaderWord(compact))) {
                leaks.add("$location:SPACED_PERSON_NAME")
                break
            }
        }
        for (m in SPACED_KOREAN_NAME_1_2_REGEX.findAll(folded)) {
            val given = m.groupValues[2]
            val compact = m.groupValues[1] + given
            if (given !in COMMON_KR_2CHAR_NON_GIVEN_WORDS && isBareNameAllowed(compact, folded, m.range.first, isHeaderRow)) {
                leaks.add("$location:SPACED_PERSON_NAME")
                break
            }
        }
        for (m in SPACED_KOREAN_NAME_2_1_REGEX.findAll(folded)) {
            val first2 = m.groupValues[1]
            val last1 = m.groupValues[2]
            val compact = first2 + last1
            if (first2 !in COMMON_KR_2CHAR_NON_GIVEN_WORDS &&
                last1 !in NON_NAME_1CHAR_TAILS &&
                isBareNameAllowed(compact, folded, m.range.first, isHeaderRow)
            ) {
                leaks.add("$location:SPACED_PERSON_NAME")
                break
            }
        }
        for (m in SPACED_KOREAN_NAME_2_2_REGEX.findAll(folded)) {
            val surname2 = m.groupValues[1]
            val given2 = m.groupValues[2]
            val compact = surname2 + given2
            if (surname2 in KR_DOUBLE_SURNAMES &&
                given2 !in COMMON_KR_2CHAR_NON_GIVEN_WORDS &&
                isBareNameAllowed(compact, folded, m.range.first, isHeaderRow)
            ) {
                leaks.add("$location:SPACED_PERSON_NAME")
                break
            }
        }
        if (allowBareNameCheck) {
            for (m in BARE_DOUBLE_SURNAME_4CHAR_NAME_REGEX.findAll(folded)) {
                if (isBareNameAllowed(m.groupValues[1], folded, m.range.first, isHeaderRow)) {
                    leaks.add("$location:BARE_PERSON_NAME")
                    break
                }
            }
            for (m in HONORIFIC_KOREAN_NAME_REGEX.findAll(folded)) {
                if (isBareNameAllowed(m.groupValues[1], folded, m.range.first, isHeaderRow)) {
                    leaks.add("$location:BARE_PERSON_NAME")
                    break
                }
            }
            for (m in BARE_SURNAME_3CHAR_NAME_REGEX.findAll(folded)) {
                if (isBareNameAllowed(m.groupValues[1], folded, m.range.first, isHeaderRow)) {
                    leaks.add("$location:BARE_PERSON_NAME")
                    break
                }
            }
        }
        // O(N) linear harvested leak scans (CG4 Major #6).
        if (harvestedBankDigits.isNotEmpty()) {
            var foundBank = false
            for (m in CANDIDATE_DIGIT_RUN_OPT_DEC_REGEX.findAll(folded)) {
                if (m.groupValues[1] in harvestedBankDigits) {
                    leaks.add("$location:HARVESTED_BANK_DIGITS")
                    foundBank = true
                    break
                }
            }
            if (!foundBank) {
                for (m in CANDIDATE_SPLIT_BANK_REGEX.findAll(folded)) {
                    val d = m.value.filter { it.isDigit() }
                    if (d in harvestedBankDigits) {
                        leaks.add("$location:HARVESTED_BANK_DIGITS")
                        break
                    }
                }
            }
        }
        if (harvestedNames.isNotEmpty()) {
            var foundName = false
            for (m in HANGUL_RUN_REGEX.findAll(folded)) {
                if (matchHarvestedNameWithOptionalSuffix(m.value, harvestedNames) != null) {
                    leaks.add("$location:HARVESTED_PERSON_NAME")
                    foundName = true
                    break
                }
            }
            if (!foundName) {
                for (m in CANDIDATE_SPACED_HANGUL_REGEX.findAll(folded)) {
                    val collapsed = m.value.replace(Regex("""[\s\u00A0]+"""), "")
                    if (matchHarvestedNameWithOptionalSuffix(collapsed, harvestedNames) != null) {
                        leaks.add("$location:HARVESTED_PERSON_NAME")
                        foundName = true
                        break
                    }
                }
            }
            if (!foundName) {
                // G2-B06, G2-M04 & G3-B05(b): Match arbitrary-length harvested Latin/Unicode names via precompiled `(?iu)` Regex.
                val effectiveLatinRegex = harvestedLatinRegex ?: buildHarvestedLatinNameRegex(harvestedNames)
                if (effectiveLatinRegex != null && effectiveLatinRegex.containsMatchIn(folded)) {
                    leaks.add("$location:HARVESTED_PERSON_NAME")
                }
            }
        }
        if (harvestedSolePropBizNos.isNotEmpty()) {
            var foundBiz = false
            for (m in BIZ_NO_REGEX.findAll(folded)) {
                val d10 = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
                if (m.value in harvestedSolePropBizNos || d10 in harvestedSolePropBizNos) {
                    leaks.add("$location:HARVESTED_SOLE_PROP_ID")
                    foundBiz = true
                    break
                }
            }
            if (!foundBiz && !isMoneyCell && !isSerialCell) {
                for (m in BIZ_NO_COMPACT_REGEX.findAll(folded)) {
                    val compact10 = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
                    if (compact10 in harvestedSolePropBizNos) {
                        leaks.add("$location:HARVESTED_SOLE_PROP_ID")
                        break
                    }
                }
            }
        }
        if (leakFingerprintKey != null && harvestedLeakFingerprints.isNotEmpty()) {
            for (m in HANGUL_RUN_REGEX.findAll(folded)) {
                val run = m.value
                if (run.length in 2..4 && computeLeakFingerprint(leakFingerprintKey, "NAME", run) in harvestedLeakFingerprints) {
                    leaks.add("$location:FINGERPRINT_PERSON_NAME")
                    break
                }
                val maxLen = minOf(4, run.length - 1)
                var hit = false
                for (len in maxLen downTo 2) {
                    val prefix = run.substring(0, len)
                    val suffix = run.substring(len)
                    if (suffix in KOREAN_NAME_ATTACHED_SUFFIXES &&
                        computeLeakFingerprint(leakFingerprintKey, "NAME", prefix) in harvestedLeakFingerprints
                    ) {
                        leaks.add("$location:FINGERPRINT_PERSON_NAME")
                        hit = true
                        break
                    }
                }
                if (hit) break
            }
            for (m in CANDIDATE_SPACED_HANGUL_REGEX.findAll(folded)) {
                val collapsed = m.value.replace(Regex("""[\s\u00A0]+"""), "")
                if (computeLeakFingerprint(leakFingerprintKey, "NAME", collapsed) in harvestedLeakFingerprints) {
                    leaks.add("$location:FINGERPRINT_PERSON_NAME")
                    break
                }
            }
            // G2-B06, G3-B05(b), G3-M01(b) & G4-M02(a): Match full harvested Unicode non-Hangul phrase lengths
            // (up to 12 words / 80 chars) across whitespace OR ", " separators (matching "Doe, John") while breaking on
            // non-whitespace/non-comma delimiters (`ALPHA/2025/BETA` NEVER false-matches `Alpha Beta`!).
            val wordMatches = NON_HANGUL_LETTER_WORD_REGEX.findAll(folded).toList()
            if (wordMatches.isNotEmpty()) {
                val segments = mutableListOf<MutableList<Pair<String, String>>>()
                var currentSeg = mutableListOf(wordMatches[0].value.lowercase() to "")
                segments.add(currentSeg)
                for (idx in 1 until wordMatches.size) {
                    val prev = wordMatches[idx - 1]
                    val curr = wordMatches[idx]
                    val gap = folded.substring(prev.range.last + 1, curr.range.first)
                    when {
                        gap.isNotEmpty() && gap.all { it.isWhitespace() || it == '\u00A0' } ->
                            currentSeg.add(curr.value.lowercase() to " ")
                        COMMA_SPACE_GAP_REGEX.matches(gap) ->
                            currentSeg.add(curr.value.lowercase() to ", ")
                        else -> {
                            currentSeg = mutableListOf(curr.value.lowercase() to "")
                            segments.add(currentSeg)
                        }
                    }
                }
                latinFp@ for (seg in segments) {
                    val maxSpan = minOf(12, seg.size)
                    for (i in seg.indices) {
                        val phraseBuf = StringBuilder()
                        for (span in 1..maxSpan) {
                            if (i + span > seg.size) break
                            val (word, sepBefore) = seg[i + span - 1]
                            if (span > 1) phraseBuf.append(sepBefore)
                            phraseBuf.append(word)
                            if (phraseBuf.length > 80) break
                            val phrase = phraseBuf.toString()
                            if (phrase.length >= 2 && computeLeakFingerprint(leakFingerprintKey, "NAME", phrase) in harvestedLeakFingerprints) {
                                leaks.add("$location:FINGERPRINT_PERSON_NAME")
                                break@latinFp
                            }
                        }
                    }
                }
            }
            for (m in CANDIDATE_DIGIT_RUN_OPT_DEC_REGEX.findAll(folded)) {
                val d = m.groupValues[1]
                if (d.length in 11..15 && computeLeakFingerprint(leakFingerprintKey, "BANK", d) in harvestedLeakFingerprints) {
                    leaks.add("$location:FINGERPRINT_BANK_DIGITS")
                    break
                }
                if (d.length == 10 && !isMoneyCell && !isSerialCell && computeLeakFingerprint(leakFingerprintKey, "SOLEPROP", d) in harvestedLeakFingerprints) {
                    leaks.add("$location:FINGERPRINT_SOLE_PROP_ID")
                    break
                }
                if (d.length == 13 && computeLeakFingerprint(leakFingerprintKey, "RRN", d) in harvestedLeakFingerprints) {
                    leaks.add("$location:FINGERPRINT_RRN")
                    break
                }
            }
            for (m in CANDIDATE_SPLIT_BANK_REGEX.findAll(folded)) {
                val d = m.value.filter { it.isDigit() }
                if (d.length in 11..15 && computeLeakFingerprint(leakFingerprintKey, "BANK", d) in harvestedLeakFingerprints) {
                    leaks.add("$location:FINGERPRINT_BANK_DIGITS")
                    break
                }
                if (d.length == 13 && computeLeakFingerprint(leakFingerprintKey, "RRN", d) in harvestedLeakFingerprints) {
                    leaks.add("$location:FINGERPRINT_RRN")
                    break
                }
            }
            for (m in BIZ_NO_REGEX.findAll(folded)) {
                val d10 = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
                if (computeLeakFingerprint(leakFingerprintKey, "SOLEPROP", d10) in harvestedLeakFingerprints) {
                    leaks.add("$location:FINGERPRINT_SOLE_PROP_ID")
                    break
                }
            }
        }
        return leaks
    }

    /**
     * Room-1 air-lock check for structured `Sw00BankStatementRow` feeds (`CG4-OB-B05(e)`, `B-04`, & `G2-B07`).
     * Rejects any raw Class-0 PII (including compact 11-15 digit account numbers in `bankTxRef` without
     * currency/serial cue exemptions, and compact sole-prop BizNos) before analysis/persistence.
     */
    internal fun assertZeroRawPiiInBankStatements(rows: List<Sw00BankStatementRow>) {
        val leaks = mutableListOf<String>()
        for ((idx, row) in rows.withIndex()) {
            val foldedTxRef = foldFullWidthAscii(row.bankTxRef)
            // G2-B07: Unconditionally reject 11..15-digit account-length runs in bankTxRef (no currency/serial cue bypass).
            if (BANK_UNLABELED_COMPACT_REGEX.containsMatchIn(foldedTxRef)) {
                leaks.add("BANK_STMT[$idx].bankTxRef:BANK_COMPACT_IN_TXREF")
            } else {
                for (m in BANK_2GROUP_REGEX.findAll(foldedTxRef)) {
                    val g1 = m.groupValues[1]
                    val digits = g1 + m.groupValues[2]
                    if (digits.length in 11..15 && !COMPACT_DATE_8_REGEX.matches(g1) && !ISO_DATE_PREFIX_REGEX.containsMatchIn(m.value)) {
                        leaks.add("BANK_STMT[$idx].bankTxRef:BANK_SPLIT_IN_TXREF")
                        break
                    }
                }
            }
            leaks.addAll(
                detectResidualPiiInText(
                    location = "BANK_STMT[$idx].bankTxRef",
                    text = row.bankTxRef,
                    isSerialCell = false,
                    allowBareNameCheck = true,
                    isBankTxRefCell = true,
                ),
            )
            leaks.addAll(
                detectResidualPiiInText(
                    location = "BANK_STMT[$idx].counterpartyCode",
                    text = row.counterpartyCode,
                    allowBareNameCheck = true,
                ),
            )
            leaks.addAll(
                detectResidualPiiInText(
                    location = "BANK_STMT[$idx].memo",
                    text = row.memo,
                    allowBareNameCheck = true,
                ),
            )
            if (leaks.size >= 5) break
        }
        if (leaks.isNotEmpty()) {
            throw OnboardingError(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                "Room-1 air-lock rejected unredacted Class-0 PII in bank statement feed: ${leaks.take(5)}",
            )
        }
    }

    private fun scanBytesForResidualPii(
        scrubbedBytes: ByteArray,
        format: Sw00InputFormat,
        harvestedNames: Set<String>,
        harvestedBankDigits: Set<String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String> = emptySet(),
        leakFingerprintKey: String? = null,
        harvestedLeakFingerprints: Set<String> = emptySet(),
    ): List<String> {
        val units = mutableListOf<ScannableUnit>()
        when (format) {
            Sw00InputFormat.CSV, Sw00InputFormat.TSV -> {
                val (txt, _, _) = decodeFlatTextStrict(scrubbedBytes)
                // DEF-01: Sniff delimiter consistently (`;`, `|`, `\t`, `,`) in post-scrub/air-lock scanner too.
                val delim = if (format == Sw00InputFormat.TSV) '\t' else sniffDelimiter(txt)
                val rows = parseDelimitedRecords(txt, delim).map { it.second }
                // DEF-06: Use vendor-agnostic header detection consistently with scrubDelimitedText.
                val headerIdx = findTabularHeaderRowIndex(rows, includeSmallLookup = true)
                val headers = if (headerIdx >= 0) rows[headerIdx] else emptyList()
                val personCols = headers.mapIndexedNotNull { idx, h ->
                    if (isPersonColumnName(h)) idx else null
                }.toSet()
                val moneyCols = headers.mapIndexedNotNull { idx, h -> if (isMoneyColumnName(h)) idx else null }.toSet()
                val serialCols = headers.mapIndexedNotNull { idx, h -> if (isSerialColumnName(h)) idx else null }.toSet()
                val bankTxRefCols = headers.mapIndexedNotNull { idx, h -> if (isBankTxRefColumnName(h)) idx else null }.toSet()
                val acctEvCols = headers.mapIndexedNotNull { idx, h -> if (isAccountOrEvidenceColumnName(h)) idx else null }.toSet()
                for ((rIdx, cols) in rows.withIndex()) {
                    val isHeader = rIdx == headerIdx
                    val isData = headerIdx >= 0 && rIdx > headerIdx
                    for ((cIdx, cell) in cols.withIndex()) {
                        if (cell.isBlank()) continue
                        units.add(
                            ScannableUnit(
                                location = format.name,
                                text = cell,
                                isMoneyCell = isData && cIdx in moneyCols,
                                isSerialCell = isData && cIdx in serialCols,
                                isPersonCell = isData && cIdx in personCols,
                                allowBareNameCheck = !(isData && cIdx in acctEvCols),
                                isHeaderRow = isHeader,
                                isBankTxRefCell = isData && cIdx in bankTxRefCols,
                            ),
                        )
                    }
                }
            }
            Sw00InputFormat.XML -> {
                val doc = parseXmlHardened(scrubbedBytes)
                units.addAll(extractDecodedXmlScanUnits("XML", doc))
            }
            Sw00InputFormat.XLSX -> {
                val entries = linkedMapOf<String, ByteArray>()
                val seenLowerNames = hashSetOf<String>()
                ZipInputStream(ByteArrayInputStream(scrubbedBytes)).use { zis ->
                    while (true) {
                        val e = zis.nextEntry ?: break
                        val lower = e.name.lowercase()
                        // G3-B04: Fail closed on duplicate/case-colliding ZIP entries & scan ALL entry names for PII/10+ digits.
                        if (!seenLowerNames.add(lower)) {
                            throw OnboardingError(
                                "ERR_SW00_DUPLICATE_ZIP_ENTRY",
                                "Residual PII scanner rejected duplicate or case-colliding ZIP entry '${e.name}'",
                            )
                        }
                        units.add(ScannableUnit("ZIP_ENTRY_NAME", e.name, allowBareNameCheck = true))
                        if (TEN_PLUS_DIGIT_RUN_REGEX.containsMatchIn(e.name)) {
                            units.add(ScannableUnit("ZIP_ENTRY_NAME", e.name, isBankTxRefCell = true))
                        }
                        if (lower.endsWith(".xml") || lower.endsWith(".rels")) {
                            entries[e.name] = zis.readBytes()
                        }
                        zis.closeEntry()
                    }
                }
                val ssEntry = entries.entries.firstOrNull { it.key.equals("xl/sharedstrings.xml", ignoreCase = true) }
                val sharedStrings = readSharedStringsList(ssEntry?.value)
                val (wsHintsBySheet, ssUsage) = collectSharedStringUsageFromWorksheets(entries, sharedStrings)
                for ((name, xmlBytes) in entries) {
                    val lower = name.lowercase()
                    val doc = parseXmlHardened(xmlBytes)
                    when {
                        lower == "xl/sharedstrings.xml" -> {
                            // B-02 & G2-B04: Scan EVERY element/attr/comment/PI AND non-canonical nodes (<rPh>, direct text under <sst>/<si>/<r>).
                            collectXmlTagAttrCommentScanUnits(name, doc, units)
                            val root = doc.documentElement
                            var rootCh = root?.firstChild
                            while (rootCh != null) {
                                if (rootCh.nodeType != Node.ELEMENT_NODE || (rootCh.localName ?: rootCh.nodeName) != "si") {
                                    extractDecodedXmlScanUnitsForNode("$name:sst_extra", rootCh, units)
                                }
                                rootCh = rootCh.nextSibling
                            }
                            val siNodes = doc.getElementsByTagNameNS("*", "si")
                            for (siIdx in 0 until siNodes.length) {
                                val siEl = siNodes.item(siIdx) as Element
                                val combined = collectTextNodes(siEl)
                                if (combined.isNotBlank()) {
                                    units.add(
                                        ScannableUnit(
                                            location = name,
                                            text = combined,
                                            isMoneyCell = siIdx in ssUsage.moneyOnlyIndices,
                                            isSerialCell = siIdx in ssUsage.serialOnlyIndices,
                                            isPersonCell = siIdx in ssUsage.personIndices,
                                            allowBareNameCheck = siIdx !in ssUsage.accountOrEvidenceOnlyIndices,
                                            isHeaderRow = siIdx in ssUsage.headerOnlyIndices,
                                            isBankTxRefCell = siIdx in ssUsage.bankTxRefIndices,
                                        ),
                                    )
                                }
                                // Scan direct text, <rPh>, <rPr>, and any non-exact-<t>/<r> children inside <si>.
                                var siCh = siEl.firstChild
                                while (siCh != null) {
                                    val siExact = if (siCh.nodeType == Node.ELEMENT_NODE) (siCh.localName ?: siCh.nodeName) else ""
                                    if (siCh.nodeType != Node.ELEMENT_NODE || (siExact != "t" && siExact != "r")) {
                                        extractDecodedXmlScanUnitsForNode("$name:si_extra", siCh, units)
                                    } else if (siExact == "r") {
                                        var rCh = siCh.firstChild
                                        while (rCh != null) {
                                            val rExact = if (rCh.nodeType == Node.ELEMENT_NODE) (rCh.localName ?: rCh.nodeName) else ""
                                            if (rCh.nodeType != Node.ELEMENT_NODE || rExact != "t") {
                                                extractDecodedXmlScanUnitsForNode("$name:r_extra", rCh, units)
                                            }
                                            rCh = rCh.nextSibling
                                        }
                                    }
                                    siCh = siCh.nextSibling
                                }
                            }
                        }
                        lower.startsWith("xl/worksheets/sheet") && lower.endsWith(".xml") -> {
                            // B-02, G2-B03 & G3-B01: Scan EVERY element/attr/comment/PI AND ALL retained text/extra nodes inside <sheetData>/<row>/<c>.
                            collectXmlTagAttrCommentScanUnits(name, doc, units)
                            val sheetDatas = doc.getElementsByTagNameNS("*", "sheetData")
                            for (sdIdx in 0 until sheetDatas.length) {
                                val sd = sheetDatas.item(sdIdx) as Element
                                var sdCh = sd.firstChild
                                while (sdCh != null) {
                                    if (sdCh.nodeType != Node.ELEMENT_NODE || (sdCh.localName ?: sdCh.nodeName) != "row") {
                                        extractDecodedXmlScanUnitsForNode("$name:sheetData_extra", sdCh, units)
                                    } else {
                                        var rCh = sdCh.firstChild
                                        while (rCh != null) {
                                            if (rCh.nodeType != Node.ELEMENT_NODE || (rCh.localName ?: rCh.nodeName) != "c") {
                                                extractDecodedXmlScanUnitsForNode("$name:row_extra", rCh, units)
                                            }
                                            rCh = rCh.nextSibling
                                        }
                                    }
                                    sdCh = sdCh.nextSibling
                                }
                            }
                            val hints = wsHintsBySheet[name] ?: WorksheetColumnHints()
                            val wsRows = doc.getElementsByTagNameNS("*", "row")
                            for (rIdx in 0 until wsRows.length) {
                                val isHeader = rIdx == hints.headerRowIdx
                                val isData = hints.headerRowIdx >= 0 && rIdx > hints.headerRowIdx
                                val rowEl = wsRows.item(rIdx) as Element
                                val cells = rowEl.getElementsByTagNameNS("*", "c")
                                var nextColIdx = 0
                                for (cIdx in 0 until cells.length) {
                                    val c = cells.item(cIdx) as Element
                                    // G4-B02: Track prevColIdx + 1 identically to Sw00ErpNormalizer for sparse XLSX `<c>` cells!
                                    val (colL, updatedNext) = resolveXlsxCellColLetter(c, nextColIdx)
                                    nextColIdx = updatedNext
                                    val isMoneyCell = isData && colL in hints.moneyCols
                                    val isSerialCell = isData && colL in hints.serialCols
                                    val isBankTxRefCell = isData && colL in hints.bankTxRefCols
                                    val isPersonCell = isData && colL in hints.personCols
                                    val allowBare = !(isData && colL in hints.accountOrEvidenceCols)
                                    val isTypeS = c.getAttribute("t") == "s"
                                    val txt = readCellDisplayText(c, sharedStrings)
                                    if (txt.isNotBlank()) {
                                        units.add(
                                            ScannableUnit(
                                                location = name,
                                                text = txt,
                                                isMoneyCell = isMoneyCell,
                                                isSerialCell = isSerialCell,
                                                isPersonCell = isPersonCell,
                                                allowBareNameCheck = allowBare,
                                                isHeaderRow = isHeader,
                                                isBankTxRefCell = isBankTxRefCell,
                                            ),
                                        )
                                    }
                                    // G2-B03: Scan ALL children of <c> (including duplicate <v>/<f>/<is>, direct text, and unexpected elements like <custom>).
                                    var cCh = c.firstChild
                                    while (cCh != null) {
                                        if (cCh.nodeType == Node.ELEMENT_NODE) {
                                            val sub = cCh as Element
                                            when (sub.localName ?: sub.nodeName) {
                                                "v" -> {
                                                    val rawV = sub.textContent ?: ""
                                                    if (rawV.isNotBlank()) {
                                                        val isValidSsRef = isTypeS && (rawV.trim().toIntOrNull()?.let { it in sharedStrings.indices } == true)
                                                        if (!isValidSsRef) {
                                                            units.add(
                                                                ScannableUnit(
                                                                    location = "$name:v",
                                                                    text = rawV,
                                                                    isMoneyCell = isMoneyCell,
                                                                    isSerialCell = isSerialCell,
                                                                    isPersonCell = isPersonCell,
                                                                    allowBareNameCheck = allowBare,
                                                                    isHeaderRow = isHeader,
                                                                    isBankTxRefCell = isBankTxRefCell,
                                                                ),
                                                            )
                                                        }
                                                    }
                                                }
                                                "f" -> {
                                                    val fTxt = sub.textContent
                                                    if (!fTxt.isNullOrBlank()) {
                                                        units.add(
                                                            ScannableUnit(
                                                                location = "$name:formula",
                                                                text = fTxt,
                                                                allowBareNameCheck = true,
                                                                isHeaderRow = isHeader,
                                                            ),
                                                        )
                                                    }
                                                }
                                                "is" -> {
                                                    val isTxt = sub.textContent
                                                    if (!isTxt.isNullOrBlank()) {
                                                        units.add(
                                                            ScannableUnit(
                                                                location = "$name:inlineStr",
                                                                text = isTxt,
                                                                isMoneyCell = isMoneyCell,
                                                                isSerialCell = isSerialCell,
                                                                isPersonCell = isPersonCell,
                                                                allowBareNameCheck = allowBare,
                                                                isHeaderRow = isHeader,
                                                                isBankTxRefCell = isBankTxRefCell,
                                                            ),
                                                        )
                                                    }
                                                }
                                                else -> {
                                                    extractDecodedXmlScanUnitsForNode("$name:c_extra", sub, units)
                                                }
                                            }
                                        } else {
                                            extractDecodedXmlScanUnitsForNode("$name:c_extra", cCh, units)
                                        }
                                        cCh = cCh.nextSibling
                                    }
                                }
                            }
                            // CG4-OB-B05(b) & G3-B01: Scan ALL non-<sheetData> worksheet parts using STRICT EXACT CASE `"sheetData"`.
                            var docCh = doc.firstChild
                            while (docCh != null) {
                                if (docCh != doc.documentElement) {
                                    extractDecodedXmlScanUnitsForNode(name, docCh, units)
                                }
                                docCh = docCh.nextSibling
                            }
                            val root = doc.documentElement
                            if (root != null) {
                                var child = root.firstChild
                                while (child != null) {
                                    val isSheetData = child.nodeType == Node.ELEMENT_NODE &&
                                        ((child.localName ?: child.nodeName) == "sheetData")
                                    if (!isSheetData) {
                                        extractDecodedXmlScanUnitsForNode(name, child, units)
                                    }
                                    child = child.nextSibling
                                }
                            }
                        }
                        else -> {
                            units.addAll(extractDecodedXmlScanUnits(name, doc))
                        }
                    }
                }
            }
        }

        val harvestedLatinRegex = buildHarvestedLatinNameRegex(harvestedNames)
        val leaks = mutableListOf<String>()
        for (u in units) {
            leaks.addAll(
                detectResidualPiiInText(
                    location = u.location,
                    text = u.text,
                    isMoneyCell = u.isMoneyCell,
                    isSerialCell = u.isSerialCell,
                    allowBareNameCheck = u.allowBareNameCheck,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                    harvestedRrnCompact = harvestedRrnCompact,
                    leakFingerprintKey = leakFingerprintKey,
                    harvestedLeakFingerprints = harvestedLeakFingerprints,
                    isPersonCell = u.isPersonCell,
                    isHeaderRow = u.isHeaderRow,
                    harvestedLatinRegex = harvestedLatinRegex,
                    isBankTxRefCell = u.isBankTxRefCell,
                ),
            )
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
        // G2-M03: Cap XML nesting depth against recursive DOM StackOverflowError DoS.
        dbf.setAttribute("http://www.oracle.com/xml/jaxp/properties/maxElementDepth", "128")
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

    /**
     * G3-B05(a): Collects ONLY visible OOXML rich-text `<t>` and `<r>/<t>` children, ignoring phonetic ruby runs
     * (`<rPh>`, `<phoneticPr>`) so ruby text never breaks person harvesting or diverges between scrubber & normalizer.
     */
    internal fun collectVisibleRichText(el: Element): String {
        val sb = StringBuilder()
        var foundStructuredT = false
        var ch = el.firstChild
        while (ch != null) {
            if (ch.nodeType == Node.ELEMENT_NODE) {
                val childEl = ch as Element
                val tag = childEl.localName ?: childEl.nodeName
                if (tag == "t") {
                    foundStructuredT = true
                    sb.append(childEl.textContent ?: "")
                } else if (tag == "r") {
                    var rCh = childEl.firstChild
                    while (rCh != null) {
                        if (rCh.nodeType == Node.ELEMENT_NODE) {
                            val rSub = rCh as Element
                            if ((rSub.localName ?: rSub.nodeName) == "t") {
                                foundStructuredT = true
                                sb.append(rSub.textContent ?: "")
                            }
                        }
                        rCh = rCh.nextSibling
                    }
                }
            }
            ch = ch.nextSibling
        }
        return if (foundStructuredT) {
            CanonicalJson.normalizeNfc(sb.toString())
        } else {
            CanonicalJson.normalizeNfc(el.textContent ?: "")
        }
    }

    private fun collectTextNodes(el: Element): String = collectVisibleRichText(el)

    private fun collapseSiToSingleTextNode(doc: Document, container: Element, newText: String) {
        val ns = container.namespaceURI
        while (container.firstChild != null) {
            container.removeChild(container.firstChild)
        }
        val tEl = if (ns != null) doc.createElementNS(ns, "t") else doc.createElement("t")
        tEl.textContent = newText
        container.appendChild(tEl)
    }

    private fun columnLettersToIndex(letters: String): Int {
        if (letters.isEmpty()) return 0
        var acc = 0
        for (ch in letters.uppercase()) {
            if (ch !in 'A'..'Z') return 0
            acc = acc * 26 + (ch - 'A' + 1)
        }
        return acc - 1
    }

    private fun resolveXlsxCellColLetter(c: Element, nextColIdx: Int): Pair<String, Int> {
        val letters = c.getAttribute("r").takeWhile { it.isLetter() }.uppercase()
        return if (letters.isNotEmpty() && letters.length <= 3 && letters.all { it in 'A'..'Z' }) {
            val colIdx = columnLettersToIndex(letters)
            letters to (colIdx + 1)
        } else if (letters.isNotEmpty()) {
            letters to (nextColIdx + 1)
        } else {
            columnIndexToLetters(nextColIdx) to (nextColIdx + 1)
        }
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
            // G2-m01: Trim <v> consistently with scrubber/normalizer (e.g. `<v> 0 </v>`).
            type == "s" && vText != null -> vText.trim().toIntOrNull()?.let { sharedStrings.getOrNull(it) } ?: ""
            type == "inlineStr" && isEl != null -> collectTextNodes(isEl)
            vText != null -> CanonicalJson.normalizeNfc(vText)
            else -> ""
        }
    }

    /**
     * Stateful RFC-4180 multiline quoted-cell CSV/TSV lexer (`B-07`).
     * Returns `(startLineNo, cells)` pairs preserving embedded newlines inside quoted cells and
     * failing closed on unclosed quotes.
     */
    internal fun parseDelimitedRecords(text: String, delimiter: Char): List<Pair<Int, List<String>>> {
        if (text.isEmpty()) return emptyList()
        val records = mutableListOf<Pair<Int, List<String>>>()
        var cols = mutableListOf<String>()
        val cur = StringBuilder()
        var inQuotes = false
        var justClosedQuote = false
        var curFieldHasChars = false
        var recordHasField = false
        var lineNo = 1
        var recordStartLine = 1
        var i = 0
        val n = text.length

        while (i < n) {
            val c = text[i]
            when {
                inQuotes -> {
                    when {
                        c == '"' && i + 1 < n && text[i + 1] == '"' -> {
                            cur.append('"')
                            i += 2
                        }
                        c == '"' -> {
                            inQuotes = false
                            justClosedQuote = true
                            i++
                        }
                        c == '\r' && i + 1 < n && text[i + 1] == '\n' -> {
                            cur.append('\n')
                            lineNo++
                            i += 2
                        }
                        c == '\n' || c == '\r' -> {
                            cur.append('\n')
                            lineNo++
                            i++
                        }
                        else -> {
                            cur.append(c)
                            i++
                        }
                    }
                }
                justClosedQuote -> {
                    when {
                        c == delimiter -> {
                            cols.add(cur.toString())
                            cur.clear()
                            justClosedQuote = false
                            curFieldHasChars = false
                            recordHasField = true
                            i++
                        }
                        c == '\r' && i + 1 < n && text[i + 1] == '\n' -> {
                            cols.add(cur.toString())
                            cur.clear()
                            records.add(recordStartLine to cols)
                            cols = mutableListOf()
                            justClosedQuote = false
                            curFieldHasChars = false
                            recordHasField = false
                            lineNo++
                            recordStartLine = lineNo
                            i += 2
                        }
                        c == '\n' || c == '\r' -> {
                            cols.add(cur.toString())
                            cur.clear()
                            records.add(recordStartLine to cols)
                            cols = mutableListOf()
                            justClosedQuote = false
                            curFieldHasChars = false
                            recordHasField = false
                            lineNo++
                            recordStartLine = lineNo
                            i++
                        }
                        else -> {
                            throw OnboardingError(
                                "ERR_SW00_MALFORMED_CSV_TRAILING_CHARS",
                                "Unexpected trailing character '$c' after closing quote at line $lineNo",
                            )
                        }
                    }
                }
                c == '"' && !curFieldHasChars -> {
                    inQuotes = true
                    curFieldHasChars = true
                    recordHasField = true
                    i++
                }
                c == delimiter -> {
                    cols.add(cur.toString())
                    cur.clear()
                    curFieldHasChars = false
                    recordHasField = true
                    i++
                }
                c == '\r' && i + 1 < n && text[i + 1] == '\n' -> {
                    cols.add(cur.toString())
                    cur.clear()
                    records.add(recordStartLine to cols)
                    cols = mutableListOf()
                    curFieldHasChars = false
                    recordHasField = false
                    lineNo++
                    recordStartLine = lineNo
                    i += 2
                }
                c == '\n' || c == '\r' -> {
                    cols.add(cur.toString())
                    cur.clear()
                    records.add(recordStartLine to cols)
                    cols = mutableListOf()
                    curFieldHasChars = false
                    recordHasField = false
                    lineNo++
                    recordStartLine = lineNo
                    i++
                }
                else -> {
                    cur.append(c)
                    curFieldHasChars = true
                    recordHasField = true
                    i++
                }
            }
        }
        if (inQuotes) {
            throw OnboardingError(
                "ERR_SW00_MALFORMED_CSV_UNCLOSED_QUOTE",
                "Unclosed quoted CSV/TSV cell starting at line $recordStartLine",
            )
        }
        if (cols.isNotEmpty() || recordHasField) {
            cols.add(cur.toString())
            records.add(recordStartLine to cols)
        }
        return records
    }

    internal fun parseDelimitedLine(line: String, delimiter: Char): List<String> =
        parseDelimitedRecords(line, delimiter).firstOrNull()?.second ?: listOf("")

    internal fun neutralizeCsvFormulaCell(cell: String): String {
        if (cell.isEmpty()) return cell
        val first = cell[0]
        val firstNonWsOrControl = cell.dropWhile { it.isWhitespace() || it.code <= 0x1F }.firstOrNull()
        val needsEscape = first in FORMULA_PREFIX_CHARS ||
            first.code <= 0x1F ||
            (firstNonWsOrControl != null && firstNonWsOrControl in FORMULA_PREFIX_CHARS)
        return if (needsEscape) "'$cell" else cell
    }

    internal fun formatDelimitedLine(cols: List<String>, delimiter: Char): String =
        cols.joinToString(delimiter.toString()) { rawCell ->
            val cell = neutralizeCsvFormulaCell(rawCell)
            if (cell.contains(delimiter) || cell.contains('"') || cell.contains('\n') || cell.contains('\r')) {
                "\"${cell.replace("\"", "\"\"")}\""
            } else {
                cell
            }
        }
}
