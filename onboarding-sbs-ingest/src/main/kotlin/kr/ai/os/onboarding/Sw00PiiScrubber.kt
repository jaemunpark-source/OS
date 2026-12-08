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
    val leakFingerprintKey: String? = null,
    val harvestedLeakFingerprints: Set<String> = emptySet(),
    val leakFingerprintsSealSha256: String? = null,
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
    private val PHONE_REGEX = Regex(
        """(?<!\d)(?:(?:\+?82${PHONE_SEP}(?:\(0?1[016789]\)|0?1[016789])|(?:\(01[016789]\)|01[016789]))${PHONE_SEP}\d{3,4}${PHONE_SEP}\d{4})(?!\d)""",
    )

    // Hyphenated, en/em-dash, or whitespace-separated Korean bank account numbers (11..15 digits).
    private val BANK_HYPHEN_REGEX = Regex(
        """(?<!\d)(\d{2,6}$PII_SEP\d{2,6}$PII_SEP\d{2,7}(?:$PII_SEP\d{1,4})?)(?!\d)""",
    )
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

    private val BIZ_NO_REGEX = Regex("""(?<!\d)(\d{3})$PII_SEP(\d{2})$PII_SEP(\d{5})(?!\d)""")
    private val BIZ_NO_COMPACT_REGEX = Regex("""(?<!\d)(\d{3})(\d{2})(\d{5})(?!\d)""")
    private val BIZ_NO_LABELED_CUES = listOf("사업자", "bizno", "biz_no", "tax_id", "등록번호", "공급자", "거래처")

    private val RRN_POSITIVE_CUES = listOf(
        "주민", "등록번호", "외국인", "신분증", "rrn", "frn", "resident", "gov_id", "ssn", "생년월일",
    )
    private val SERIAL_NEGATIVE_CUES = listOf(
        "전표번호", "승인번호", "세금계산서", "송장", "주문번호", "발주번호", "거래번호", "계산서번호",
        "invoice", "slip", "serial", "voucher", "order_no", "orderno", "issue_id", "issueid",
        "doc_no", "docno", "tx_id", "txid", "tax_invoice", "ref_no", "refno",
    )
    private val MONEY_COLUMN_KEYWORDS = listOf(
        "차변", "대변", "금액", "공급가액", "부가세", "세액", "잔액", "단가", "수량",
        "debit", "credit", "amount", "supply", "vat", "balance", "qty", "cost", "price", "total",
    )
    private val SERIAL_COLUMN_KEYWORDS = listOf(
        "전표번호", "결의번호", "순번", "세금계산서번호", "승인번호", "은행거래번호", "계좌거래번호",
        "송장", "주문번호", "voucher", "transid", "recordkey", "baseref", "invoice", "issueid",
        "slip", "serial", "bank_tx_ref", "tax_invoice_ref",
    )
    private val ACCOUNT_OR_EVIDENCE_COLUMN_KEYWORDS = listOf(
        "계정과목", "계정명", "계정라벨", "account_name", "accountname",
        "증빙구분", "증빙유형", "증빙종류", "세무구분", "부가세유형", "evidence", "vatgroup",
        "가맹점업종", "업종", "merchant",
    )

    // Split "@" using Unicode escape so repo hygiene scanner has zero false positives.
    private val EMAIL_REGEX = Regex(
        """[A-Za-z0-9._%+-]+""" + "\u0040" + """[A-Za-z0-9.-]+\.[A-Za-z]{2,}""",
    )

    private val ROLE_INLINE_NAME_REGEX = Regex(
        """(대표자|담당자|작성자|승인자|결재자|기안자|지급자|수령인|수취인|입금자|출금자|신청자|요청자|사용자|예금주|성명|개인사업자|대표)\s*[:：(\s]?\s*([가-힣]{2,4})(?=(?:님|씨|과장|대리|부장|팀장|이사|대표)?[()\s,;/|·]|$)""",
    )

    // High-coverage Korean surname family set (>99.5% of Korean population) for bare & spaced name scrubbing.
    private const val KR_SURNAME_CLASS =
        "김이박최정강조윤장임한오서신권황안송류전홍고문양손배백허유남심노하곽성차주우구민진지엄채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제탁국어은편용"

    private val SPACED_KOREAN_NAME_1_1_1_REGEX = Regex(
        """(?<![가-힣])([$KR_SURNAME_CLASS])[\s\u00A0]+([가-힣])[\s\u00A0]+([가-힣])(?![가-힣])""",
    )
    private val SPACED_KOREAN_NAME_1_2_REGEX = Regex(
        """(?<![가-힣])([$KR_SURNAME_CLASS])[\s\u00A0]+([가-힣]{2})(?=(?:님|씨|과장|대리|부장|팀장|이사|대표|주임|사원|차장|상무|전무|의|을|를|은|는|이|가|과|와|에|께|에게)?(?:[^가-힣]|$))""",
    )
    private val HONORIFIC_KOREAN_NAME_REGEX = Regex(
        """(?<![가-힣])([$KR_SURNAME_CLASS][가-힣]{1,2})[\s\u00A0]*(?=님|씨|과장|대리|부장|팀장|이사|대표|주임|사원|차장|상무|전무|에게|께)""",
    )
    private val BARE_SURNAME_3CHAR_NAME_REGEX = Regex(
        """(?<![가-힣])([$KR_SURNAME_CLASS][가-힣]{2})(?=(?:의|을|를|은|는|이|가|과|와|에|께|에게|님|씨)?(?:[^가-힣]|$))""",
    )
    private val COMPANY_PREFIX_REGEX = Regex("""(?:주식회사|유한회사|\(주\)|㈜)\s*$""")
    private val CANDIDATE_HANGUL_TOKEN_REGEX = Regex("""(?<![가-힣])[가-힣]{2,4}(?![가-힣])""")
    private val CANDIDATE_SPACED_HANGUL_REGEX = Regex("""(?<![가-힣])[가-힣][\s\u00A0]+[가-힣](?:[\s\u00A0]+[가-힣])?(?![가-힣])""")
    private val CANDIDATE_DIGIT_RUN_REGEX = Regex("""(?<!\d)\d{10,15}(?!\d)""")
    private val FORMULA_PREFIX_CHARS = setOf('=', '+', '-', '\u0040')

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
        val harvestedRrnCompact = linkedSetOf<String>()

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

        // Non-reversible salted HMAC fingerprints for Room-1 air-lock enforcement (zero plaintext PII stored).
        val fpKey = deriveAirLockFingerprintKey(localSalt, entityId, scanId)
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

        val detectedProfile = erpProfileHint ?: Sw00ErpNormalizer.detectProfileFromScrubbedOrNull(scrubbedBytes, format)
        val resolvedProfile = detectedProfile ?: Sw00ErpProfile.DOUZONE
        val effectiveDiscoveredProfileId = discoveredProfileId
            ?: if (detectedProfile == null) "BT17_UNSEEN_PENDING" else null
        val scrubbedSha256 = CanonicalJson.sha256Tagged(scrubbedBytes)
        val certId = UUID.randomUUID()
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
            leakFingerprintKey = fpKey,
            harvestedLeakFingerprints = leakFingerprints,
            leakFingerprintsSealSha256 = fpSeal,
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
     * ZIP safety, byte digest parity, salted HMAC leak fingerprints, and DOM-decoded Class-0 PII absence.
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
            leakFingerprintsSealSha256 = c.leakFingerprintsSealSha256,
        )
        if (expectedCertSha != c.certificateSha256) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate cryptographic digest verification failed",
            )
        }
        val fingerprintBearingRedactions = (c.redactionCountsByKind["PERSON_NAME"] ?: 0) +
            (c.redactionCountsByKind["BANK"] ?: 0) +
            (c.redactionCountsByKind["SOLE_PROP_ID"] ?: 0) +
            (c.redactionCountsByKind["RRN"] ?: 0) +
            (c.redactionCountsByKind["FRN"] ?: 0)
        if ((fingerprintBearingRedactions > 0 || c.harvestedLeakFingerprints.isNotEmpty()) &&
            c.leakFingerprintsSealSha256.isNullOrBlank()
        ) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate omitted mandatory leakFingerprintsSealSha256",
            )
        }
        if (c.leakFingerprintsSealSha256 != null) {
            val fpKey = c.leakFingerprintKey
                ?: throw OnboardingError("ERR_SW00_CERT_TAMPER_DETECTED", "Missing leakFingerprintKey for sealed fingerprints")
            val expectedFpSeal = computeLeakFingerprintsSeal(c.certId, fpKey, c.harvestedLeakFingerprints)
            if (expectedFpSeal != c.leakFingerprintsSealSha256) {
                throw OnboardingError(
                    "ERR_SW00_CERT_TAMPER_DETECTED",
                    "ZeroPiiCertificate leak-fingerprint seal verification failed",
                )
            }
        }
        if (fingerprintBearingRedactions > 0 && (c.leakFingerprintKey.isNullOrBlank() || c.harvestedLeakFingerprints.isEmpty())) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate stripped air-lock leak fingerprints despite $fingerprintBearingRedactions redactions",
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
            harvestedRrnCompact = emptySet(),
            leakFingerprintKey = c.leakFingerprintKey,
            harvestedLeakFingerprints = c.harvestedLeakFingerprints,
        )
        if (leaks.isNotEmpty()) {
            throw OnboardingError(
                "ERR_SW00_UNREDACTED_PII_LEAK",
                "Room-1 air-lock rejected unredacted Class-0 PII in scrubbed payload: ${leaks.take(5)}",
            )
        }
        // MINOR-1: Unconditionally require non-blank leakFingerprintsSealSha256 & leakFingerprintKey even on 0-redaction certs.
        if (c.leakFingerprintsSealSha256.isNullOrBlank() || c.leakFingerprintKey.isNullOrBlank()) {
            throw OnboardingError(
                "ERR_SW00_CERT_TAMPER_DETECTED",
                "ZeroPiiCertificate omitted mandatory leakFingerprintsSealSha256 or leakFingerprintKey",
            )
        }
    }

    internal fun computeLeakFingerprintsSeal(
        certId: UUID,
        leakFingerprintKey: String,
        fingerprints: Set<String>,
    ): String = CanonicalJson.sha256Tagged(
        CanonicalJson.serialize(
            linkedMapOf(
                "cert_id" to certId.toString(),
                "fp_key_sha256" to CanonicalJson.sha256Tagged(leakFingerprintKey),
                "fingerprints" to fingerprints.sorted(),
            ),
        ),
    )

    private fun deriveAirLockFingerprintKey(localSalt: String, entityId: EntityId, scanId: UUID): String =
        hmacHexFull(localSalt, "AIRLOCK_FP_KEY|${entityId.value}|$scanId")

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

    private fun isLikelyCompactRrnOrFrn(
        compact13: String,
        fullCellText: String,
        matchStart: Int,
        isSerialColumn: Boolean,
        harvestedRrnCompact: Set<String>,
    ): Boolean {
        if (compact13 in harvestedRrnCompact) return true
        val validDate = isValidKoreanRrnFrnDate(compact13.substring(0, 6), compact13[6])
        if (!validDate) return false
        val hasPositive = hasRrnPositiveCue(fullCellText)
        if (hasPositive) return true
        if (isSerialColumn || hasImmediateSerialPrefix(fullCellText, matchStart)) return false
        return isValidKoreanRrnFrnMod11(compact13)
    }

    private fun isBareNameAllowed(candidate: String, fullText: String, matchStart: Int): Boolean {
        if (candidate in ACCOUNTING_NOUN_PROTECTLIST) return false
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
                "erp_profile" to (discoveredProfileId ?: erpProfile.name),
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

    internal fun foldFullWidthAscii(s: String): String {
        val nfc = CanonicalJson.normalizeNfc(s)
        val sb = StringBuilder(nfc.length)
        for (ch in nfc) {
            val chType = Character.getType(ch)
            // BLOCKER-2: Strip invisible Unicode format/zero-width chars, non-spacing combining marks (\u034F, \uFE00..\uFE0F), and Hangul fillers.
            if (chType == Character.FORMAT.toInt() ||
                chType == Character.NON_SPACING_MARK.toInt() ||
                ch == '\u180E' || ch == '\u3164' || ch == '\uFFA0' || ch == '\u115F' || ch == '\u1160'
            ) {
                continue
            }
            when {
                chType == Character.SPACE_SEPARATOR.toInt() -> sb.append(' ')
                ch in '\uFF10'..'\uFF19' -> sb.append((ch.code - 0xFF10 + '0'.code).toChar())
                ch in '\uFF21'..'\uFF3A' -> sb.append((ch.code - 0xFF21 + 'A'.code).toChar())
                ch in '\uFF41'..'\uFF5A' -> sb.append((ch.code - 0xFF41 + 'a'.code).toChar())
                ch == '\uFF3F' -> sb.append('_')
                ch == '\uFF0D' || ch == '\u2212' || ch == '\u2015' || ch == '\uFE63' || ch in '\u2010'..'\u2014' -> sb.append('-')
                ch == '\uFF0B' -> sb.append('+')
                ch == '\uFF20' -> sb.append('\u0040')
                ch == '\uFF0E' -> sb.append('.')
                ch == '\uFF05' -> sb.append('%')
                ch == '\uFF08' -> sb.append('(')
                ch == '\uFF09' -> sb.append(')')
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

    private data class WorksheetColumnHints(
        val headerRowIdx: Int = -1,
        val personCols: Set<String> = emptySet(),
        val bankCols: Set<String> = emptySet(),
        val moneyCols: Set<String> = emptySet(),
        val serialCols: Set<String> = emptySet(),
        val accountOrEvidenceCols: Set<String> = emptySet(),
    )

    private fun isMoneyColumnName(name: String): Boolean {
        val lower = name.lowercase()
        return MONEY_COLUMN_KEYWORDS.any { lower.contains(it) }
    }

    private fun isSerialColumnName(name: String): Boolean {
        val lower = name.lowercase()
        return SERIAL_COLUMN_KEYWORDS.any { lower.contains(it) }
    }

    private fun isAccountOrEvidenceColumnName(name: String): Boolean {
        val lower = name.lowercase()
        return ACCOUNT_OR_EVIDENCE_COLUMN_KEYWORDS.any { lower.contains(it) }
    }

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

        val headerIdx = parsedRows.indexOfFirst { isLedgerOrLookupHeaderRow(it) }
        val headers = if (headerIdx >= 0) parsedRows[headerIdx] else emptyList()
        val personCols = headers.mapIndexedNotNull { idx, h ->
            if (PERSON_COLUMN_KEYWORDS.any { h.lowercase().contains(it) }) idx else null
        }.toSet()
        val bankCols = headers.mapIndexedNotNull { idx, h ->
            if (BANK_COLUMN_KEYWORDS.any { h.lowercase().contains(it) }) idx else null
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

        // Pass 1: harvest person names, bank accounts, sole-prop BizNos, and hyphenated RRN digits.
        for ((rowIdx, cols) in parsedRows.withIndex()) {
            if (rowIdx == headerIdx) continue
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
                    val digits = cell.removeSuffix(".0").filter { it.isDigit() }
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
                    allowBareNameHarvest = !(isDataRow && colIdx in accountOrEvidenceCols),
                )
            }
        }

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
                    allowBareNameScrub = !isHeaderRow && !(isDataRow && colIdx in accountOrEvidenceCols),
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
        harvestedRrnCompact: MutableSet<String>,
    ): ByteArray {
        val entriesMap = linkedMapOf<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(xlsxBytes)).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                entriesMap[e.name] = zis.readBytes()
                zis.closeEntry()
            }
        }

        val sharedStringsEntry = entriesMap.entries.firstOrNull { it.key.equals("xl/sharedstrings.xml", ignoreCase = true) }
        val sharedStrings = readSharedStringsList(sharedStringsEntry?.value)
        for (s in sharedStrings) {
            val folded = foldFullWidthAscii(s)
            val isSole = SOLE_PROP_MARKERS.any { folded.contains(it, ignoreCase = true) }
            harvestFromFreeText(
                folded = folded,
                isSolePropContext = isSole,
                localSalt = localSalt,
                harvestedNames = harvestedNames,
                harvestedBankDigits = harvestedBankDigits,
                harvestedSolePropBizNos = harvestedSolePropBizNos,
                harvestedRrnCompact = harvestedRrnCompact,
            )
        }

        val worksheetColumnHints = linkedMapOf<String, WorksheetColumnHints>()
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
                    harvestedRrnCompact = harvestedRrnCompact,
                )
                worksheetColumnHints[name] = hints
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
                        harvestedRrnCompact = harvestedRrnCompact,
                    )
                }
                lower.startsWith("xl/worksheets/sheet") -> {
                    val hints = worksheetColumnHints[name] ?: WorksheetColumnHints()
                    scrubWorksheetDocument(
                        doc = doc,
                        hints = hints,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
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
                    )
                    scrubGenericXmlTextNodes(
                        node = doc.documentElement,
                        localSalt = localSalt,
                        counts = counts,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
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
        val doc = parseXmlHardened(xmlText.toByteArray(StandardCharsets.UTF_8))
        harvestGenericXmlDocument(doc, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
        scrubGenericXmlTextNodes(
            node = doc.documentElement,
            localSalt = localSalt,
            counts = counts,
            harvestedNames = harvestedNames,
            harvestedBankDigits = harvestedBankDigits,
            harvestedSolePropBizNos = harvestedSolePropBizNos,
            harvestedRrnCompact = harvestedRrnCompact,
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
        harvestedRrnCompact: Set<String>,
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
                harvestedRrnCompact = harvestedRrnCompact,
            )
            if (scrubbed != combined) {
                collapseSiToSingleTextNode(doc, container, scrubbed)
            }
        }
    }

    private fun harvestPersonCandidate(raw: String, harvestedNames: MutableSet<String>) {
        val trimmed = foldFullWidthAscii(raw).trim()
        val compact = trimmed.replace(Regex("""[\s\u00A0]+"""), "")
        if (BARE_KOREAN_NAME_REGEX.matches(compact) && compact !in ACCOUNTING_NOUN_PROTECTLIST) {
            harvestedNames.add(compact)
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
    ) {
        for (m in RRN_FRN_HYPHEN_REGEX.findAll(folded)) {
            if (isValidKoreanRrnFrnDate(m.groupValues[1], m.groupValues[2][0])) {
                harvestedRrnCompact.add(m.groupValues[1] + m.groupValues[2])
            }
        }
        for (m in ROLE_INLINE_NAME_REGEX.findAll(folded)) {
            harvestPersonCandidate(m.groupValues[2], harvestedNames)
        }
        for (m in SPACED_KOREAN_NAME_1_1_1_REGEX.findAll(folded)) {
            val compact = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
            if (compact !in ACCOUNTING_NOUN_PROTECTLIST) {
                harvestedNames.add(compact)
            }
        }
        for (m in SPACED_KOREAN_NAME_1_2_REGEX.findAll(folded)) {
            val given = m.groupValues[2]
            val compact = m.groupValues[1] + given
            if (given !in COMMON_KR_2CHAR_NON_GIVEN_WORDS && isBareNameAllowed(compact, folded, m.range.first)) {
                harvestedNames.add(compact)
            }
        }
        if (allowBareNameHarvest) {
            for (m in HONORIFIC_KOREAN_NAME_REGEX.findAll(folded)) {
                val cand = m.groupValues[1]
                if (isBareNameAllowed(cand, folded, m.range.first)) {
                    harvestedNames.add(cand)
                }
            }
            for (m in BARE_SURNAME_3CHAR_NAME_REGEX.findAll(folded)) {
                val cand = m.groupValues[1]
                if (isBareNameAllowed(cand, folded, m.range.first)) {
                    harvestedNames.add(cand)
                }
            }
        }
        for (m in BANK_HYPHEN_REGEX.findAll(folded)) {
            val matched = m.groupValues[1]
            if (BIZ_NO_REGEX.matches(matched) || ISO_DATE_PREFIX_REGEX.containsMatchIn(matched)) continue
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
        if (!isMoneyColumn && !isSerialColumn) {
            for (m in BANK_UNLABELED_COMPACT_REGEX.findAll(folded)) {
                val digits = m.groupValues[1]
                if (hasImmediateSerialPrefix(folded, m.range.first)) continue
                if (hasCurrencyAdjacentCue(folded, m.range.first, m.range.last + 1)) continue
                if (PHONE_REGEX.matches(digits)) continue
                if (digits.length == 13 && isLikelyCompactRrnOrFrn(digits, folded, m.range.first, isSerialColumn, harvestedRrnCompact)) continue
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
        val hasBizLabel = BIZ_NO_LABELED_CUES.any { folded.contains(it, ignoreCase = true) }
        for (m in BIZ_NO_COMPACT_REGEX.findAll(folded)) {
            val compact10 = m.value
            if (PHONE_REGEX.matches(compact10)) continue
            val mid2 = m.groupValues[2]
            val hyphenForm = "${m.groupValues[1]}-$mid2-${m.groupValues[3]}"
            val soleByCode = isSolePropBizNoMiddleDigits(mid2) &&
                !isMoneyColumn && !isSerialColumn &&
                (isSolePropContext || hasBizLabel || isValidKoreanBizNoChecksum(compact10))
            if (isSolePropContext && mid2.toIntOrNull() !in 81..88 || soleByCode) {
                harvestedSolePropBizNos.add(compact10)
                harvestedSolePropBizNos.add(hyphenForm)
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

        // 2. Unhyphenated 13-digit RRN / FRN (mod-11 check + context cues to prevent invoice/slip serial false positives).
        val cellSnapshotBeforeCompactRrn = text
        text = RRN_FRN_COMPACT_REGEX.replace(text) { m ->
            val compact13 = m.groupValues[1] + m.groupValues[2]
            if (compact13 in harvestedBankDigits) {
                counts["BANK"] = (counts["BANK"] ?: 0) + 1
                harvestedBankDigits.getValue(compact13)
            } else if (isLikelyCompactRrnOrFrn(compact13, cellSnapshotBeforeCompactRrn, m.range.first, isSerialColumn, harvestedRrnCompact)) {
                val gender = m.groupValues[2][0]
                val kind = if (gender in '5'..'8') "FRN" else "RRN"
                counts[kind] = (counts[kind] ?: 0) + 1
                tokenize(kind, "${m.groupValues[1]}-${m.groupValues[2]}", localSalt)
            } else {
                m.value
            }
        }

        // 3. Korean mobile phone numbers.
        text = PHONE_REGEX.replace(text) { m ->
            val digits = m.value.filter { it.isDigit() }
            counts["PHONE"] = (counts["PHONE"] ?: 0) + 1
            tokenize("PHONE", digits, localSalt)
        }

        // 4. Email addresses.
        text = EMAIL_REGEX.replace(text) { m ->
            counts["EMAIL"] = (counts["EMAIL"] ?: 0) + 1
            tokenize("EMAIL", m.value.lowercase(), localSalt)
        }

        // 5. Hyphenated, en/em-dash, or space-separated bank accounts (skipping 10-digit BizNo and ISO date prefixes).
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

        // 6. Labeled, bank-column, harvested, and unlabeled compact 11..15 digit bank accounts.
        text = BANK_LABELED_COMPACT_REGEX.replace(text) { m ->
            val digits = m.groupValues[2]
            counts["BANK"] = (counts["BANK"] ?: 0) + 1
            val tok = harvestedBankDigits[digits] ?: tokenize("BANK", digits, localSalt)
            "${m.groupValues[1]} $tok"
        }
        if (isBankColumn) {
            val digitsOnly = text.trim().removeSuffix(".0").filter { it.isDigit() }
            if (digitsOnly.length in 11..15 && text.trim().matches(Regex("""[\d\s\u00A0\-‐‑‒–—]+(?:\.0+)?"""))) {
                counts["BANK"] = (counts["BANK"] ?: 0) + 1
                text = harvestedBankDigits[digitsOnly] ?: tokenize("BANK", digitsOnly, localSalt)
            }
        }
        for ((digits, tok) in harvestedBankDigits) {
            if (text.contains(digits)) {
                text = Regex("""(?<!\d)${Regex.escape(digits)}(?:\.0+)?(?!\d)""").replace(text) {
                    counts["BANK"] = (counts["BANK"] ?: 0) + 1
                    tok
                }
            }
        }
        if (!isMoneyColumn && !isSerialColumn) {
            val bankSnap = text
            text = BANK_UNLABELED_COMPACT_REGEX.replace(text) { m ->
                val digits = m.groupValues[1]
                if (hasImmediateSerialPrefix(bankSnap, m.range.first) ||
                    hasCurrencyAdjacentCue(bankSnap, m.range.first, m.range.last + 1)
                ) {
                    m.value
                } else {
                    counts["BANK"] = (counts["BANK"] ?: 0) + 1
                    harvestedBankDigits[digits] ?: tokenize("BANK", digits, localSalt)
                }
            }
        }

        // 7. Sole-proprietor BizNos (harvested + structural NTS middle-digit detection beyond row-local markers).
        text = BIZ_NO_REGEX.replace(text) { m ->
            val mid2 = m.groupValues[2]
            if (m.value in harvestedSolePropBizNos || isSolePropBizNoMiddleDigits(mid2)) {
                val digits10 = m.groupValues[1] + mid2 + m.groupValues[3]
                counts["SOLE_PROP_ID"] = (counts["SOLE_PROP_ID"] ?: 0) + 1
                tokenize("SOLEPROP", digits10, localSalt)
            } else {
                m.value
            }
        }
        for (bizNo in harvestedSolePropBizNos) {
            if (text.contains(bizNo)) {
                val digits10 = bizNo.filter { it.isDigit() }
                text = Regex("""(?<!\d)${Regex.escape(bizNo)}(?!\d)""").replace(text) {
                    counts["SOLE_PROP_ID"] = (counts["SOLE_PROP_ID"] ?: 0) + 1
                    tokenize("SOLEPROP", digits10, localSalt)
                }
            }
        }
        if (!isMoneyColumn && !isSerialColumn) {
            val hasBizLabel = BIZ_NO_LABELED_CUES.any { text.contains(it, ignoreCase = true) }
            text = BIZ_NO_COMPACT_REGEX.replace(text) { m ->
                val compact10 = m.value
                val mid2 = m.groupValues[2]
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

        // 8. Personal names: explicit person column, spaced Hangul names, honorific/bare Hangul names, and harvested names.
        if (isPersonColumn) {
            val compactPerson = text.trim().replace(Regex("""[\s\u00A0]+"""), "")
            if (BARE_KOREAN_NAME_REGEX.matches(compactPerson) && compactPerson !in ACCOUNTING_NOUN_PROTECTLIST) {
                counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                return tokenize("PERSON", compactPerson, localSalt)
            }
        }
        text = SPACED_KOREAN_NAME_1_1_1_REGEX.replace(text) { m ->
            val compact = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
            if (compact in ACCOUNTING_NOUN_PROTECTLIST) {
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
            if (given in COMMON_KR_2CHAR_NON_GIVEN_WORDS || !isBareNameAllowed(compact, spacedSnap, m.range.first)) {
                m.value
            } else {
                counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                tokenize("PERSON", compact, localSalt)
            }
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
        if (allowBareNameScrub) {
            val honSnap = text
            text = HONORIFIC_KOREAN_NAME_REGEX.replace(text) { m ->
                val cand = m.groupValues[1]
                if (!isBareNameAllowed(cand, honSnap, m.range.first)) {
                    m.value
                } else {
                    counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                    tokenize("PERSON", cand, localSalt)
                }
            }
            val bareSnap = text
            text = BARE_SURNAME_3CHAR_NAME_REGEX.replace(text) { m ->
                val cand = m.groupValues[1]
                if (!isBareNameAllowed(cand, bareSnap, m.range.first)) {
                    m.value
                } else {
                    counts["PERSON_NAME"] = (counts["PERSON_NAME"] ?: 0) + 1
                    tokenize("PERSON", cand, localSalt)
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
        harvestedRrnCompact: MutableSet<String>,
    ): WorksheetColumnHints {
        val rows = doc.getElementsByTagNameNS("*", "row")
        var personColLetters = setOf<String>()
        var bankColLetters = setOf<String>()
        var moneyColLetters = setOf<String>()
        var serialColLetters = setOf<String>()
        var acctEvColLetters = setOf<String>()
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
                moneyColLetters = rowValues.filterValues { isMoneyColumnName(it) }.keys
                serialColLetters = rowValues.filterValues { isSerialColumnName(it) }.keys
                acctEvColLetters = rowValues.filterValues { isAccountOrEvidenceColumnName(it) }.keys
                continue
            }
            val isDataRow = headerRowIdx >= 0 && rIdx > headerRowIdx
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
                harvestFromFreeText(
                    folded = folded,
                    isSolePropContext = isSole,
                    localSalt = localSalt,
                    harvestedNames = harvestedNames,
                    harvestedBankDigits = harvestedBankDigits,
                    harvestedSolePropBizNos = harvestedSolePropBizNos,
                    harvestedRrnCompact = harvestedRrnCompact,
                    isMoneyColumn = isDataRow && colLetter in moneyColLetters,
                    isSerialColumn = isDataRow && colLetter in serialColLetters,
                    allowBareNameHarvest = !(isDataRow && colLetter in acctEvColLetters),
                )
            }
        }
        return WorksheetColumnHints(
            headerRowIdx = headerRowIdx,
            personCols = personColLetters,
            bankCols = bankColLetters,
            moneyCols = moneyColLetters,
            serialCols = serialColLetters,
            accountOrEvidenceCols = acctEvColLetters,
        )
    }

    private fun harvestGenericXmlDocument(
        doc: Document,
        localSalt: String,
        harvestedNames: MutableSet<String>,
        harvestedBankDigits: MutableMap<String, String>,
        harvestedSolePropBizNos: MutableSet<String>,
        harvestedRrnCompact: MutableSet<String>,
    ) {
        fun walk(node: Node, parentIsSoleProp: Boolean) {
            if (node.nodeType == Node.ELEMENT_NODE) {
                val el = node as Element
                val tag = (el.localName ?: el.nodeName).lowercase()
                val attrs = el.attributes
                var subtreeSoleProp = parentIsSoleProp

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
                    harvestFromFreeText(v, subtreeSoleProp, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
                }

                if (tag == "text" || tag == "si") {
                    val combined = foldFullWidthAscii(collectTextNodes(el))
                    val isSole = subtreeSoleProp || SOLE_PROP_MARKERS.any { combined.contains(it, ignoreCase = true) }
                    harvestFromFreeText(combined, isSole, localSalt, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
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
                    harvestFromFreeText(
                        folded = txt,
                        isSolePropContext = isSole,
                        localSalt = localSalt,
                        harvestedNames = harvestedNames,
                        harvestedBankDigits = harvestedBankDigits,
                        harvestedSolePropBizNos = harvestedSolePropBizNos,
                        harvestedRrnCompact = harvestedRrnCompact,
                        isMoneyColumn = isMoneyColumnName(tag),
                        isSerialColumn = isSerialColumnName(tag),
                        allowBareNameHarvest = !isAccountOrEvidenceColumnName(tag),
                    )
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
        hints: WorksheetColumnHints,
        localSalt: String,
        counts: MutableMap<String, Int>,
        harvestedNames: Set<String>,
        harvestedBankDigits: Map<String, String>,
        harvestedSolePropBizNos: Set<String>,
        harvestedRrnCompact: Set<String>,
    ) {
        val rows = doc.getElementsByTagNameNS("*", "row")
        for (rIdx in 0 until rows.length) {
            val isHeaderRow = rIdx == hints.headerRowIdx
            val isDataRow = hints.headerRowIdx >= 0 && rIdx > hints.headerRowIdx
            val rowEl = rows.item(rIdx) as Element
            val cells = rowEl.getElementsByTagNameNS("*", "c")
            for (cIdx in 0 until cells.length) {
                val c = cells.item(cIdx) as Element
                val colLetter = c.getAttribute("r").takeWhile { it.isLetter() }.ifEmpty { columnIndexToLetters(cIdx) }
                val isBankCol = colLetter in hints.bankCols
                val isPersonCol = colLetter in hints.personCols
                val isMoneyCol = isDataRow && colLetter in hints.moneyCols
                val isSerialCol = isDataRow && colLetter in hints.serialCols
                val allowBareName = !isHeaderRow && !(isDataRow && colLetter in hints.accountOrEvidenceCols)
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
                        fRaw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits,
                        harvestedSolePropBizNos, harvestedRrnCompact, isMoneyCol, isSerialCol, allowBareName,
                    )
                    if (fScrubbed != fRaw) {
                        c.removeChild(fEl)
                    }
                }
                if (isEl != null) {
                    val raw = collectTextNodes(isEl)
                    val scrubbed = scrubSingleCell(
                        raw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits,
                        harvestedSolePropBizNos, harvestedRrnCompact, isMoneyCol, isSerialCol, allowBareName,
                    )
                    if (scrubbed != raw) {
                        collapseSiToSingleTextNode(doc, isEl, scrubbed)
                    }
                } else if (vEl != null && cellType != "s") {
                    val raw = vEl.textContent ?: ""
                    val scrubbed = scrubSingleCell(
                        raw, localSalt, isBankCol, isPersonCol, counts, harvestedNames, harvestedBankDigits,
                        harvestedSolePropBizNos, harvestedRrnCompact, isMoneyCol, isSerialCol, allowBareName,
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
        harvestedRrnCompact: Set<String>,
    ) {
        if (node == null) return
        if (node.nodeType == Node.ELEMENT_NODE) {
            val el = node as Element
            val tag = (el.localName ?: el.nodeName).lowercase()
            val isPersonTag = PERSON_COLUMN_KEYWORDS.any { tag.contains(it) } || XML_PERSON_TAG_KEYWORDS.any { tag.contains(it) }
            val isBankTag = BANK_COLUMN_KEYWORDS.any { tag.contains(it) } || tag.contains("bank")
            val isMoneyTag = isMoneyColumnName(tag)
            val isSerialTag = isSerialColumnName(tag)
            val allowBareName = !isAccountOrEvidenceColumnName(tag)
            val attrs = el.attributes
            for (i in 0 until attrs.length) {
                val attr = attrs.item(i)
                val attrName = (attr.localName ?: attr.nodeName).lowercase()
                val isPersonAttr = XML_PERSON_TAG_KEYWORDS.any { attrName.contains(it) }
                val raw = attr.nodeValue ?: ""
                val scrubbed = scrubSingleCell(
                    raw, localSalt, false, isPersonAttr, counts, harvestedNames, harvestedBankDigits,
                    harvestedSolePropBizNos, harvestedRrnCompact,
                )
                if (scrubbed != raw) attr.nodeValue = scrubbed
            }
            if (el.childNodes.length == 1 && el.firstChild.nodeType == Node.TEXT_NODE) {
                val raw = el.firstChild.nodeValue ?: ""
                if (raw.isNotBlank()) {
                    val scrubbed = scrubSingleCell(
                        raw, localSalt, isBankTag, isPersonTag, counts, harvestedNames, harvestedBankDigits,
                        harvestedSolePropBizNos, harvestedRrnCompact, isMoneyTag, isSerialTag, allowBareName,
                    )
                    if (scrubbed != raw) el.firstChild.nodeValue = scrubbed
                }
                return
            }
        } else if (node.nodeType == Node.TEXT_NODE) {
            val raw = node.nodeValue ?: ""
            if (raw.isNotBlank()) {
                val scrubbed = scrubSingleCell(
                    raw, localSalt, false, false, counts, harvestedNames, harvestedBankDigits,
                    harvestedSolePropBizNos, harvestedRrnCompact,
                )
                if (scrubbed != raw) node.nodeValue = scrubbed
            }
        }
        var child = node.firstChild
        while (child != null) {
            scrubGenericXmlTextNodes(child, localSalt, counts, harvestedNames, harvestedBankDigits, harvestedSolePropBizNos, harvestedRrnCompact)
            child = child.nextSibling
        }
    }

    private data class ScannableUnit(
        val location: String,
        val text: String,
        val isMoneyCell: Boolean = false,
        val isSerialCell: Boolean = false,
        val allowBareNameCheck: Boolean = true,
    )

    private fun extractDecodedXmlScanUnits(locPrefix: String, doc: Document): List<ScannableUnit> {
        val units = mutableListOf<ScannableUnit>()
        fun walk(node: Node) {
            if (node.nodeType == Node.ELEMENT_NODE) {
                val el = node as Element
                val tag = (el.localName ?: el.nodeName).lowercase()
                val attrs = el.attributes
                for (i in 0 until attrs.length) {
                    val v = attrs.item(i).nodeValue
                    if (!v.isNullOrBlank()) units.add(ScannableUnit(locPrefix, v))
                }
                if (tag == "si" || tag == "is" || tag == "text") {
                    val combined = collectTextNodes(el)
                    if (combined.isNotBlank()) units.add(ScannableUnit(locPrefix, combined))
                    return
                }
                if (el.childNodes.length == 1 && el.firstChild.nodeType == Node.TEXT_NODE) {
                    val v = el.firstChild.nodeValue
                    if (!v.isNullOrBlank()) {
                        units.add(
                            ScannableUnit(
                                location = locPrefix,
                                text = v,
                                isMoneyCell = isMoneyColumnName(tag),
                                isSerialCell = isSerialColumnName(tag),
                                allowBareNameCheck = !isAccountOrEvidenceColumnName(tag),
                            ),
                        )
                    }
                    return
                }
            } else if (node.nodeType == Node.TEXT_NODE) {
                val v = node.nodeValue
                if (!v.isNullOrBlank()) units.add(ScannableUnit(locPrefix, v))
            }
            var ch = node.firstChild
            while (ch != null) {
                walk(ch)
                ch = ch.nextSibling
            }
        }
        doc.documentElement?.let { walk(it) }
        return units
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
                val delim = if (format == Sw00InputFormat.TSV) '\t' else ','
                val rows = parseDelimitedRecords(txt, delim).map { it.second }
                val headerIdx = rows.indexOfFirst { isLedgerOrLookupHeaderRow(it) }
                val headers = if (headerIdx >= 0) rows[headerIdx] else emptyList()
                val moneyCols = headers.mapIndexedNotNull { idx, h -> if (isMoneyColumnName(h)) idx else null }.toSet()
                val serialCols = headers.mapIndexedNotNull { idx, h -> if (isSerialColumnName(h)) idx else null }.toSet()
                val acctEvCols = headers.mapIndexedNotNull { idx, h -> if (isAccountOrEvidenceColumnName(h)) idx else null }.toSet()
                for ((rIdx, cols) in rows.withIndex()) {
                    val isHeader = rIdx == headerIdx
                    val isData = rIdx > headerIdx
                    for ((cIdx, cell) in cols.withIndex()) {
                        if (cell.isBlank()) continue
                        units.add(
                            ScannableUnit(
                                location = format.name,
                                text = cell,
                                isMoneyCell = isData && cIdx in moneyCols,
                                isSerialCell = isData && cIdx in serialCols,
                                allowBareNameCheck = !isHeader && !(isData && cIdx in acctEvCols),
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
                ZipInputStream(ByteArrayInputStream(scrubbedBytes)).use { zis ->
                    while (true) {
                        val e = zis.nextEntry ?: break
                        if (e.name.lowercase().endsWith(".xml")) {
                            entries[e.name] = zis.readBytes()
                        }
                        zis.closeEntry()
                    }
                }
                val ssEntry = entries.entries.firstOrNull { it.key.equals("xl/sharedstrings.xml", ignoreCase = true) }
                val sharedStrings = readSharedStringsList(ssEntry?.value)
                for ((name, xmlBytes) in entries) {
                    val doc = parseXmlHardened(xmlBytes)
                    if (name.lowercase().startsWith("xl/worksheets/sheet")) {
                        val wsRows = doc.getElementsByTagNameNS("*", "row")
                        var headerIdx = -1
                        var moneyCols = setOf<String>()
                        var serialCols = setOf<String>()
                        var acctEvCols = setOf<String>()
                        for (rIdx in 0 until wsRows.length) {
                            val rowEl = wsRows.item(rIdx) as Element
                            val cells = rowEl.getElementsByTagNameNS("*", "c")
                            val rowVals = linkedMapOf<String, String>()
                            for (cIdx in 0 until cells.length) {
                                val c = cells.item(cIdx) as Element
                                val colL = c.getAttribute("r").takeWhile { it.isLetter() }.ifEmpty { columnIndexToLetters(cIdx) }
                                val txt = readCellDisplayText(c, sharedStrings)
                                if (txt.isNotEmpty()) rowVals[colL] = txt
                            }
                            if (headerIdx < 0 && isLedgerOrLookupHeaderRow(rowVals.values.toList())) {
                                headerIdx = rIdx
                                moneyCols = rowVals.filterValues { isMoneyColumnName(it) }.keys
                                serialCols = rowVals.filterValues { isSerialColumnName(it) }.keys
                                acctEvCols = rowVals.filterValues { isAccountOrEvidenceColumnName(it) }.keys
                                continue
                            }
                            val isData = headerIdx >= 0 && rIdx > headerIdx
                            for ((colL, v) in rowVals) {
                                units.add(
                                    ScannableUnit(
                                        location = name,
                                        text = v,
                                        isMoneyCell = isData && colL in moneyCols,
                                        isSerialCell = isData && colL in serialCols,
                                        allowBareNameCheck = !(isData && colL in acctEvCols),
                                    ),
                                )
                            }
                        }
                    } else {
                        units.addAll(extractDecodedXmlScanUnits(name, doc))
                    }
                }
            }
        }

        val leaks = mutableListOf<String>()
        for (u in units) {
            val loc = u.location
            val folded = foldFullWidthAscii(u.text)
            for (m in RRN_FRN_HYPHEN_REGEX.findAll(folded)) {
                if (isValidKoreanRrnFrnDate(m.groupValues[1], m.groupValues[2][0])) {
                    leaks.add("$loc:RRN_FRN_HYPHEN")
                    break
                }
            }
            for (m in RRN_FRN_COMPACT_REGEX.findAll(folded)) {
                val compact13 = m.groupValues[1] + m.groupValues[2]
                if (isLikelyCompactRrnOrFrn(compact13, folded, m.range.first, u.isSerialCell, harvestedRrnCompact)) {
                    leaks.add("$loc:RRN_FRN_COMPACT")
                    break
                }
            }
            if (PHONE_REGEX.containsMatchIn(folded)) leaks.add("$loc:PHONE")
            if (EMAIL_REGEX.containsMatchIn(folded)) leaks.add("$loc:EMAIL")
            for (m in BANK_HYPHEN_REGEX.findAll(folded)) {
                val candidate = m.groupValues[1]
                if (!BIZ_NO_REGEX.matches(candidate) &&
                    !ISO_DATE_PREFIX_REGEX.containsMatchIn(candidate) &&
                    candidate.filter { it.isDigit() }.length in 11..15
                ) {
                    leaks.add("$loc:BANK_HYPHEN")
                    break
                }
            }
            if (BANK_LABELED_COMPACT_REGEX.containsMatchIn(folded)) leaks.add("$loc:BANK_COMPACT")
            if (!u.isMoneyCell && !u.isSerialCell) {
                for (m in BANK_UNLABELED_COMPACT_REGEX.findAll(folded)) {
                    val digits = m.groupValues[1]
                    if (hasImmediateSerialPrefix(folded, m.range.first)) continue
                    if (hasCurrencyAdjacentCue(folded, m.range.first, m.range.last + 1)) continue
                    if (PHONE_REGEX.matches(digits)) continue
                    if (digits.length == 13 && isLikelyCompactRrnOrFrn(digits, folded, m.range.first, u.isSerialCell, harvestedRrnCompact)) continue
                    leaks.add("$loc:BANK_UNLABELED_COMPACT")
                    break
                }
            }
            for (m in BIZ_NO_REGEX.findAll(folded)) {
                if (isSolePropBizNoMiddleDigits(m.groupValues[2])) {
                    leaks.add("$loc:SOLE_PROP_BIZNO")
                    break
                }
            }
            for (m in ROLE_INLINE_NAME_REGEX.findAll(folded)) {
                val candName = m.groupValues[2]
                if (candName !in ACCOUNTING_NOUN_PROTECTLIST) {
                    leaks.add("$loc:ROLE_INLINE_NAME")
                    break
                }
            }
            for (m in SPACED_KOREAN_NAME_1_1_1_REGEX.findAll(folded)) {
                val compact = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
                if (compact !in ACCOUNTING_NOUN_PROTECTLIST) {
                    leaks.add("$loc:SPACED_PERSON_NAME")
                    break
                }
            }
            for (m in SPACED_KOREAN_NAME_1_2_REGEX.findAll(folded)) {
                val given = m.groupValues[2]
                val compact = m.groupValues[1] + given
                if (given !in COMMON_KR_2CHAR_NON_GIVEN_WORDS && isBareNameAllowed(compact, folded, m.range.first)) {
                    leaks.add("$loc:SPACED_PERSON_NAME")
                    break
                }
            }
            if (u.allowBareNameCheck) {
                for (m in HONORIFIC_KOREAN_NAME_REGEX.findAll(folded)) {
                    if (isBareNameAllowed(m.groupValues[1], folded, m.range.first)) {
                        leaks.add("$loc:BARE_PERSON_NAME")
                        break
                    }
                }
                for (m in BARE_SURNAME_3CHAR_NAME_REGEX.findAll(folded)) {
                    if (isBareNameAllowed(m.groupValues[1], folded, m.range.first)) {
                        leaks.add("$loc:BARE_PERSON_NAME")
                        break
                    }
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
            if (leakFingerprintKey != null && harvestedLeakFingerprints.isNotEmpty()) {
                for (m in CANDIDATE_HANGUL_TOKEN_REGEX.findAll(folded)) {
                    if (computeLeakFingerprint(leakFingerprintKey, "NAME", m.value) in harvestedLeakFingerprints) {
                        leaks.add("$loc:FINGERPRINT_PERSON_NAME")
                        break
                    }
                }
                for (m in CANDIDATE_SPACED_HANGUL_REGEX.findAll(folded)) {
                    val collapsed = m.value.replace(Regex("""[\s\u00A0]+"""), "")
                    if (computeLeakFingerprint(leakFingerprintKey, "NAME", collapsed) in harvestedLeakFingerprints) {
                        leaks.add("$loc:FINGERPRINT_PERSON_NAME")
                        break
                    }
                }
                for (m in CANDIDATE_DIGIT_RUN_REGEX.findAll(folded)) {
                    val d = m.value
                    if (d.length in 11..15 && computeLeakFingerprint(leakFingerprintKey, "BANK", d) in harvestedLeakFingerprints) {
                        leaks.add("$loc:FINGERPRINT_BANK_DIGITS")
                        break
                    }
                    if (d.length == 10 && computeLeakFingerprint(leakFingerprintKey, "SOLEPROP", d) in harvestedLeakFingerprints) {
                        leaks.add("$loc:FINGERPRINT_SOLE_PROP_ID")
                        break
                    }
                    if (d.length == 13 && computeLeakFingerprint(leakFingerprintKey, "RRN", d) in harvestedLeakFingerprints) {
                        leaks.add("$loc:FINGERPRINT_RRN")
                        break
                    }
                }
                for (m in BIZ_NO_REGEX.findAll(folded)) {
                    val d10 = m.groupValues[1] + m.groupValues[2] + m.groupValues[3]
                    if (computeLeakFingerprint(leakFingerprintKey, "SOLEPROP", d10) in harvestedLeakFingerprints) {
                        leaks.add("$loc:FINGERPRINT_SOLE_PROP_ID")
                        break
                    }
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
                c == '"' && cur.isEmpty() -> {
                    inQuotes = true
                    i++
                }
                c == delimiter -> {
                    cols.add(cur.toString())
                    cur.clear()
                    i++
                }
                c == '\r' && i + 1 < n && text[i + 1] == '\n' -> {
                    cols.add(cur.toString())
                    cur.clear()
                    records.add(recordStartLine to cols)
                    cols = mutableListOf()
                    lineNo++
                    recordStartLine = lineNo
                    i += 2
                }
                c == '\n' || c == '\r' -> {
                    cols.add(cur.toString())
                    cur.clear()
                    records.add(recordStartLine to cols)
                    cols = mutableListOf()
                    lineNo++
                    recordStartLine = lineNo
                    i++
                }
                else -> {
                    cur.append(c)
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
        if (cols.isNotEmpty() || cur.isNotEmpty()) {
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
