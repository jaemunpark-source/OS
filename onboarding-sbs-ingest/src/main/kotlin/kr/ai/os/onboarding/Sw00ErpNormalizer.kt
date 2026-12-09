package kr.ai.os.onboarding

import kr.ai.os.core.CanonicalJson
import org.w3c.dom.Element
import org.w3c.dom.Node
import java.io.ByteArrayInputStream
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.format.ResolverStyle
import java.util.zip.ZipInputStream

data class NormalizedJournalLine(
    val sourceLineNo: Int,
    val erpProfile: Sw00ErpProfile,
    val voucherNo: String,
    val postingDate: LocalDate,
    val accountCode: String,
    val accountName: String,
    val counterpartyCode: String,
    val debitKrw: Long,
    val creditKrw: Long,
    val memo: String,
    val costCenter: String = "",
    val evidenceType: String = "",
    val taxInvoiceRef: String = "",
    val bankTxRef: String = "",
    val supplyDate: LocalDate? = null,
    val dueDate: LocalDate? = null,
    val receiptDate: LocalDate? = null,
    val paidDate: LocalDate? = null,
    val supplyAmountKrw: Long? = null,
    val vatAmountKrw: Long? = null,
    val amendReasonCode: String = "",
    val cardMerchantCategory: String = "",
    val cardTxTimeHhmm: String = "",
    val isSubcontract: Boolean = false,
    val isDeemedVatEligible: Boolean = false,
    val isRelatedParty: Boolean = false,
    // CG4-OB-B02: Commercial Act §398 board approval MUST fail closed unless affirmatively proved ("Y"/"TRUE").
    val boardApproved398: Boolean = false,
    val isLumpedSummary: Boolean = false,
    val isJoinable: Boolean = true,
)

data class Sw00NormalizedLedger(
    val erpProfile: Sw00ErpProfile,
    val inputFormat: Sw00InputFormat,
    val lines: List<NormalizedJournalLine>,
    val skippedPreambleLines: Int,
    val skippedSubtotalLines: Int,
    val headerLineNo: Int,
    val discoveredProfileId: String? = null,
) {
    fun effectiveProfileId(): String = discoveredProfileId ?: erpProfile.name
}

enum class CanonicalKoreanAccountClass {
    CASH_AND_BANK,
    ACCOUNTS_RECEIVABLE,
    INVENTORY,
    VAT_INPUT,
    ACCOUNTS_PAYABLE,
    VAT_OUTPUT,
    OTHER_PAYABLE,
    REVENUE,
    COGS,
    SGA_EXPENSE,
    FIXED_ASSET,
    OTHER,
}

/**
 * COA-portable Korean account classifier (`M-09`).
 * Resolves canonical account class by Korean account name first (supporting arbitrary custom & 4-digit firm COAs),
 * falling back to standard 4-digit / 5-digit K-GAAP / Douzone / Younglimwon / Ecount / SAP-KR code prefixes.
 */
object KoreanAccountClassifier {
    private val CASH_BANK_NAMES = listOf("보통예금", "당좌예금", "현금", "예금", "제예금", "정기예금", "외화예금", "CASH", "BANK")
    private val AR_NAMES = listOf("외상매출금", "매출채권", "받을어음", "ACCOUNTS_RECEIVABLE", "AR_TRADE")
    private val FINANCIAL_PRODUCT_NAMES = listOf(
        "단기금융상품", "장기금융상품", "금융상품", "유가증권", "단기매매증권", "매도가능증권", "만기보유증권",
    )
    private val INVENTORY_NAMES = listOf("재고자산", "원재료", "부재료", "재공품", "반제품", "제품", "상품", "저장품", "INVENTORY")
    // D4-B05: Collapse ALL Unicode separators (\p{Z}) and format chars (\p{Cf}) consistently with Bt05ShadowScopeGate.
    private val WHITESPACE_COLLAPSE_REGEX = Regex("""[\s\p{Z}\p{Cf}]+""")
    private val VAT_INPUT_NAMES = listOf("부가세대급금", "선급부가세", "VAT_INPUT")
    private val AP_NAMES = listOf("외상매입금", "매입채무", "지급어음", "ACCOUNTS_PAYABLE", "AP_TRADE")
    private val VAT_OUTPUT_NAMES = listOf("부가세예수금", "예수부가세", "VAT_OUTPUT")
    private val OTHER_PAYABLE_NAMES = listOf("미지급금", "미지급비용", "OTHER_PAYABLE")
    private val REVENUE_NAMES = listOf("상품매출", "제품매출", "용역매출", "공사수익", "매출액", "매출", "REVENUE", "SALES")
    private val COGS_NAMES = listOf(
        "상품매입", "원재료매입", "매출원가", "외주가공비", "매입운반비", "제조원가", "원재료비", "부재료비", "COGS",
    )
    private val SGA_NAMES = listOf(
        "판관비", "판매비와관리비", "접대비", "소모품비", "통신비", "임차료", "출장비", "여비교통비",
        "복리후생비", "지급수수료", "감가상각비", "급여", "상여금", "퇴직급여", "잡비", "광고선전비",
        "보험료", "운반비", "수선비", "차량유지비", "수도광열비", "전력비", "교육훈련비", "도서인쇄비",
        "세금과공과", "관리비", "SGA", "SG&A",
    )
    private val FIXED_ASSET_NAMES = listOf("기계장치", "유형자산", "고정자산", "차량운반구", "비품", "건물", "토지", "감가상각누계액")

    fun classify(accountCode: String, accountName: String): CanonicalKoreanAccountClass {
        val nameNorm = CanonicalJson.normalizeNfc(accountName).trim().replace(WHITESPACE_COLLAPSE_REGEX, "").uppercase()
        val codeDigits = CanonicalJson.normalizeNfc(accountCode).trim().filter { it.isDigit() }

        // 1. Account-name dictionary takes precedence (so custom/non-standard COAs classify accurately).
        if (nameNorm.isNotEmpty() && nameNorm != codeDigits) {
            when {
                VAT_INPUT_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.VAT_INPUT
                VAT_OUTPUT_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.VAT_OUTPUT
                AR_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.ACCOUNTS_RECEIVABLE
                AP_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.ACCOUNTS_PAYABLE
                OTHER_PAYABLE_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.OTHER_PAYABLE
                CASH_BANK_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.CASH_AND_BANK
                COGS_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.COGS
                REVENUE_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.REVENUE
                SGA_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.SGA_EXPENSE
                FIXED_ASSET_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.FIXED_ASSET
                // G4-M06(a): Exclude financial-product terms (`금융상품`, `단기금융상품`, `장기금융상품`, `유가증권`) BEFORE matching `상품` as INVENTORY!
                FINANCIAL_PRODUCT_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.OTHER
                INVENTORY_NAMES.any { nameNorm.contains(it) } -> return CanonicalKoreanAccountClass.INVENTORY
            }
        }

        // 2. Standard 4-digit & 5-digit K-GAAP / Douzone / Younglimwon / Ecount / SAP-KR code fallback.
        if (codeDigits.length >= 3) {
            val prefix3 = codeDigits.substring(0, 3)
            when (prefix3) {
                "101", "102", "103" -> return CanonicalKoreanAccountClass.CASH_AND_BANK
                "108", "110" -> return CanonicalKoreanAccountClass.ACCOUNTS_RECEIVABLE
                "135" -> return CanonicalKoreanAccountClass.VAT_INPUT
                "146", "150", "151", "152", "153", "169" -> return CanonicalKoreanAccountClass.INVENTORY
                "251", "252" -> return CanonicalKoreanAccountClass.ACCOUNTS_PAYABLE
                "253" -> return CanonicalKoreanAccountClass.OTHER_PAYABLE
                "255" -> return CanonicalKoreanAccountClass.VAT_OUTPUT
            }
            when {
                codeDigits.startsWith("20") || codeDigits.startsWith("21") -> return CanonicalKoreanAccountClass.FIXED_ASSET
                codeDigits.startsWith("4") -> return CanonicalKoreanAccountClass.REVENUE
                codeDigits.startsWith("5") -> return CanonicalKoreanAccountClass.COGS
                codeDigits.startsWith("8") -> return CanonicalKoreanAccountClass.SGA_EXPENSE
            }
        }
        return CanonicalKoreanAccountClass.OTHER
    }

    fun isCashOrBank(line: NormalizedJournalLine): Boolean =
        classify(line.accountCode, line.accountName) == CanonicalKoreanAccountClass.CASH_AND_BANK

    fun isBankDepositAccount(line: NormalizedJournalLine): Boolean {
        // CG4 Major #8(b): Account-name classification takes precedence so custom firm COAs using `102x` for payables
        // are NEVER misclassified as bank deposits, and `정기예금` / `예금` deposit accounts are recognized.
        if (classify(line.accountCode, line.accountName) != CanonicalKoreanAccountClass.CASH_AND_BANK) {
            return false
        }
        val nameNorm = CanonicalJson.normalizeNfc(line.accountName).trim().replace(" ", "").uppercase()
        val codeDigits = CanonicalJson.normalizeNfc(line.accountCode).trim().filter { it.isDigit() }
        if (nameNorm.contains("보통예금") || nameNorm.contains("당좌예금") || nameNorm.contains("정기예금") ||
            nameNorm.contains("외화예금") || nameNorm.contains("제예금") || nameNorm.contains("예금") ||
            nameNorm.contains("BANK")
        ) {
            return true
        }
        if (nameNorm.contains("현금") || nameNorm.contains("CASH")) return false
        return codeDigits.length >= 3 && (codeDigits.startsWith("102") || codeDigits.startsWith("103"))
    }

    fun isAccountsReceivable(line: NormalizedJournalLine): Boolean =
        classify(line.accountCode, line.accountName) == CanonicalKoreanAccountClass.ACCOUNTS_RECEIVABLE

    fun isAccountsPayable(line: NormalizedJournalLine): Boolean =
        classify(line.accountCode, line.accountName) == CanonicalKoreanAccountClass.ACCOUNTS_PAYABLE

    fun isVatAccount(line: NormalizedJournalLine): Boolean {
        val cls = classify(line.accountCode, line.accountName)
        return cls == CanonicalKoreanAccountClass.VAT_INPUT || cls == CanonicalKoreanAccountClass.VAT_OUTPUT
    }

    fun isExpenseAccount(line: NormalizedJournalLine): Boolean {
        val cls = classify(line.accountCode, line.accountName)
        return cls == CanonicalKoreanAccountClass.COGS || cls == CanonicalKoreanAccountClass.SGA_EXPENSE
    }

    fun isSgaExpense(line: NormalizedJournalLine): Boolean =
        classify(line.accountCode, line.accountName) == CanonicalKoreanAccountClass.SGA_EXPENSE
}

object Sw00ErpNormalizer {
    private val EXCEL_EPOCH: LocalDate = LocalDate.of(1899, 12, 30)
    private val EXCEL_1904_EPOCH: LocalDate = LocalDate.of(1904, 1, 1)
    private val TRAILING_ZERO_DEC_REGEX = Regex("""\.0+$""")
    private val STRICT_TIME_SUFFIX_REGEX = Regex(
        """^(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d{1,9})?)?(?:Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d)?$""",
        RegexOption.IGNORE_CASE,
    )
    private val STRICT_COMPACT_DATE_FMT: DateTimeFormatter =
        DateTimeFormatter.ofPattern("uuuuMMdd").withResolverStyle(ResolverStyle.STRICT)
    private val STRICT_DASH_DATE_FMT: DateTimeFormatter =
        DateTimeFormatter.ofPattern("uuuu-M-d").withResolverStyle(ResolverStyle.STRICT)
    // D4-M02(1): Use space-collapsed "GRANDTOTAL" to match `cell.uppercase().replace(" ", "")`.
    private val SUBTOTAL_TOKENS = setOf("소계", "합계", "월계", "누계", "총계", "일계", "TOTAL", "SUBTOTAL", "GRANDTOTAL")
    private val LUMPED_SUMMARY_TOKENS = listOf(
        "월합계", "일괄기표", "세무사일괄", "세무사 일괄", "월말합계", "매입총괄", "매출총괄",
        "월간일괄", "LUMPED_MONTHLY", "TAX_AGENT_SUMMARY",
    )

    private val PLAIN_UINT_REGEX = Regex("""^\d+$""")
    private val GROUPED_UINT_REGEX = Regex("""^\d{1,3}(?:,\d{3})+$""")
    private const val MAX_XLSX_COLS = 256
    private const val MAX_XLSX_ROWS = 200_000
    private const val MAX_XLSX_CELLS = 2_000_000
    // G4-M06(c): Impossible-in-CSV/XML NUL-prefixed sentinel emitted exclusively by XLSX parser for uncached <f> cells without <v>/<is>.
    internal const val UNCACHED_XLSX_FORMULA_SENTINEL: String = "\u0000UNCACHED_XLSX_FORMULA"

    private fun stripOuterCurrencyDecorations(s: String): String {
        var cur = s.trim()
        cur = when {
            cur.startsWith("￦") -> cur.substring(1).trim()
            cur.startsWith("₩") -> cur.substring(1).trim()
            cur.startsWith("KRW", ignoreCase = true) -> cur.substring(3).trim()
            else -> cur
        }
        cur = when {
            cur.endsWith("원") -> cur.dropLast(1).trim()
            cur.endsWith("KRW", ignoreCase = true) -> cur.dropLast(3).trim()
            else -> cur
        }
        return cur
    }

    /**
     * Strict integer KRW won parser (`M-09`, `CG4-OB-B10`, `CG4` Major #7).
     * Supports Korean triangle negatives (`△`/`▲`), accounting parentheses `(...)`, prefix/suffix currency markers
     * (`₩`, `￦`, `원`, `KRW`), and full-width ASCII digits/commas/signs; rejects double signs (`(-100)`, `△-100`),
     * embedded currency (`1원2`), malformed comma groups (`1,2,3`), floats (`ERR_FLOAT_FORBIDDEN`), and
     * `Long.MIN_VALUE` / Int64 overflow (`ERR_AMOUNT_OVERFLOW`).
     */
    fun parseStrictIntegerKrw(raw: String, fieldName: String = "amount"): Long {
        if (raw == UNCACHED_XLSX_FORMULA_SENTINEL) {
            throw OnboardingError(
                "ERR_SW00_UNCACHED_XLSX_FORMULA",
                "Uncached XLSX formula cell without cached <v> value in $fieldName (cannot silently coerce to 0 KRW)",
            )
        }
        val folded = Sw00LocalPiiScrubber.foldFullWidthAscii(raw).trim()
        val unquoted = if (folded.startsWith("'") && folded.length > 1) {
            folded.substring(1).trim()
        } else {
            folded
        }
        if (unquoted.isEmpty() || unquoted == "-") return 0L

        val outerClean = stripOuterCurrencyDecorations(unquoted)
        // G3-M07(e): Reject currency-only tokens with no digits (e.g. "KRW", "₩", "원") instead of returning 0L!
        if (outerClean.isEmpty()) {
            throw OnboardingError("ERR_INVALID_INTEGER_AMOUNT", "Currency-only token without digits in $fieldName: '$raw'")
        }
        if (outerClean == "-") return 0L

        val accountingNeg = outerClean.startsWith("(") && outerClean.endsWith(")")
        val triangleNeg = !accountingNeg && (outerClean.startsWith("△") || outerClean.startsWith("▲"))
        val signedMinus = !accountingNeg && !triangleNeg && outerClean.startsWith("-")
        val signedPlus = !accountingNeg && !triangleNeg && outerClean.startsWith("+")
        val isNeg = accountingNeg || triangleNeg || signedMinus

        val unwrapped = when {
            accountingNeg -> outerClean.substring(1, outerClean.length - 1).trim()
            triangleNeg -> outerClean.substring(1).trim()
            signedMinus || signedPlus -> outerClean.substring(1).trim()
            else -> outerClean
        }
        val innerClean = stripOuterCurrencyDecorations(unwrapped)
        if (innerClean.isEmpty()) {
            throw OnboardingError("ERR_INVALID_INTEGER_AMOUNT", "Empty numeric magnitude in $fieldName: '$raw'")
        }
        // CG4-OB-B10: Reject ANY ambiguous double sign (`(-100)`, `(+100)`, `((100))`, `△-100`, `--100`, `+-100`).
        if (innerClean.startsWith("-") || innerClean.startsWith("+") ||
            innerClean.startsWith("△") || innerClean.startsWith("▲") ||
            innerClean.startsWith("(") || innerClean.endsWith(")")
        ) {
            throw OnboardingError("ERR_INVALID_INTEGER_AMOUNT", "Ambiguous double sign in $fieldName: '$raw'")
        }
        if (innerClean.contains('.') || innerClean.contains('e', ignoreCase = true)) {
            throw OnboardingError(
                "ERR_FLOAT_FORBIDDEN",
                "Floating-point or fractional value forbidden in $fieldName: '$raw'",
            )
        }
        // CG4 Major #7: Enforce strict comma grouping (`1,250,000`) and reject malformed groups (`1,2,3`) or embedded currency (`1원2`).
        val digitsOnly = if (innerClean.contains(',')) {
            if (!GROUPED_UINT_REGEX.matches(innerClean)) {
                throw OnboardingError("ERR_INVALID_INTEGER_AMOUNT", "Malformed comma grouping in $fieldName: '$raw'")
            }
            innerClean.replace(",", "")
        } else {
            if (!PLAIN_UINT_REGEX.matches(innerClean)) {
                throw OnboardingError("ERR_INVALID_INTEGER_AMOUNT", "Non-integer amount in $fieldName: '$raw'")
            }
            innerClean
        }
        val magnitude = digitsOnly.toLongOrNull()
            ?: throw OnboardingError("ERR_AMOUNT_OVERFLOW", "Int64 overflow in $fieldName: '$raw'")
        return if (isNeg) negateExactKrw(magnitude, fieldName) else magnitude
    }

    fun parseFlexibleDate(raw: String, use1904Epoch: Boolean = false): LocalDate? {
        if (raw == UNCACHED_XLSX_FORMULA_SENTINEL) {
            throw OnboardingError(
                "ERR_SW00_UNCACHED_XLSX_FORMULA",
                "Uncached XLSX formula cell without cached <v> value in date column",
            )
        }
        val rawNorm = CanonicalJson.normalizeNfc(raw).trim()
        // G4-M02(c): Strip leading CSV/Excel formula-escape apostrophe before checking "-" or date syntax.
        val s = if (rawNorm.startsWith("'") && rawNorm.length > 1) rawNorm.substring(1).trim() else rawNorm
        if (s.isEmpty() || s == "-") return null
        // Excel serial date (including `.0` / `.00` integer-formatted cells; honors <workbookPr date1904="1"/> per G3-M07(c)).
        val serialCandidate = s.replace(TRAILING_ZERO_DEC_REGEX, "")
        if (serialCandidate.length == 5 && serialCandidate.all { it.isDigit() }) {
            val serial = serialCandidate.toLong()
            val minSerial = if (use1904Epoch) 25_000L else 30_000L
            if (serial in minSerial..70_000L) {
                val epoch = if (use1904Epoch) EXCEL_1904_EPOCH else EXCEL_EPOCH
                return epoch.plusDays(serial)
            }
        }
        // G3-M07(b): Strictly validate any timestamp suffix after 'T' / ' ' (reject "2024-02-29Tgarbage" / "2026-11-16 invalid").
        val sepIdx = s.indexOfFirst { it == 'T' || it == 't' || it == ' ' }
        val dateHead: String
        if (sepIdx >= 0) {
            dateHead = s.substring(0, sepIdx).trim()
            val timeTail = s.substring(sepIdx + 1).trim()
            if (timeTail.isNotEmpty() && !STRICT_TIME_SUFFIX_REGEX.matches(timeTail)) {
                return null
            }
        } else {
            dateHead = s
        }
        if (dateHead.length == 8 && dateHead.all { it.isDigit() }) {
            return runCatching { LocalDate.parse(dateHead, STRICT_COMPACT_DATE_FMT) }.getOrNull()
        }
        val dashed = dateHead.replace('/', '-').replace('.', '-')
        return runCatching { LocalDate.parse(dashed, STRICT_DASH_DATE_FMT) }.getOrNull()
    }

    /**
     * G2-M11 & G3-M07: Fail closed on non-blank unparseable optional dates (`paidDate`, `dueDate`, `supplyDate`, `receiptDate`)
     * instead of silently coercing malformed date strings to `null` (which would suppress overdue/late/60-day findings).
     */
    internal fun parseOptionalDateStrict(
        raw: String,
        fieldContext: String,
        use1904Epoch: Boolean = false,
    ): LocalDate? {
        if (raw == UNCACHED_XLSX_FORMULA_SENTINEL) {
            throw OnboardingError(
                "ERR_SW00_UNCACHED_XLSX_FORMULA",
                "Uncached XLSX formula cell without cached <v> value in $fieldContext",
            )
        }
        val rawNorm = CanonicalJson.normalizeNfc(raw).trim()
        // G4-M02(c): Strip leading Excel/CSV formula-escape apostrophe before checking missing-date marker "-".
        val s = if (rawNorm.startsWith("'") && rawNorm.length > 1) rawNorm.substring(1).trim() else rawNorm
        if (s.isEmpty() || s == "-") return null
        return parseFlexibleDate(s, use1904Epoch = use1904Epoch)
            ?: throw OnboardingError(
                "ERR_SW00_INVALID_DATE",
                "Invalid optional date value '$raw' in $fieldContext",
            )
    }

    fun detectProfileFromScrubbedOrNull(bytes: ByteArray, format: Sw00InputFormat): Sw00ErpProfile? {
        return when (format) {
            Sw00InputFormat.CSV, Sw00InputFormat.TSV -> {
                val (txt, _, _) = Sw00LocalPiiScrubber.decodeFlatTextStrict(bytes)
                val delim = if (format == Sw00InputFormat.TSV) '\t' else Sw00LocalPiiScrubber.sniffDelimiter(txt)
                val rows = Sw00LocalPiiScrubber.parseDelimitedRecords(txt, delim).map { it.second }
                // CG4 Major #7: Probe ONLY the detected header row (never 20 rows of preamble/memo text).
                val hdrIdx = rows.indexOfFirst { cols ->
                    val trimmed = cols.map { CanonicalJson.normalizeNfc(it).trim() }
                    trimmed.count { it.isNotEmpty() } >= 4 && looksLikeHeaderRow(trimmed)
                }.takeIf { it >= 0 } ?: Sw00LocalPiiScrubber.findTabularHeaderRowIndex(rows, includeSmallLookup = false)
                if (hdrIdx < 0) null else detectProfileFromHeaderTextOrNull(rows[hdrIdx].joinToString(" "))
            }
            Sw00InputFormat.XLSX -> {
                val rows = readXlsxAllRows(bytes, preferVendorAgnostic = false).map { it.second }
                val hdrIdx = rows.indexOfFirst { cols ->
                    val trimmed = cols.map { CanonicalJson.normalizeNfc(it).trim() }
                    trimmed.count { it.isNotEmpty() } >= 4 && looksLikeHeaderRow(trimmed)
                }.takeIf { it >= 0 } ?: Sw00LocalPiiScrubber.findTabularHeaderRowIndex(rows, includeSmallLookup = false)
                if (hdrIdx < 0) null else detectProfileFromHeaderTextOrNull(rows[hdrIdx].joinToString(" "))
            }
            Sw00InputFormat.XML -> {
                val doc = runCatching { Sw00LocalPiiScrubber.parseXmlHardened(bytes) }.getOrNull() ?: return null
                val root = doc.documentElement ?: return null
                val rootTag = (root.localName ?: root.nodeName).lowercase()
                val erpAttr = root.getAttribute("erp").ifEmpty { root.getAttribute("profile") }
                when {
                    erpAttr.isNotEmpty() -> detectProfileFromHeaderTextOrNull(erpAttr)
                    rootTag == "taxinvoice" || rootTag == "taxinvoices" -> Sw00ErpProfile.HOMETAX_KEC
                    else -> null
                }
            }
        }
    }

    fun detectProfileFromScrubbed(bytes: ByteArray, format: Sw00InputFormat): Sw00ErpProfile =
        detectProfileFromScrubbedOrNull(bytes, format)
            ?: throw OnboardingError(
                "ERR_SW00_UNRECOGNIZED_SCHEMA",
                "Unrecognized $format ERP schema; route unseen schemas through BT-17 unseen-schema discovery instead of silent DOUZONE fallback",
            )

    fun detectProfileFromHeaderTextOrNull(headerText: String): Sw00ErpProfile? {
        val lower = CanonicalJson.normalizeNfc(headerText).lowercase()
        val hasAcctHeader = lower.contains("계정코드") || lower.contains("계정과목") || lower.contains("account")
        val hasAmtOrDcHeader = lower.contains("차변") || lower.contains("대변") || lower.contains("차대구분") ||
            lower.contains("세무구분") || lower.contains("debit") || lower.contains("credit")
        return when {
            lower.contains("refdate") || lower.contains("ojdt") || lower.contains("jdt1") ||
                lower.contains("transid") || lower.contains("linememo") || lower.contains("sap_kr") ||
                lower.contains("bpcode") || lower.contains("profitcode") -> Sw00ErpProfile.SAP_KR
            lower.contains("기표일자") || lower.contains("결의번호") || lower.contains("귀속부서") ||
                lower.contains("계정과목코드") || lower.contains("적요내용") || lower.contains("ksystem") ||
                lower.contains("younglimwon") -> Sw00ErpProfile.YOUNGLIMWON
            lower.contains("순번") || lower.contains("ecount") || lower.contains("부가세유형") ||
                (lower.contains("일자") && lower.contains("프로젝트")) -> Sw00ErpProfile.ECOUNT
            lower.contains("hometax_kec") || lower == "hometax" -> Sw00ErpProfile.HOMETAX_KEC
            // CG4 Major #7: Do NOT match bare `전표번호` / `세무구분` / `taxinvoice` substring without ledger structure.
            lower.contains("douzone") || lower.contains("더존") || lower.contains("회계일자") ||
                (lower.contains("전표일자") && (hasAcctHeader || hasAmtOrDcHeader)) ||
                (lower.contains("전표번호") && hasAcctHeader && hasAmtOrDcHeader) -> Sw00ErpProfile.DOUZONE
            else -> null
        }
    }

    fun detectProfileFromHeaderText(headerText: String): Sw00ErpProfile =
        detectProfileFromHeaderTextOrNull(headerText)
            ?: throw OnboardingError(
                "ERR_SW00_UNRECOGNIZED_SCHEMA",
                "Unrecognized ERP header schema (no SAP_KR/YOUNGLIMWON/ECOUNT/DOUZONE/HOMETAX_KEC signature matched); route through BT-17 discovery",
            )

    fun normalizeScrubbedArtifact(
        artifact: Sw00ScrubbedArtifact,
        profileOverride: Sw00ErpProfile? = null,
        unseenSchemaFallback: ((Sw00ScrubbedArtifact) -> Sw00NormalizedLedger)? = null,
        verifierKey: ByteArray? = null,
    ): Sw00NormalizedLedger {
        // Always enforce Room-1 zero-PII air-lock before parsing any SW00 artifact (M-01: explicit verifierKey supported).
        Sw00LocalPiiScrubber.assertAirLockZeroPii(artifact, verifierKey = verifierKey)

        try {
            return when (artifact.inputFormat) {
                Sw00InputFormat.CSV, Sw00InputFormat.TSV -> {
                    val (text, _, _) = Sw00LocalPiiScrubber.decodeFlatTextStrict(artifact.scrubbedBytes)
                    val delimiter = if (artifact.inputFormat == Sw00InputFormat.TSV) '\t' else Sw00LocalPiiScrubber.sniffDelimiter(text)
                    val rawRows = Sw00LocalPiiScrubber.parseDelimitedRecords(text, delimiter)
                    normalizeTabularRows(rawRows, artifact.inputFormat, profileOverride)
                }
                Sw00InputFormat.XLSX -> {
                    val (rawRows, use1904Epoch) = readXlsxAllRowsWithMeta(artifact.scrubbedBytes, preferVendorAgnostic = false)
                    normalizeTabularRows(rawRows, Sw00InputFormat.XLSX, profileOverride, use1904Epoch = use1904Epoch)
                }
                Sw00InputFormat.XML -> normalizeXmlBytes(artifact.scrubbedBytes, profileOverride)
            }
        } catch (ex: OnboardingError) {
            if (unseenSchemaFallback != null &&
                (ex.code == "ERR_SW00_UNRECOGNIZED_SCHEMA" || ex.code == "ERR_SW00_HEADER_NOT_FOUND")
            ) {
                return unseenSchemaFallback(artifact)
            }
            throw ex
        }
    }

    private fun normalizeTabularRows(
        rawRows: List<Pair<Int, List<String>>>,
        format: Sw00InputFormat,
        profileOverride: Sw00ErpProfile?,
        use1904Epoch: Boolean = false,
    ): Sw00NormalizedLedger {
        var headerRowIdx = -1
        for (i in rawRows.indices) {
            val cols = rawRows[i].second.map { CanonicalJson.normalizeNfc(it).trim() }
            if (cols.count { it.isNotEmpty() } >= 4 && looksLikeHeaderRow(cols)) {
                headerRowIdx = i
                break
            }
        }
        if (headerRowIdx < 0) {
            throw OnboardingError(
                "ERR_SW00_UNRECOGNIZED_SCHEMA",
                "Unrecognized ERP tabular header schema in $format export; route through BT-17 unseen-schema discovery",
            )
        }

        val headerLineNo = rawRows[headerRowIdx].first
        val headers = rawRows[headerRowIdx].second.map { CanonicalJson.normalizeNfc(it).trim() }
        val profile = profileOverride ?: detectProfileFromHeaderText(headers.joinToString(" "))
        val colMap = buildColumnMap(headers)

        val lines = mutableListOf<NormalizedJournalLine>()
        var skippedSubtotals = 0

        for (i in (headerRowIdx + 1) until rawRows.size) {
            val (lineNo, cols) = rawRows[i]
            val trimmedCols = cols.map { if (it == UNCACHED_XLSX_FORMULA_SENTINEL) it else CanonicalJson.normalizeNfc(it).trim() }
            if (trimmedCols.all { it.isEmpty() }) continue
            val dateColIdx = colMap["date"]
            val accountColIdx = colMap["account_code"]
            if (isSubtotalOrPageBreakRow(trimmedCols, dateColIdx, use1904Epoch, accountColIdx)) {
                skippedSubtotals++
                continue
            }

            fun get(key: String): String {
                val idx = colMap[key] ?: return ""
                return trimmedCols.getOrNull(idx) ?: ""
            }
            fun getText(key: String): String = get(key).let { if (it == UNCACHED_XLSX_FORMULA_SENTINEL) "" else it }

            val postingDate = parseFlexibleDate(get("date"), use1904Epoch = use1904Epoch)
                ?: throw OnboardingError("ERR_SW00_INVALID_DATE", "Invalid or missing posting date at line $lineNo")
            val voucherNo = getText("voucher_no").ifEmpty { "V-$lineNo" }
            val accountCode = getText("account_code")
            val accountName = getText("account_name").ifEmpty { accountCode }
            val counterpartyCode = getText("counterparty")
            val memo = getText("memo")
            val costCenter = getText("cost_center")
            val evidenceType = getText("evidence_type")
            val taxInvoiceRef = getText("tax_invoice_ref")
            val bankTxRef = getText("bank_tx_ref")

            val (debitKrw, creditKrw) = resolveDebitCredit(
                debitRaw = get("debit"),
                creditRaw = get("credit"),
                dcFlag = get("dc_flag"),
                singleAmountRaw = get("amount"),
                lineNo = lineNo,
            )

            val supplyDate = parseOptionalDateStrict(get("supply_date"), "supply_date@line:$lineNo", use1904Epoch)
            val dueDate = parseOptionalDateStrict(get("due_date"), "due_date@line:$lineNo", use1904Epoch)
            val receiptDate = parseOptionalDateStrict(get("receipt_date"), "receipt_date@line:$lineNo", use1904Epoch)
            val paidDate = parseOptionalDateStrict(get("paid_date"), "paid_date@line:$lineNo", use1904Epoch)
            val supplyAmount = get("supply_amount").takeIf { it.isNotEmpty() }?.let {
                parseStrictIntegerKrw(it, "supply_amount@line:$lineNo")
            }
            val vatAmount = get("vat_amount").takeIf { it.isNotEmpty() }?.let {
                parseStrictIntegerKrw(it, "vat_amount@line:$lineNo")
            }
            val amendReason = get("amend_reason")
            val merchantCategory = get("merchant_category")
            val cardTime = get("card_time")
            val isSubcontract = get("subcontract").equals("Y", ignoreCase = true) ||
                get("subcontract").equals("TRUE", ignoreCase = true) ||
                memo.contains("하도급")
            val isDeemedVat = get("deemed_vat").equals("Y", ignoreCase = true) ||
                get("deemed_vat").equals("TRUE", ignoreCase = true) ||
                evidenceType.contains("의제매입") ||
                memo.contains("의제매입")
            val isRelatedParty = get("related_party").equals("Y", ignoreCase = true) ||
                get("related_party").equals("TRUE", ignoreCase = true) ||
                memo.contains("특수관계") ||
                memo.contains("상법398")
            // CG4-OB-B02: Fail-closed Commercial Act §398 board approval — require explicit affirmative "Y"/"TRUE".
            val boardApprovedRaw = get("board_approved").trim()
            val boardApproved = boardApprovedRaw.equals("Y", ignoreCase = true) ||
                boardApprovedRaw.equals("TRUE", ignoreCase = true)

            val isLumped = detectLumpedSummary(memo, counterpartyCode, evidenceType)
            val isJoinable = !isLumped &&
                accountCode.isNotBlank() &&
                (counterpartyCode.isNotBlank() || isInternalOrSystemAccount(accountCode, accountName))

            lines.add(
                NormalizedJournalLine(
                    sourceLineNo = lineNo,
                    erpProfile = profile,
                    voucherNo = voucherNo,
                    postingDate = postingDate,
                    accountCode = accountCode,
                    accountName = accountName,
                    counterpartyCode = counterpartyCode,
                    debitKrw = debitKrw,
                    creditKrw = creditKrw,
                    memo = memo,
                    costCenter = costCenter,
                    evidenceType = evidenceType,
                    taxInvoiceRef = taxInvoiceRef,
                    bankTxRef = bankTxRef,
                    supplyDate = supplyDate,
                    dueDate = dueDate,
                    receiptDate = receiptDate,
                    paidDate = paidDate,
                    supplyAmountKrw = supplyAmount,
                    vatAmountKrw = vatAmount,
                    amendReasonCode = amendReason,
                    cardMerchantCategory = merchantCategory,
                    cardTxTimeHhmm = cardTime,
                    isSubcontract = isSubcontract,
                    isDeemedVatEligible = isDeemedVat,
                    isRelatedParty = isRelatedParty,
                    boardApproved398 = boardApproved,
                    isLumpedSummary = isLumped,
                    isJoinable = isJoinable,
                ),
            )
        }
        return Sw00NormalizedLedger(
            erpProfile = profile,
            inputFormat = format,
            lines = lines,
            skippedPreambleLines = headerRowIdx,
            skippedSubtotalLines = skippedSubtotals,
            headerLineNo = headerLineNo,
        )
    }

    private fun normalizeXmlBytes(
        xmlBytes: ByteArray,
        profileOverride: Sw00ErpProfile?,
    ): Sw00NormalizedLedger {
        val doc = Sw00LocalPiiScrubber.parseXmlHardened(xmlBytes)
        val root = doc.documentElement
        val rootTag = (root.localName ?: root.nodeName).lowercase()
        val erpAttr = root.getAttribute("erp").ifEmpty { root.getAttribute("profile") }
        val isExactHometaxRoot = rootTag == "taxinvoice" || rootTag == "taxinvoices"
        val profile = when {
            profileOverride != null -> profileOverride
            erpAttr.isNotEmpty() -> detectProfileFromHeaderText(erpAttr)
            isExactHometaxRoot -> Sw00ErpProfile.HOMETAX_KEC
            else -> throw OnboardingError(
                "ERR_SW00_UNRECOGNIZED_SCHEMA",
                "XML root <$rootTag> missing recognized erp/profile attribute (non-TaxInvoice XML refuses silent DOUZONE fallback)",
            )
        }

        val lines = mutableListOf<NormalizedJournalLine>()
        var lineCounter = 1

        // Case 1: Hometax KEC e-tax XML (<TaxInvoice> or <TaxInvoices><TaxInvoice>...)
        if (isExactHometaxRoot) {
            val invoices = if (rootTag == "taxinvoice") {
                listOf(root)
            } else {
                val nl = doc.getElementsByTagNameNS("*", "TaxInvoice")
                (0 until nl.length).map { nl.item(it) as Element }
            }
            for (inv in invoices) {
                val issueId = childText(inv, "IssueID").ifEmpty { "ETAX-$lineCounter" }
                val issueDate = parseFlexibleDate(childText(inv, "IssueDate"))
                    ?: throw OnboardingError("ERR_SW00_INVALID_DATE", "Missing IssueDate in Hometax XML")
                val supplyDate = parseOptionalDateStrict(childText(inv, "SupplyDate"), "Hometax SupplyDate@$issueId") ?: issueDate
                val amendCode = childText(inv, "AmendmentStatusCode").ifEmpty { childText(inv, "AmendmentCode") }
                // G4-M06(b): Support standard NTS Hometax <InvoicerParty><ID> supplier BizNo structure!
                val partyId = childText(inv, "InvoicerPartyID")
                    .ifEmpty { nestedChildText(inv, "InvoicerParty", "ID") }
                    .ifEmpty { childText(inv, "PartyID") }
                val supplyAmt = parseStrictIntegerKrw(childText(inv, "ChargeTotalAmount").ifEmpty { "0" }, "ChargeTotalAmount")
                val taxAmt = parseStrictIntegerKrw(childText(inv, "TaxTotalAmount").ifEmpty { "0" }, "TaxTotalAmount")
                val grandRaw = childText(inv, "GrandTotalAmount")
                val grandAmt = if (grandRaw.isEmpty()) {
                    addExactKrw(supplyAmt, taxAmt, "Hometax GrandTotalAmount")
                } else {
                    parseStrictIntegerKrw(grandRaw, "GrandTotalAmount")
                }
                val memo = childText(inv, "DescriptionText").ifEmpty { "전자세금계산서 $issueId" }
                val dueDate = parseOptionalDateStrict(childText(inv, "DueDate"), "Hometax DueDate@$issueId")
                // CG4 Major #7: Detect lumped monthly summaries (`월합계`/`일괄기표`) in Hometax DescriptionText.
                val isLumped = detectLumpedSummary(memo, partyId, "TAX_INVOICE")
                val isJoinable = !isLumped && partyId.isNotBlank()

                // Emit balanced K-GAAP purchase/contra legs with non-negative DR/CR and overflow-safe absExactKrw.
                lines.add(
                    NormalizedJournalLine(
                        sourceLineNo = lineCounter++,
                        erpProfile = profile,
                        voucherNo = issueId,
                        postingDate = issueDate,
                        accountCode = "50100",
                        accountName = "상품매입",
                        counterpartyCode = partyId,
                        debitKrw = if (supplyAmt >= 0L) supplyAmt else 0L,
                        creditKrw = if (supplyAmt < 0L) absExactKrw(supplyAmt, "Hometax supplyAmt") else 0L,
                        memo = memo,
                        evidenceType = "TAX_INVOICE",
                        taxInvoiceRef = issueId,
                        supplyDate = supplyDate,
                        dueDate = dueDate,
                        supplyAmountKrw = supplyAmt,
                        vatAmountKrw = taxAmt,
                        amendReasonCode = amendCode,
                        isLumpedSummary = isLumped,
                        isJoinable = isJoinable,
                    ),
                )
                if (taxAmt != 0L) {
                    lines.add(
                        NormalizedJournalLine(
                            sourceLineNo = lineCounter++,
                            erpProfile = profile,
                            voucherNo = issueId,
                            postingDate = issueDate,
                            accountCode = "13500",
                            accountName = "부가세대급금",
                            counterpartyCode = partyId,
                            debitKrw = if (taxAmt >= 0L) taxAmt else 0L,
                            creditKrw = if (taxAmt < 0L) absExactKrw(taxAmt, "Hometax taxAmt") else 0L,
                            memo = memo,
                            evidenceType = "TAX_INVOICE",
                            taxInvoiceRef = issueId,
                            supplyDate = supplyDate,
                            supplyAmountKrw = supplyAmt,
                            vatAmountKrw = taxAmt,
                            amendReasonCode = amendCode,
                            isLumpedSummary = isLumped,
                            isJoinable = isJoinable,
                        ),
                    )
                }
                lines.add(
                    NormalizedJournalLine(
                        sourceLineNo = lineCounter++,
                        erpProfile = profile,
                        voucherNo = issueId,
                        postingDate = issueDate,
                        accountCode = "25100",
                        accountName = "외상매입금",
                        counterpartyCode = partyId,
                        debitKrw = if (grandAmt < 0L) absExactKrw(grandAmt, "Hometax grandAmt") else 0L,
                        creditKrw = if (grandAmt >= 0L) grandAmt else 0L,
                        memo = memo,
                        evidenceType = "TAX_INVOICE",
                        taxInvoiceRef = issueId,
                        supplyDate = supplyDate,
                        dueDate = dueDate,
                        supplyAmountKrw = supplyAmt,
                        vatAmountKrw = taxAmt,
                        amendReasonCode = amendCode,
                        isLumpedSummary = isLumped,
                        isJoinable = isJoinable,
                    ),
                )
            }
        } else {
            // Case 2: Generic flat ERP XML (<ErpExport><Line>...</Line></ErpExport> or <Voucher><Line>...</Line></Voucher>)
            val lineNodes = doc.getElementsByTagNameNS("*", "Line")
            for (i in 0 until lineNodes.length) {
                val el = lineNodes.item(i) as Element
                val postingDate = parseFlexibleDate(childText(el, "PostingDate").ifEmpty { childText(el, "RefDate") })
                    ?: throw OnboardingError("ERR_SW00_INVALID_DATE", "Missing PostingDate in XML line #${i + 1}")
                val voucherNo = childText(el, "VoucherNo").ifEmpty { "XML-${i + 1}" }
                val acctCode = childText(el, "AccountCode")
                val acctName = childText(el, "AccountName").ifEmpty { acctCode }
                val cp = childText(el, "CounterpartyCode")
                val dr = parseStrictIntegerKrw(childText(el, "DebitKrw").ifEmpty { "0" }, "DebitKrw")
                val cr = parseStrictIntegerKrw(childText(el, "CreditKrw").ifEmpty { "0" }, "CreditKrw")
                val memo = childText(el, "Memo")
                val evType = childText(el, "EvidenceType")
                val isSubcontract = childText(el, "IsSubcontract").equals("Y", ignoreCase = true) ||
                    childText(el, "IsSubcontract").equals("TRUE", ignoreCase = true) ||
                    memo.contains("하도급")
                val isDeemedVat = childText(el, "IsDeemedVatEligible").equals("Y", ignoreCase = true) ||
                    childText(el, "IsDeemedVatEligible").equals("TRUE", ignoreCase = true) ||
                    evType.contains("의제매입") || memo.contains("의제매입")
                val isRelatedParty = childText(el, "IsRelatedParty").equals("Y", ignoreCase = true) ||
                    childText(el, "IsRelatedParty").equals("TRUE", ignoreCase = true) ||
                    memo.contains("특수관계") || memo.contains("상법398")
                val boardRaw = childText(el, "BoardApproved").ifEmpty { childText(el, "BoardApproved398") }.trim()
                val boardApproved = boardRaw.equals("Y", ignoreCase = true) || boardRaw.equals("TRUE", ignoreCase = true)
                val isLumped = detectLumpedSummary(memo, cp, evType)
                lines.add(
                    NormalizedJournalLine(
                        sourceLineNo = lineCounter++,
                        erpProfile = profile,
                        voucherNo = voucherNo,
                        postingDate = postingDate,
                        accountCode = acctCode,
                        accountName = acctName,
                        counterpartyCode = cp,
                        debitKrw = dr,
                        creditKrw = cr,
                        memo = memo,
                        costCenter = childText(el, "CostCenter"),
                        evidenceType = evType,
                        taxInvoiceRef = childText(el, "TaxInvoiceRef"),
                        bankTxRef = childText(el, "BankTxRef"),
                        supplyDate = parseOptionalDateStrict(childText(el, "SupplyDate"), "XML SupplyDate@line:${i + 1}"),
                        dueDate = parseOptionalDateStrict(childText(el, "DueDate"), "XML DueDate@line:${i + 1}"),
                        receiptDate = parseOptionalDateStrict(childText(el, "ReceiptDate"), "XML ReceiptDate@line:${i + 1}"),
                        paidDate = parseOptionalDateStrict(childText(el, "PaidDate"), "XML PaidDate@line:${i + 1}"),
                        supplyAmountKrw = childText(el, "SupplyAmountKrw").takeIf { it.isNotEmpty() }?.let {
                            parseStrictIntegerKrw(it, "SupplyAmountKrw")
                        },
                        vatAmountKrw = childText(el, "VatAmountKrw").takeIf { it.isNotEmpty() }?.let {
                            parseStrictIntegerKrw(it, "VatAmountKrw")
                        },
                        amendReasonCode = childText(el, "AmendReasonCode"),
                        isSubcontract = isSubcontract,
                        isDeemedVatEligible = isDeemedVat,
                        isRelatedParty = isRelatedParty,
                        boardApproved398 = boardApproved,
                        isLumpedSummary = isLumped,
                        isJoinable = !isLumped && acctCode.isNotBlank() && (cp.isNotBlank() || isInternalOrSystemAccount(acctCode, acctName)),
                    ),
                )
            }
        }
        return Sw00NormalizedLedger(
            erpProfile = profile,
            inputFormat = Sw00InputFormat.XML,
            lines = lines,
            skippedPreambleLines = 0,
            skippedSubtotalLines = 0,
            headerLineNo = 1,
        )
    }

    private fun readXlsxAllRows(
        xlsxBytes: ByteArray,
        preferVendorAgnostic: Boolean = false,
    ): List<Pair<Int, List<String>>> = readXlsxAllRowsWithMeta(xlsxBytes, preferVendorAgnostic).first

    private fun readXlsxAllRowsWithMeta(
        xlsxBytes: ByteArray,
        preferVendorAgnostic: Boolean = false,
    ): Pair<List<Pair<Int, List<String>>>, Boolean> {
        // CG4 Major #7 & G3-B04: Enforce zip-bomb, path-traversal, duplicate-entry, and uncompressed-size limits.
        Sw00IntakeFirewall.validateXlsxZipContainer(xlsxBytes, "workbook.xlsx")
        val entries = linkedMapOf<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(xlsxBytes)).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                val lower = e.name.lowercase()
                if (lower in entries) {
                    throw OnboardingError(
                        "ERR_SW00_DUPLICATE_ZIP_ENTRY",
                        "Duplicate case-insensitive XLSX ZIP entry '${e.name}' detected",
                    )
                }
                entries[lower] = zis.readBytes()
                zis.closeEntry()
            }
        }
        // G3-M07(c): Detect <workbookPr date1904="1"|"true"/> for Mac Excel 1904 date system.
        val use1904Epoch = entries["xl/workbook.xml"]?.let { wbBytes ->
            val wbDoc = Sw00LocalPiiScrubber.parseXmlHardened(wbBytes)
            val wbPrs = wbDoc.getElementsByTagNameNS("*", "workbookPr")
            (0 until wbPrs.length).any { idx ->
                val attr = (wbPrs.item(idx) as Element).getAttribute("date1904").trim()
                attr == "1" || attr.equals("true", ignoreCase = true)
            }
        } ?: false

        val sharedStrings = entries["xl/sharedstrings.xml"]?.let { ssBytes ->
            val doc = Sw00LocalPiiScrubber.parseXmlHardened(ssBytes)
            val sis = doc.getElementsByTagNameNS("*", "si")
            (0 until sis.length).map { i ->
                Sw00LocalPiiScrubber.collectVisibleRichText(sis.item(i) as Element)
            }
        } ?: emptyList()

        val sheetEntries = entries.entries
            .filter { it.key.startsWith("xl/worksheets/sheet") && it.key.endsWith(".xml") }
            .sortedBy { entry ->
                Regex("""sheet(\d+)\.xml$""").find(entry.key)?.groupValues?.get(1)?.toIntOrNull() ?: Int.MAX_VALUE
            }
        if (sheetEntries.isEmpty()) {
            throw OnboardingError("ERR_SW00_EMPTY_INPUT", "XLSX workbook contains no worksheet XML")
        }

        val parsedSheets = sheetEntries.map { (_, sheetBytes) ->
            parseSingleWorksheetRows(sheetBytes, sharedStrings)
        }

        // Known-ERP path: prefer first worksheet whose header matches the 4-ERP registry AND has data rows.
        if (!preferVendorAgnostic) {
            for (rows in parsedSheets) {
                val hdrIdx = rows.indexOfFirst { (_, cols) ->
                    cols.count { it.isNotBlank() } >= 4 && looksLikeHeaderRow(cols)
                }
                if (hdrIdx >= 0 && hdrIdx + 1 < rows.size) {
                    return rows to use1904Epoch
                }
            }
        }

        // DEF-02: Vendor-agnostic multi-sheet selection — score every sheet by detected tabular header +
        // actual following numeric/date data rows so cover sheets (`표지`) are NEVER misselected over Sheet 2 ledgers!
        var bestSheet: List<Pair<Int, List<String>>>? = null
        var bestScore = -1
        for (rows in parsedSheets) {
            val cellRows = rows.map { it.second }
            val hdrIdx = Sw00LocalPiiScrubber.findTabularHeaderRowIndex(cellRows, includeSmallLookup = false)
            if (hdrIdx < 0) continue
            val headerWidth = cellRows[hdrIdx].count { it.isNotBlank() }
            var dataRowsWithValues = 0
            for (r in (hdrIdx + 1) until cellRows.size) {
                val nonBlank = cellRows[r].filter { it.isNotBlank() }
                if (nonBlank.size >= 4 && nonBlank.any { Sw00LocalPiiScrubber.looksNumericOrDateHeaderProbe(it) }) {
                    dataRowsWithValues++
                }
            }
            val score = (if (dataRowsWithValues > 0) 10_000 else 0) + dataRowsWithValues * 100 + headerWidth * 10
            if (score > bestScore) {
                bestScore = score
                bestSheet = rows
            }
        }
        return (bestSheet ?: parsedSheets.firstOrNull() ?: emptyList()) to use1904Epoch
    }

    private fun parseSingleWorksheetRows(
        sheetBytes: ByteArray,
        sharedStrings: List<String>,
    ): List<Pair<Int, List<String>>> {
        val wsDoc = Sw00LocalPiiScrubber.parseXmlHardened(sheetBytes)
        val rowNodes = wsDoc.getElementsByTagNameNS("*", "row")
        if (rowNodes.length > MAX_XLSX_ROWS) {
            throw OnboardingError("ERR_SW00_XLSX_BOUNDS_EXCEEDED", "XLSX row count ${rowNodes.length} exceeds safe cap $MAX_XLSX_ROWS")
        }
        val out = ArrayList<Pair<Int, List<String>>>(rowNodes.length)
        var totalCells = 0
        for (i in 0 until rowNodes.length) {
            val rowEl = rowNodes.item(i) as Element
            val rowNum = rowEl.getAttribute("r").toIntOrNull() ?: (i + 1)
            val cellNodes = rowEl.getElementsByTagNameNS("*", "c")
            val byCol = linkedMapOf<Int, String>()
            var maxCol = 0
            var nextCol = 0
            for (cIdx in 0 until cellNodes.length) {
                totalCells++
                if (totalCells > MAX_XLSX_CELLS) {
                    throw OnboardingError("ERR_SW00_XLSX_BOUNDS_EXCEEDED", "XLSX total cell count exceeds safe cap $MAX_XLSX_CELLS")
                }
                val c = cellNodes.item(cIdx) as Element
                val letters = c.getAttribute("r").takeWhile { it.isLetter() }
                val colIdx = if (letters.isNotEmpty()) columnLettersToIndex(letters) else nextCol
                if (colIdx < 0 || colIdx >= MAX_XLSX_COLS) {
                    throw OnboardingError(
                        "ERR_SW00_XLSX_BOUNDS_EXCEEDED",
                        "XLSX column index $colIdx ('${c.getAttribute("r")}') exceeds safe cap $MAX_XLSX_COLS",
                    )
                }
                nextCol = colIdx + 1
                if (colIdx > maxCol) maxCol = colIdx
                val type = c.getAttribute("t")
                var hasFormula = false
                var vText: String? = null
                var isText: String? = null
                var ch = c.firstChild
                while (ch != null) {
                    if (ch.nodeType == Node.ELEMENT_NODE) {
                        when (ch.localName ?: ch.nodeName) {
                            "f" -> hasFormula = true
                            "v" -> vText = ch.textContent
                            "is" -> isText = ch.textContent
                        }
                    }
                    ch = ch.nextSibling
                }
                val cellVal = when {
                    // G2-m01: Trim <v> whitespace consistently with scrubber/air-lock (e.g. `<v> 0 </v>`).
                    type == "s" && vText != null -> vText.trim().toIntOrNull()?.let { sharedStrings.getOrNull(it) } ?: ""
                    type == "inlineStr" && isText != null -> CanonicalJson.normalizeNfc(isText)
                    // D4-M02(2): Any <f> cell whose <v> is empty/blank (including t="str" `<v/>`) MUST emit UNCACHED_XLSX_FORMULA_SENTINEL!
                    vText != null && !(hasFormula && vText.isBlank()) -> CanonicalJson.normalizeNfc(vText)
                    // G4-M06(c): Emit sentinel for uncached <f> formula cells so monetary/date reads fail closed instead of coercing to 0 KRW!
                    hasFormula -> UNCACHED_XLSX_FORMULA_SENTINEL
                    else -> ""
                }
                // G3-M07(a): Fail closed on duplicate XLSX cell coordinate `r` within the same row.
                if (colIdx in byCol) {
                    throw OnboardingError(
                        "ERR_SW00_DUPLICATE_XLSX_CELL",
                        "Duplicate XLSX cell coordinate '${c.getAttribute("r")}' (colIdx=$colIdx) in row $rowNum",
                    )
                }
                byCol[colIdx] = cellVal
            }
            val rowList = (0..maxCol).map { byCol[it] ?: "" }
            out.add(rowNum to rowList)
        }
        return out
    }

    private fun columnLettersToIndex(letters: String): Int {
        if (letters.isEmpty()) return 0
        var acc = 0
        for (ch in letters.uppercase()) {
            acc = acc * 26 + (ch - 'A' + 1)
        }
        return acc - 1
    }

    private fun looksLikeHeaderRow(cols: List<String>): Boolean {
        val joined = cols.joinToString(" ").lowercase()
        val hasDate = joined.contains("일자") || joined.contains("전표일") || joined.contains("refdate") || joined.contains("전기일")
        val hasAcct = joined.contains("계정") || joined.contains("account")
        val hasAmt = joined.contains("차변") || joined.contains("대변") || joined.contains("금액") ||
            joined.contains("debit") || joined.contains("credit")
        return hasDate && hasAcct && hasAmt
    }

    private fun isSubtotalOrPageBreakRow(
        cols: List<String>,
        dateColIdx: Int?,
        use1904Epoch: Boolean = false,
        accountColIdx: Int? = null,
    ): Boolean {
        // D4-M02(4) & R41-M03: Never silently drop a row with an uncached XLSX formula in the date column OR in any cell
        // alongside a real posting account_code — while cleanly skipping undated summary rows whose account cell is
        // blank OR a subtotal token (e.g., AccountCode="TOTAL" with Notes=<f>COUNTA(...)</f>)!
        val dateRaw = dateColIdx?.let { cols.getOrNull(it) } ?: ""
        if (dateRaw == UNCACHED_XLSX_FORMULA_SENTINEL) return false
        val hasSubtotalMarker = cols.any { cell ->
            val u = cell.uppercase().replace(" ", "")
            u in SUBTOTAL_TOKENS || u == "[소계]" || u == "[합계]" || u == "[월계]"
        }
        val accountCell = accountColIdx?.let { cols.getOrNull(it) } ?: ""
        val accountUpperCompact = accountCell.uppercase().replace(" ", "")
        val accountIsSubtotalToken = accountUpperCompact in SUBTOTAL_TOKENS ||
            accountUpperCompact == "[소계]" || accountUpperCompact == "[합계]" || accountUpperCompact == "[월계]"
        val accountBlank = accountColIdx != null &&
            (accountCell.isBlank() || accountCell == UNCACHED_XLSX_FORMULA_SENTINEL || accountIsSubtotalToken)
        if (accountColIdx != null && !accountBlank && !(dateRaw.isBlank() && hasSubtotalMarker) &&
            cols.any { it == UNCACHED_XLSX_FORMULA_SENTINEL }
        ) {
            return false
        }
        val firstNonEmpty = cols.firstOrNull { it.isNotEmpty() && it != UNCACHED_XLSX_FORMULA_SENTINEL }
            ?.removePrefix("'")?.uppercase() ?: return true
        // M-11, G3-M07(d) & G4-B09: Check valid date BEFORE `---`/`===`, `PAGE `, and subtotal skipping!
        // Never drop valid dated posting rows such as `---ADJ-001, 2026-11-15, 50100, ₩999,999`.
        val hasValidDate = dateColIdx != null &&
            parseFlexibleDate(dateRaw, use1904Epoch) != null
        if (hasValidDate) {
            // Only skip a dated summary row when account_code is explicitly blank (or subtotal label) AND row carries a subtotal token.
            return accountBlank && hasSubtotalMarker
        }
        if (firstNonEmpty.startsWith("---") || firstNonEmpty.startsWith("===")) return true
        if (firstNonEmpty.startsWith("PAGE ") || firstNonEmpty.startsWith("페이지")) return true
        return hasSubtotalMarker
    }

    private fun buildColumnMap(headers: List<String>): Map<String, Int> {
        val specs: List<Pair<String, List<String>>> = listOf(
            "date" to listOf("회계일자", "전표일자", "기표일자", "전표일", "전기일", "일자", "RefDate", "PostingDate"),
            "voucher_no" to listOf("전표번호", "결의번호", "순번", "TransId", "RecordKey", "BaseRef", "VoucherNo"),
            "account_code" to listOf("계정과목코드", "계정코드", "Account", "AccountCode", "계정"),
            "account_name" to listOf("계정과목명", "계정과목", "계정명", "AccountName"),
            "counterparty" to listOf("거래처코드", "거래처명", "거래처", "ShortName", "BPCode", "CounterpartyCode"),
            "debit" to listOf("차변금액", "차변", "Debit", "DebitKrw"),
            "credit" to listOf("대변금액", "대변", "Credit", "CreditKrw"),
            "dc_flag" to listOf("차대구분", "구분", "DCFlag"),
            "amount" to listOf("금액", "Amount", "AmountKrw"),
            "memo" to listOf("적요내용", "적요", "LineMemo", "Memo"),
            "cost_center" to listOf("귀속부서", "부서코드", "코스트센터", "프로젝트", "부서", "ProfitCode", "CostCenter"),
            "evidence_type" to listOf("증빙구분", "증빙유형", "세무구분", "부가세유형", "VatGroup", "EvidenceType"),
            "tax_invoice_ref" to listOf("세금계산서번호", "승인번호", "TaxInvoiceRef"),
            "bank_tx_ref" to listOf("은행거래번호", "계좌거래번호", "BankTxRef"),
            "supply_date" to listOf("공급일자", "작성일자", "TaxDate", "SupplyDate"),
            "due_date" to listOf("만기일", "지급예정일", "회수예정일", "DueDate"),
            "receipt_date" to listOf("수령일", "목적물수령일", "ReceiptDate"),
            "paid_date" to listOf("지급일", "출금일", "결제일", "PaidDate"),
            "supply_amount" to listOf("공급가액", "SupplyAmountKrw"),
            "vat_amount" to listOf("부가세", "세액", "VatAmountKrw"),
            "amend_reason" to listOf("수정사유", "수정코드", "AmendReasonCode"),
            "merchant_category" to listOf("가맹점업종", "업종", "MerchantCategory"),
            "card_time" to listOf("승인시각", "거래시각", "CardTime"),
            "subcontract" to listOf("하도급여부", "Subcontract"),
            "deemed_vat" to listOf("의제매입여부", "의제매입", "DeemedVat"),
            "related_party" to listOf("특수관계여부", "특수관계자", "RelatedParty"),
            "board_approved" to listOf("이사회승인", "BoardApproved"),
        )
        val normHeaders = headers.map { it.lowercase().replace(" ", "").replace("_", "") }
        val map = linkedMapOf<String, Int>()
        val usedIndices = mutableSetOf<Int>()

        // Phase 1: exact normalized header matches across all fields before any substring fallback.
        for ((key, aliases) in specs) {
            for (alias in aliases) {
                val target = alias.lowercase().replace("_", "")
                val idx = normHeaders.indexOfFirst { it == target }
                if (idx >= 0 && idx !in usedIndices) {
                    map[key] = idx
                    usedIndices.add(idx)
                    break
                }
            }
        }
        // Phase 2: substring fallback strictly on remaining unclaimed columns.
        for ((key, aliases) in specs) {
            if (key in map) continue
            for (alias in aliases) {
                val target = alias.lowercase().replace("_", "")
                val idx = normHeaders.indices.firstOrNull { i -> i !in usedIndices && normHeaders[i].contains(target) }
                if (idx != null) {
                    map[key] = idx
                    usedIndices.add(idx)
                    break
                }
            }
        }
        return map
    }

    private fun resolveDebitCredit(
        debitRaw: String,
        creditRaw: String,
        dcFlag: String,
        singleAmountRaw: String,
        lineNo: Int,
    ): Pair<Long, Long> {
        if (debitRaw.isNotEmpty() || creditRaw.isNotEmpty()) {
            val dr = parseStrictIntegerKrw(debitRaw, "debit@line:$lineNo")
            val cr = parseStrictIntegerKrw(creditRaw, "credit@line:$lineNo")
            return dr to cr
        }
        val amt = parseStrictIntegerKrw(singleAmountRaw, "amount@line:$lineNo")
        val flag = dcFlag.trim().uppercase()
        return when (flag) {
            "차변", "차", "3", "D", "DR", "DEBIT" -> amt to 0L
            "대변", "대", "4", "C", "CR", "CREDIT" -> 0L to amt
            else -> throw OnboardingError("ERR_SW00_INVALID_DC_FLAG", "Unknown debit/credit flag '$dcFlag' at line $lineNo")
        }
    }

    private fun detectLumpedSummary(memo: String, counterpartyCode: String, evidenceType: String): Boolean {
        val combined = "$memo $evidenceType".uppercase()
        if (LUMPED_SUMMARY_TOKENS.any { combined.contains(it.uppercase()) }) return true
        return counterpartyCode.equals("LUMPED", ignoreCase = true) || counterpartyCode.equals("SUMMARY", ignoreCase = true)
    }

    private fun isInternalOrSystemAccount(accountCode: String, accountName: String): Boolean {
        val cls = KoreanAccountClassifier.classify(accountCode, accountName)
        return cls in setOf(
            CanonicalKoreanAccountClass.CASH_AND_BANK,
            CanonicalKoreanAccountClass.VAT_INPUT,
            CanonicalKoreanAccountClass.VAT_OUTPUT,
        ) ||
            accountCode.trim() in setOf("81100", "81800", "82200", "90100", "8110", "8180", "8220", "9010") ||
            accountName.contains("감가상각")
    }

    internal fun readXlsxAllRowsWithMetaInternal(
        xlsxBytes: ByteArray,
        preferVendorAgnostic: Boolean = false,
    ): Pair<List<Pair<Int, List<String>>>, Boolean> =
        readXlsxAllRowsWithMeta(xlsxBytes, preferVendorAgnostic)

    internal fun isSubtotalOrPageBreakRowInternal(
        cols: List<String>,
        dateColIdx: Int?,
        use1904Epoch: Boolean = false,
        accountColIdx: Int? = null,
    ): Boolean = isSubtotalOrPageBreakRow(cols, dateColIdx, use1904Epoch, accountColIdx)

    internal fun resolveDebitCreditInternal(
        debitRaw: String,
        creditRaw: String,
        dcFlag: String,
        singleAmountRaw: String,
        lineNo: Int,
    ): Pair<Long, Long> = resolveDebitCredit(debitRaw, creditRaw, dcFlag, singleAmountRaw, lineNo)

    internal fun detectLumpedSummaryInternal(memo: String, counterpartyCode: String, evidenceType: String): Boolean =
        detectLumpedSummary(memo, counterpartyCode, evidenceType)

    internal fun isInternalOrSystemAccountInternal(accountCode: String, accountName: String): Boolean =
        isInternalOrSystemAccount(accountCode, accountName)

    private fun nestedChildText(parent: Element, wrapperTag: String, leafTag: String): String {
        val wrappers = parent.getElementsByTagNameNS("*", wrapperTag)
        for (i in 0 until wrappers.length) {
            val w = wrappers.item(i) as? Element ?: continue
            val txt = childText(w, leafTag)
            if (txt.isNotEmpty()) return txt
        }
        return ""
    }

    private fun childText(parent: Element, tagName: String): String {
        val nl = parent.getElementsByTagNameNS("*", tagName)
        if (nl.length == 0) return ""
        val el = nl.item(0)
        // B-03: Reject nested child elements inside scalar ERP/Hometax XML fields so split-element PII cannot reconstruct via textContent.
        var ch = el.firstChild
        while (ch != null) {
            if (ch.nodeType == org.w3c.dom.Node.ELEMENT_NODE) {
                throw OnboardingError(
                    "ERR_SW00_XML_NESTED_ELEMENT_IN_SCALAR",
                    "Scalar XML field <$tagName> must not contain nested child element <${ch.nodeName}>",
                )
            }
            ch = ch.nextSibling
        }
        return CanonicalJson.normalizeNfc(el.textContent ?: "").trim()
    }
}
