package kr.ai.os.dark.distressradar

import com.fasterxml.jackson.databind.JsonNode
import kr.ai.os.dark.wall.DarkCanonicalJson
import kr.ai.os.dark.wall.DarkPackError
import java.nio.charset.Charset
import java.time.LocalDate
import java.time.format.DateTimeFormatter

enum class OpenDartAuditOpinion {
    UNQUALIFIED,
    QUALIFIED,
    NON_UNQUALIFIED,
    ADVERSE,
    DISCLAIMER,
    UNKNOWN,
}

data class OpenDartFilingFact(
    val corpCode: String,
    val corpName: String,
    val fiscalYear: Int,
    val fsDiv: String = "UNKNOWN",
    val rceptNo: String,
    val rceptDt: LocalDate,
    val operatingProfitMinor: Long?,
    val paidInCapitalMinor: Long?,
    val totalEquityMinor: Long?,
    val auditOpinion: OpenDartAuditOpinion,
    val hasGoingConcernUncertainty: Boolean,
    val sourceFormat: String,
    val studyPosture: String = OpenDartPitAdapter.CLEAN_ROOM_STUDY_POSTURE,
)

data class OpenDartPitParseResult(
    val admittedFacts: List<OpenDartFilingFact>,
    val excludedFutureLookaheadCount: Int,
    val maxAdmittedRceptDt: LocalDate?,
    val studyPosture: String = OpenDartPitAdapter.CLEAN_ROOM_STUDY_POSTURE,
)

/**
 * Pure Kotlin/JVM multi-year OpenDART bulk CP949 TSV + API receipt-date (`rcept_dt`) parser.
 *
 * Enforces strict point-in-time `rcept_dt <= asOfDate` gating (zero future look-ahead),
 * separates CFS vs OFS statements, rejects floating-point/malformed amounts fail-closed,
 * and carries explicit internal clean-room study posture (`C3-02` / Copyright Act §7).
 */
object OpenDartPitAdapter {
    const val CLEAN_ROOM_STUDY_POSTURE = "INTERNAL_CLEAN_ROOM_STUDY_C3_02_COPYRIGHT_ACT_S7"
    private val CP949: Charset = Charset.forName("x-windows-949")
    private val YYYYMMDD = DateTimeFormatter.ofPattern("yyyyMMdd")
    private val GOING_CONCERN_KEYWORDS = listOf("계속기업", "going_concern", "going concern", "존속능력")

    // Exact K-IFRS operating profit labels ONLY — prevents downstream pre-tax / continuing-ops rows
    // (e.g. 법인세비용차감전계속영업이익, 계속영업이익, 중단영업이익) from overwriting 영업이익.
    private val OPERATING_PROFIT_EXACT_LABELS = setOf(
        "영업이익",
        "영업이익(손실)",
        "영업손실",
        "영업손익",
        "영업이익(영업손실)",
        "operating_profit",
        "operating_income",
    )

    private data class FilingKey(
        val corpCode: String,
        val fiscalYear: Int,
        val fsDiv: String,
        val rceptDt: LocalDate,
        val rceptNo: String,
    )

    fun parseDateStrict(raw: String, fieldName: String): LocalDate {
        val cleaned = DarkCanonicalJson.normalizeNfc(raw.trim())
        if (cleaned.isEmpty()) {
            throw DarkPackError("ERR_OPENDART_MISSING_RCEPT_DT", "Missing required OpenDART date field '$fieldName'")
        }
        return try {
            when {
                Regex("""^\d{8}$""").matches(cleaned) -> LocalDate.parse(cleaned, YYYYMMDD)
                Regex("""^\d{4}-\d{2}-\d{2}$""").matches(cleaned) -> LocalDate.parse(cleaned)
                else -> throw DarkPackError("ERR_OPENDART_INVALID_RCEPT_DT", "Invalid $fieldName format: '$raw'")
            }
        } catch (e: DarkPackError) {
            throw e
        } catch (e: Exception) {
            throw DarkPackError("ERR_OPENDART_INVALID_RCEPT_DT", "Unparseable $fieldName '$raw': ${e.message}")
        }
    }

    private fun parseExactIntegerMinor(raw: String?, fieldName: String): Long? {
        if (raw == null) return null
        val cleaned = DarkCanonicalJson.normalizeNfc(raw.trim()).replace(",", "")
        if (cleaned.isEmpty() || cleaned == "-") return null
        if (cleaned.contains('.') || cleaned.contains('e', ignoreCase = true)) {
            throw DarkPackError("ERR_FLOAT_FORBIDDEN", "Floating-point OpenDART amount rejected in $fieldName: '$raw'")
        }
        return try {
            cleaned.toLong()
        } catch (e: NumberFormatException) {
            throw DarkPackError("ERR_OPENDART_INVALID_AMOUNT", "Non-integer OpenDART amount in $fieldName: '$raw'")
        }
    }

    private fun parseJsonExactIntegerMinor(node: JsonNode, fieldName: String): Long? {
        if (node.isMissingNode || node.isNull) return null
        if (node.isFloatingPointNumber) {
            throw DarkPackError("ERR_FLOAT_FORBIDDEN", "Floating-point JSON number rejected in $fieldName: $node")
        }
        if (node.isIntegralNumber) {
            if (!node.canConvertToLong()) {
                throw DarkPackError("ERR_INT64_OVERFLOW", "Integer exceeds Int64 range in $fieldName: $node")
            }
            return node.longValue()
        }
        if (node.isTextual) {
            return parseExactIntegerMinor(node.textValue(), fieldName)
        }
        throw DarkPackError("ERR_OPENDART_INVALID_AMOUNT", "Unsupported JSON type for $fieldName: ${node.nodeType}")
    }

    private fun normalizeFsDiv(raw: String?): String {
        val norm = DarkCanonicalJson.normalizeNfc(raw?.trim().orEmpty()).uppercase()
        return when {
            norm.isEmpty() -> "UNKNOWN"
            norm == "CFS" || norm.contains("연결") -> "CFS"
            norm == "OFS" || norm.contains("개별") || norm.contains("별도") -> "OFS"
            else -> norm
        }
    }

    private fun parseAuditOpinion(raw: String?): OpenDartAuditOpinion {
        val norm = DarkCanonicalJson.normalizeNfc(raw?.trim().orEmpty()).uppercase()
        return when {
            norm.isEmpty() -> OpenDartAuditOpinion.UNKNOWN
            norm.contains("부적정") || norm == "ADVERSE" -> OpenDartAuditOpinion.ADVERSE
            norm.contains("의견거절") || norm == "DISCLAIMER" -> OpenDartAuditOpinion.DISCLAIMER
            norm.contains("비적정") || norm == "NON_UNQUALIFIED" -> OpenDartAuditOpinion.NON_UNQUALIFIED
            norm.contains("한정") || norm == "QUALIFIED" -> OpenDartAuditOpinion.QUALIFIED
            norm == "적정" || norm.contains("적정의견") || norm == "UNQUALIFIED" -> OpenDartAuditOpinion.UNQUALIFIED
            else -> OpenDartAuditOpinion.UNKNOWN
        }
    }

    private fun containsGoingConcernNote(raw: String?): Boolean {
        val lower = DarkCanonicalJson.normalizeNfc(raw.orEmpty()).lowercase()
        return GOING_CONCERN_KEYWORDS.any { lower.contains(it) }
    }

    /**
     * Parses multi-year OpenDART bulk TSV encoded in CP949 (`x-windows-949`).
     */
    fun parseBulkCp949Tsv(rawBytes: ByteArray, asOfDate: LocalDate): OpenDartPitParseResult {
        val decoded = DarkCanonicalJson.normalizeNfc(String(rawBytes, CP949))
        val lines = decoded.lines().filter { it.isNotBlank() }
        if (lines.isEmpty()) {
            return OpenDartPitParseResult(emptyList(), 0, null)
        }
        val headers = lines.first().split('\t').map { it.trim().lowercase() }
        fun colIdx(vararg aliases: String): Int =
            headers.indexOfFirst { h -> aliases.any { a -> h == a.lowercase() } }

        val idxCorpCode = colIdx("corp_code", "고유번호", "종목코드")
        val idxCorpName = colIdx("corp_name", "회사명")
        val idxYear = colIdx("bsns_year", "사업연도")
        val idxFsDiv = colIdx("fs_div", "재무제표종류", "재무제표구분", "개별/연결")
        val idxRceptNo = colIdx("rcept_no", "접수번호")
        val idxRceptDt = colIdx("rcept_dt", "접수일자")
        val idxAcctNm = colIdx("account_nm", "항목명")
        val idxAmount = colIdx("thstrm_amount", "당기", "당기금액")
        val idxOpinion = colIdx("audit_opinion", "감사의견")
        val idxGoingConcern = colIdx("going_concern_note", "강조사항", "특기사항")

        if (idxCorpCode < 0 || idxYear < 0 || idxRceptDt < 0) {
            throw DarkPackError(
                "ERR_OPENDART_TSV_HEADER_INVALID",
                "OpenDART bulk CP949 TSV must include corp_code/고유번호, bsns_year/사업연도, and rcept_dt/접수일자 columns",
            )
        }

        val grouped = linkedMapOf<FilingKey, MutableOpenDartFiling>()
        var excludedFuture = 0

        for (line in lines.drop(1)) {
            val cols = line.split('\t')
            fun getCol(idx: Int): String = if (idx in cols.indices) cols[idx].trim() else ""

            val rceptDt = parseDateStrict(getCol(idxRceptDt), "rcept_dt")
            if (rceptDt.isAfter(asOfDate)) {
                excludedFuture++
                continue
            }

            val corpCode = getCol(idxCorpCode)
            val corpName = if (idxCorpName >= 0) getCol(idxCorpName) else corpCode
            val yearRaw = getCol(idxYear)
            val fiscalYear = try {
                yearRaw.toInt()
            } catch (e: NumberFormatException) {
                throw DarkPackError("ERR_OPENDART_INVALID_YEAR", "Invalid bsns_year: '$yearRaw'")
            }
            val fsDiv = if (idxFsDiv >= 0) normalizeFsDiv(getCol(idxFsDiv)) else "UNKNOWN"
            val rceptNo = if (idxRceptNo >= 0 && getCol(idxRceptNo).isNotEmpty()) {
                getCol(idxRceptNo)
            } else {
                "${rceptDt.format(YYYYMMDD)}000000"
            }

            val key = FilingKey(corpCode, fiscalYear, fsDiv, rceptDt, rceptNo)
            val bucket = grouped.getOrPut(key) {
                MutableOpenDartFiling(corpCode, corpName, fiscalYear, fsDiv, rceptNo, rceptDt)
            }

            val acct = if (idxAcctNm >= 0) getCol(idxAcctNm) else ""
            val amount = if (idxAmount >= 0) parseExactIntegerMinor(getCol(idxAmount), "thstrm_amount") else null
            assignAccountAmount(bucket, acct, amount)

            if (idxOpinion >= 0) {
                val parsedOp = parseAuditOpinion(getCol(idxOpinion))
                if (parsedOp != OpenDartAuditOpinion.UNKNOWN) {
                    bucket.opinion = parsedOp
                }
            }
            if (idxGoingConcern >= 0 && containsGoingConcernNote(getCol(idxGoingConcern))) {
                bucket.goingConcern = true
            }
        }

        val admitted = grouped.values.map { it.toFact("OPENDART_BULK_CP949_TSV") }
            .sortedWith(compareBy<OpenDartFilingFact> { it.corpCode }.thenBy { it.fiscalYear }.thenBy { it.rceptDt }.thenBy { it.rceptNo }.thenBy { it.fsDiv })

        return OpenDartPitParseResult(
            admittedFacts = admitted,
            excludedFutureLookaheadCount = excludedFuture,
            maxAdmittedRceptDt = admitted.maxOfOrNull { it.rceptDt },
        )
    }

    /**
     * Parses OpenDART REST JSON response (`list[]` items with `rcept_dt`, `corp_code`, `bsns_year`, etc.)
     * with strict point-in-time `rcept_dt <= asOfDate` gating and zero silent string-to-zero coercion.
     */
    fun parseApiReceiptJson(json: String, asOfDate: LocalDate): OpenDartPitParseResult {
        val root = DarkCanonicalJson.mapper.readTree(json)
        DarkCanonicalJson.assertNoFloats(root, "$.opendart_api")
        val status = root.path("status").asText("000")
        if (status != "000" && status != "013") {
            throw DarkPackError("ERR_OPENDART_API_ERROR", "OpenDART API returned error status '$status'")
        }
        val listNode = root.path("list")
        if (!listNode.isArray || listNode.isEmpty) {
            return OpenDartPitParseResult(emptyList(), 0, null)
        }

        val grouped = linkedMapOf<FilingKey, MutableOpenDartFiling>()
        var excludedFuture = 0

        for (item in listNode) {
            val rceptDt = parseDateStrict(item.path("rcept_dt").asText(""), "rcept_dt")
            if (rceptDt.isAfter(asOfDate)) {
                excludedFuture++
                continue
            }
            val corpCode = DarkCanonicalJson.normalizeNfc(item.path("corp_code").asText("").trim())
            if (corpCode.isEmpty()) {
                throw DarkPackError("ERR_OPENDART_MISSING_CORP_CODE", "OpenDART JSON item missing corp_code")
            }
            val corpName = DarkCanonicalJson.normalizeNfc(item.path("corp_name").asText(corpCode).trim())
            val fiscalYear = item.path("bsns_year").asText("").trim().toIntOrNull()
                ?: throw DarkPackError("ERR_OPENDART_INVALID_YEAR", "OpenDART JSON item missing valid bsns_year")
            val fsDiv = normalizeFsDiv(item.path("fs_div").asText(""))
            val rceptNo = DarkCanonicalJson.normalizeNfc(item.path("rcept_no").asText("").trim())
            val key = FilingKey(corpCode, fiscalYear, fsDiv, rceptDt, rceptNo)
            val bucket = grouped.getOrPut(key) {
                MutableOpenDartFiling(corpCode, corpName, fiscalYear, fsDiv, rceptNo, rceptDt)
            }

            if (item.has("account_nm")) {
                val acct = DarkCanonicalJson.normalizeNfc(item.path("account_nm").asText(""))
                val amt = parseJsonExactIntegerMinor(item.path("thstrm_amount"), "thstrm_amount")
                assignAccountAmount(bucket, acct, amt)
            }
            if (item.has("operating_profit_minor")) {
                parseJsonExactIntegerMinor(item.path("operating_profit_minor"), "operating_profit_minor")?.let {
                    bucket.operatingProfit = it
                }
            }
            if (item.has("paid_in_capital_minor")) {
                parseJsonExactIntegerMinor(item.path("paid_in_capital_minor"), "paid_in_capital_minor")?.let {
                    bucket.paidInCapital = it
                }
            }
            if (item.has("total_equity_minor")) {
                parseJsonExactIntegerMinor(item.path("total_equity_minor"), "total_equity_minor")?.let {
                    bucket.totalEquity = it
                }
            }
            val op = parseAuditOpinion(item.path("audit_opinion").asText(""))
            if (op != OpenDartAuditOpinion.UNKNOWN) bucket.opinion = op
            if (item.path("going_concern_flag").asBoolean(false) ||
                containsGoingConcernNote(item.path("going_concern_note").asText(""))
            ) {
                bucket.goingConcern = true
            }
        }

        val admitted = grouped.values.map { it.toFact("OPENDART_API_JSON") }
            .sortedWith(compareBy<OpenDartFilingFact> { it.corpCode }.thenBy { it.fiscalYear }.thenBy { it.rceptDt }.thenBy { it.rceptNo }.thenBy { it.fsDiv })

        return OpenDartPitParseResult(
            admittedFacts = admitted,
            excludedFutureLookaheadCount = excludedFuture,
            maxAdmittedRceptDt = admitted.maxOfOrNull { it.rceptDt },
        )
    }

    private class MutableOpenDartFiling(
        val corpCode: String,
        val corpName: String,
        val fiscalYear: Int,
        val fsDiv: String,
        val rceptNo: String,
        val rceptDt: LocalDate,
        var operatingProfit: Long? = null,
        var paidInCapital: Long? = null,
        var totalEquity: Long? = null,
        var opinion: OpenDartAuditOpinion = OpenDartAuditOpinion.UNKNOWN,
        var goingConcern: Boolean = false,
    ) {
        fun toFact(sourceFormat: String): OpenDartFilingFact = OpenDartFilingFact(
            corpCode = corpCode,
            corpName = corpName,
            fiscalYear = fiscalYear,
            fsDiv = fsDiv,
            rceptNo = rceptNo,
            rceptDt = rceptDt,
            operatingProfitMinor = operatingProfit,
            paidInCapitalMinor = paidInCapital,
            totalEquityMinor = totalEquity,
            auditOpinion = opinion,
            hasGoingConcernUncertainty = goingConcern ||
                opinion == OpenDartAuditOpinion.NON_UNQUALIFIED ||
                opinion == OpenDartAuditOpinion.ADVERSE ||
                opinion == OpenDartAuditOpinion.DISCLAIMER,
            sourceFormat = sourceFormat,
        )
    }

    private fun assignAccountAmount(
        bucket: MutableOpenDartFiling,
        acctNameRaw: String,
        amount: Long?,
    ) {
        if (amount == null) return
        val acct = acctNameRaw.replace(Regex("""\s+"""), "").lowercase()
        if (acct.contains("계속영업") || acct.contains("중단영업") || acct.contains("법인세")) {
            return
        }
        when {
            acct in OPERATING_PROFIT_EXACT_LABELS -> bucket.operatingProfit = amount
            acct == "자본금" || acct == "납입자본금" || acct == "paid_in_capital" -> bucket.paidInCapital = amount
            acct == "자본총계" || acct == "총자본" || acct == "total_equity" -> bucket.totalEquity = amount
        }
    }
}
