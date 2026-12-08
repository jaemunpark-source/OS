package kr.ai.os.dark.distressradar

import kr.ai.os.dark.wall.DarkCanonicalJson
import kr.ai.os.dark.wall.DarkPackError
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.time.LocalDate
import java.time.format.DateTimeFormatter

data class ScourtCorporateNotice(
    val boardGubun: Int,
    val caseNumber: String,
    val debtorCorpName: String,
    val noticeKind: String,
    val noticeDate: LocalDate,
)

data class ScourtParseResult(
    val admittedNotices: List<ScourtCorporateNotice>,
    val excludedFutureLookaheadCount: Int,
)

/**
 * Zero-login Seoul Bankruptcy Court (`slb.scourt.go.kr`) corporate notice board adapter.
 *
 * Hard Legal & Anti-Abuse Fences:
 * - Corporate notice boards ONLY: `gubun = 41` (법인회생), `47` (법인파산), `172` (법인 주요 회생/파산 공고).
 * - ZERO individual case lookups and ZERO CAPTCHA bypass (`ERR_SCOURT_CAPTCHA_OR_INDIVIDUAL_LOOKUP_FORBIDDEN`).
 */
object SeoulBankruptcyCourtAdapter {
    const val ALLOWED_HOST = "slb.scourt.go.kr"
    const val ALLOWED_BOARD_PATH = "/dcboard/new/DcNewsListAction.work"
    val ALLOWED_CORPORATE_GUBUN: Set<Int> = setOf(41, 47, 172)

    private val FORBIDDEN_URL_OR_HTML_TOKENS = listOf(
        "captcha", "recaptcha", "mycase", "ssgo", "casesearch", "사건검색", "자동입력방지", "개인회생", "개인파산",
    )
    private val ROW_RX = Regex("""<tr\b[^>]*>(.*?)</tr>""", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
    private val CELL_RX = Regex("""<td\b[^>]*>(.*?)</td>""", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
    private val TAG_RX = Regex("""<[^>]+>""")
    private val DOT_DATE = DateTimeFormatter.ofPattern("yyyy.MM.dd")
    private val SLASH_DATE = DateTimeFormatter.ofPattern("yyyy/MM/dd")

    fun buildCorporateBoardUrl(
        gubun: Int,
        pageIndex: Int = 1,
        baseUrl: String = "https://$ALLOWED_HOST",
        allowLoopbackForTest: Boolean = false,
    ): URI {
        assertCorporateGubun(gubun)
        if (pageIndex < 1) {
            throw DarkPackError("ERR_SCOURT_INVALID_PAGE", "pageIndex must be >= 1, got $pageIndex")
        }
        val uri = URI.create("${baseUrl.trimEnd('/')}/dcboard/new/DcNewsListAction.work?gubun=$gubun&pageIndex=$pageIndex")
        validateBoardUri(uri, allowLoopbackForTest)
        return uri
    }

    private fun decodePercentStrict(raw: String, label: String): String = try {
        DarkCanonicalJson.normalizeNfc(URLDecoder.decode(raw, StandardCharsets.UTF_8))
    } catch (e: IllegalArgumentException) {
        throw DarkPackError("ERR_SCOURT_INVALID_URI_ENCODING", "Malformed percent-encoding in $label: '$raw'")
    }

    fun validateBoardUri(uri: URI, allowLoopbackForTest: Boolean = false) {
        val decodedPath = decodePercentStrict(uri.rawPath.orEmpty(), "path")
        val decodedQuery = decodePercentStrict(uri.rawQuery.orEmpty(), "query")
        val decodedFragment = decodePercentStrict(uri.rawFragment.orEmpty(), "fragment")
        val inspectedTargets = listOf(
            DarkCanonicalJson.normalizeNfc(uri.toString()).lowercase(),
            decodedPath.lowercase(),
            decodedQuery.lowercase(),
            decodedFragment.lowercase(),
        )
        if (inspectedTargets.any { target -> FORBIDDEN_URL_OR_HTML_TOKENS.any { target.contains(it) } }) {
            throw DarkPackError(
                "ERR_SCOURT_CAPTCHA_OR_INDIVIDUAL_LOOKUP_FORBIDDEN",
                "Individual case search or CAPTCHA-gated endpoint is strictly forbidden: $uri",
            )
        }
        val scheme = uri.scheme?.lowercase().orEmpty()
        val host = uri.host?.lowercase().orEmpty()
        val isLoopback = host == "127.0.0.1" || host == "localhost"
        val hostAllowed = host == ALLOWED_HOST || (allowLoopbackForTest && isLoopback)
        if (!hostAllowed) {
            throw DarkPackError("ERR_SCOURT_HOST_FORBIDDEN", "Only '$ALLOWED_HOST' corporate notice boards are permitted, got '$host'")
        }
        if (scheme != "https" && !(allowLoopbackForTest && isLoopback)) {
            throw DarkPackError("ERR_TLS_REQUIRED", "Only HTTPS is permitted for '$ALLOWED_HOST', got scheme '$scheme'")
        }
        if (uri.path != ALLOWED_BOARD_PATH || uri.rawPath != ALLOWED_BOARD_PATH) {
            throw DarkPackError(
                "ERR_SCOURT_PATH_FORBIDDEN",
                "Only '$ALLOWED_BOARD_PATH' corporate notice board path is permitted, got '${uri.rawPath}'",
            )
        }
        val gubunValues = uri.rawQuery.orEmpty()
            .split('&')
            .filter { it.isNotEmpty() }
            .mapNotNull { pair ->
                val parts = pair.split('=', limit = 2)
                val key = decodePercentStrict(parts[0], "query_key")
                if (key.equals("gubun", ignoreCase = true)) {
                    decodePercentStrict(parts.getOrNull(1) ?: "", "query_value")
                } else {
                    null
                }
            }
        if (gubunValues.isEmpty()) {
            throw DarkPackError("ERR_SCOURT_MISSING_GUBUN", "Missing corporate board gubun parameter in $uri")
        }
        if (gubunValues.size > 1) {
            throw DarkPackError("ERR_SCOURT_DUPLICATE_GUBUN", "Duplicate gubun query parameters rejected fail-closed: $uri")
        }
        val parsedGubun = gubunValues.single().toIntOrNull()
            ?: throw DarkPackError("ERR_SCOURT_NON_CORPORATE_BOARD_FORBIDDEN", "Non-integer gubun parameter in $uri")
        assertCorporateGubun(parsedGubun)
    }

    fun assertCorporateGubun(gubun: Int) {
        if (gubun !in ALLOWED_CORPORATE_GUBUN) {
            throw DarkPackError(
                "ERR_SCOURT_NON_CORPORATE_BOARD_FORBIDDEN",
                "Seoul Bankruptcy Court gubun=$gubun is forbidden; only corporate boards $ALLOWED_CORPORATE_GUBUN are allowed",
            )
        }
    }

    fun parseCorporateNoticeBoardHtml(
        html: String,
        gubun: Int,
        asOfDate: LocalDate,
    ): ScourtParseResult {
        assertCorporateGubun(gubun)
        val normHtml = DarkCanonicalJson.normalizeNfc(html)
        val lowerHtml = normHtml.lowercase()
        if (FORBIDDEN_URL_OR_HTML_TOKENS.any { lowerHtml.contains(it) }) {
            throw DarkPackError(
                "ERR_SCOURT_CAPTCHA_OR_INDIVIDUAL_LOOKUP_FORBIDDEN",
                "Detected CAPTCHA or individual case-search markup; refusing parse fail-closed",
            )
        }

        val admitted = mutableListOf<ScourtCorporateNotice>()
        var excludedFuture = 0

        for (rowMatch in ROW_RX.findAll(normHtml)) {
            val cells = CELL_RX.findAll(rowMatch.groupValues[1])
                .map { cleanHtmlText(it.groupValues[1]) }
                .toList()
            if (cells.size < 4) continue
            // Expected public corporate notice table shape: [caseNumber, debtorCorpName, noticeKind, noticeDate]
            // or with leading row number: [seqNo, caseNumber, debtorCorpName, noticeKind, noticeDate]
            val offset = if (cells.size >= 5 && Regex("""^\d+$""").matches(cells[0])) 1 else 0
            if (cells.size < offset + 4) continue

            val caseNumber = cells[offset]
            val debtorCorpName = cells[offset + 1]
            val noticeKind = cells[offset + 2]
            val dateRaw = cells[offset + 3]
            val noticeDate = parseNoticeDate(dateRaw) ?: continue

            if (noticeDate.isAfter(asOfDate)) {
                excludedFuture++
                continue
            }
            admitted.add(
                ScourtCorporateNotice(
                    boardGubun = gubun,
                    caseNumber = caseNumber,
                    debtorCorpName = debtorCorpName,
                    noticeKind = noticeKind,
                    noticeDate = noticeDate,
                ),
            )
        }
        return ScourtParseResult(admitted, excludedFuture)
    }

    fun normalizeKoreanCorpName(name: String): String {
        return DarkCanonicalJson.normalizeNfc(name)
            .replace("(주)", "")
            .replace("㈜", "")
            .replace("주식회사", "")
            .replace("(유)", "")
            .replace("유한회사", "")
            .replace(Regex("""\s+"""), "")
            .lowercase()
    }

    private fun cleanHtmlText(raw: String): String =
        TAG_RX.replace(raw, " ")
            .replace("&nbsp;", " ")
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace(Regex("""\s+"""), " ")
            .trim()

    private fun parseNoticeDate(raw: String): LocalDate? {
        val cleaned = raw.trim()
        return try {
            when {
                Regex("""^\d{4}-\d{2}-\d{2}$""").matches(cleaned) -> LocalDate.parse(cleaned)
                Regex("""^\d{4}\.\d{2}\.\d{2}$""").matches(cleaned) -> LocalDate.parse(cleaned, DOT_DATE)
                Regex("""^\d{4}/\d{2}/\d{2}$""").matches(cleaned) -> LocalDate.parse(cleaned, SLASH_DATE)
                else -> null
            }
        } catch (e: Exception) {
            throw DarkPackError("ERR_SCOURT_INVALID_NOTICE_DATE", "Invalid court notice date '$raw': ${e.message}")
        }
    }
}
