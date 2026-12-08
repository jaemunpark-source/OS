package kr.ai.os.ingest

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.ScaledDecimal

data class CsvSanitizedCell(
    val sanitized: String,
    val wasNeutralized: Boolean,
    val triggerKind: String?,
)

/**
 * Exact integer Korean monetary & scaled-ratio parser.
 * Zero floating-point types (`Float`/`Double`/`BigDecimal`) anywhere (`auditNoFloatMoney`).
 */
object KoreanAmountParser {
    private val NEGATIVE_PREFIX_CHARS = setOf('△', '▲', '▽', '▼', '-', '\u2212', '\uFF0D')
    private val STRIPPABLE_WS = setOf(' ', '\t', '\u00A0', '\u3000', '\uFEFF')
    private val GROUPED_ASCII_INT_RX = Regex("""^\d{1,3}(?:,\d{3})+$""")

    private fun isAsciiDigit(ch: Char): Boolean = ch in '0'..'9'

    private fun stripLeadingCurrency(s: String): String {
        var cur = s.trim { it in STRIPPABLE_WS }
        while (true) {
            val next = when {
                cur.startsWith("KRW", ignoreCase = true) -> cur.substring(3)
                cur.startsWith("₩") || cur.startsWith("\uFFE6") -> cur.substring(1)
                else -> break
            }.trim { it in STRIPPABLE_WS }
            cur = next
        }
        return cur
    }

    private fun stripTrailingCurrency(s: String): String {
        var cur = s.trim { it in STRIPPABLE_WS }
        while (true) {
            val next = when {
                cur.endsWith("KRW", ignoreCase = true) -> cur.substring(0, cur.length - 3)
                cur.endsWith("원") || cur.endsWith("₩") || cur.endsWith("\uFFE6") -> cur.substring(0, cur.length - 1)
                else -> break
            }.trim { it in STRIPPABLE_WS }
            cur = next
        }
        return cur
    }

    /**
     * Parses Korean accounting currency strings into exact integer minor units (`Long`).
     * Supports `△1,234,000`, `▲500,000`, `(1,234,000)`, `-1,234,000`, `₩1,234,000원`, and `+500,000`.
     * Strips `KRW`/`원`/`₩` strictly at leading/trailing positions, validates `\d{1,3}(,\d{3})+` grouping
     * whenever commas appear, enforces strict ASCII digits (`0..9`), and rejects non-zero decimals
     * (`ERR_FLOAT_FORBIDDEN`), trailing dots, and ambiguous double signs.
     */
    fun parseKoreanAmountMinor(raw: String): Long {
        val norm = CanonicalJson.normalizeNfc(raw).trim { it in STRIPPABLE_WS || it == '\r' || it == '\n' }
        if (norm.isEmpty()) {
            throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Blank Korean amount string")
        }

        var working = stripTrailingCurrency(stripLeadingCurrency(norm))

        var negative = false
        var signMarkers = 0

        if (working.startsWith("(") && working.endsWith(")")) {
            negative = true
            signMarkers++
            working = working.substring(1, working.length - 1).trim { it in STRIPPABLE_WS }
        }

        if (working.isNotEmpty() && working[0] in NEGATIVE_PREFIX_CHARS) {
            negative = true
            signMarkers++
            working = working.substring(1).trim { it in STRIPPABLE_WS }
        } else if (working.startsWith("+")) {
            signMarkers++
            working = working.substring(1).trim { it in STRIPPABLE_WS }
        }

        if (signMarkers > 1) {
            throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Ambiguous multiple sign markers in amount: '$raw'")
        }
        working = stripTrailingCurrency(stripLeadingCurrency(working))
        if (working.isEmpty()) {
            throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "No digits in Korean amount: '$raw'")
        }
        if (working[0] in NEGATIVE_PREFIX_CHARS || working[0] == '+' || working.startsWith("(") || working.endsWith(")")) {
            throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Nested/double sign marker forbidden in amount: '$raw'")
        }

        val intPartRaw: String
        var fracPart: String? = null
        if (working.contains('.')) {
            val parts = working.split('.')
            if (parts.size != 2 || parts[0].isEmpty() || parts[1].isEmpty() || !parts[1].all(::isAsciiDigit)) {
                throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Malformed decimal Korean amount: '$raw'")
            }
            intPartRaw = parts[0]
            fracPart = parts[1]
        } else {
            intPartRaw = working
        }

        val digitsOnly = if (intPartRaw.contains(',')) {
            if (!GROUPED_ASCII_INT_RX.matches(intPartRaw)) {
                throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Malformed comma grouping in Korean amount: '$raw'")
            }
            intPartRaw.replace(",", "")
        } else {
            if (intPartRaw.isEmpty() || !intPartRaw.all(::isAsciiDigit)) {
                throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Non-ASCII-digit characters in Korean amount: '$raw'")
            }
            intPartRaw
        }

        if (fracPart != null && fracPart.any { it != '0' }) {
            throw Layer0Error(
                "ERR_FLOAT_FORBIDDEN",
                "Fractional KRW minor amount forbidden for integer ledger: '$raw'",
            )
        }

        var magnitude = 0L
        for (ch in digitsOnly) {
            val digit = (ch - '0').toLong()
            magnitude = try {
                Math.addExact(Math.multiplyExact(magnitude, 10L), digit)
            } catch (ex: ArithmeticException) {
                throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Int64 overflow parsing Korean amount: '$raw'")
            }
        }
        return if (negative) {
            try {
                Math.negateExact(magnitude)
            } catch (ex: ArithmeticException) {
                throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Int64 negation overflow parsing Korean amount: '$raw'")
            }
        } else {
            magnitude
        }
    }

    /**
     * Parses an exact decimal rate or percentage (e.g., `"12.40%"`, `"△3.3%"`, `"0.15"`) into
     * an exact integer [ScaledDecimal] with ZERO floating-point arithmetic and strict ASCII digits.
     */
    fun parseExactScaledDecimal(raw: String, targetScale: Short = 2): ScaledDecimal {
        require(targetScale in 0..18) { "targetScale must be 0..18" }
        var working = CanonicalJson.normalizeNfc(raw).trim { it in STRIPPABLE_WS || it == '\r' || it == '\n' }
        if (working.endsWith("%")) {
            working = working.substring(0, working.length - 1).trim { it in STRIPPABLE_WS }
        }
        if (working.isEmpty()) {
            throw Layer0Error("ERR_INVALID_SCALED_DECIMAL", "Blank scaled decimal string")
        }
        var negative = false
        if (working[0] in NEGATIVE_PREFIX_CHARS) {
            negative = true
            working = working.substring(1).trim { it in STRIPPABLE_WS }
        } else if (working.startsWith("+")) {
            working = working.substring(1).trim { it in STRIPPABLE_WS }
        }
        val parts = working.split('.')
        if (parts.size > 2 || parts[0].isEmpty()) {
            throw Layer0Error("ERR_INVALID_SCALED_DECIMAL", "Invalid scaled decimal '$raw'")
        }
        val intDigits = if (parts[0].contains(',')) {
            if (!GROUPED_ASCII_INT_RX.matches(parts[0])) {
                throw Layer0Error("ERR_INVALID_SCALED_DECIMAL", "Malformed comma grouping in scaled decimal '$raw'")
            }
            parts[0].replace(",", "")
        } else {
            if (!parts[0].all(::isAsciiDigit)) {
                throw Layer0Error("ERR_INVALID_SCALED_DECIMAL", "Invalid scaled decimal '$raw'")
            }
            parts[0]
        }
        if (parts.size == 2 && parts[1].isEmpty()) {
            throw Layer0Error("ERR_INVALID_SCALED_DECIMAL", "Trailing decimal point forbidden in '$raw'")
        }
        val fracRaw = if (parts.size == 2) parts[1] else ""
        if (!fracRaw.all(::isAsciiDigit)) {
            throw Layer0Error("ERR_INVALID_SCALED_DECIMAL", "Non-ASCII fractional digits in '$raw'")
        }
        if (fracRaw.length > targetScale.toInt()) {
            val extra = fracRaw.substring(targetScale.toInt())
            if (extra.any { it != '0' }) {
                throw Layer0Error(
                    "ERR_INVALID_SCALED_DECIMAL",
                    "Precision loss for '$raw' at scale=$targetScale",
                )
            }
        }
        val paddedFrac = fracRaw.take(targetScale.toInt()).padEnd(targetScale.toInt(), '0')
        val combinedDigits = intDigits + paddedFrac
        var value = 0L
        for (ch in combinedDigits) {
            value = try {
                Math.addExact(Math.multiplyExact(value, 10L), (ch - '0').toLong())
            } catch (ex: ArithmeticException) {
                throw Layer0Error("ERR_INVALID_SCALED_DECIMAL", "Int64 overflow for '$raw'")
            }
        }
        val signed = if (negative) Math.negateExact(value) else value
        return ScaledDecimal(v = signed, scale = targetScale)
    }
}

/**
 * Deterministic OWASP CSV / Spreadsheet Formula Injection sanitizer and strict RFC-4180 utilities.
 * Neutralizes `=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, leading-quote / BOM / whitespace escape variants,
 * and multi-line formula smuggling even behind a leading apostrophe.
 */
object CsvSecuritySanitizer {
    private val FORMULA_TRIGGERS = setOf('=', '+', '-', '@')
    private val EMBEDDED_DELIMITERS = setOf('\t', '\r', '\n', '\u2028', '\u2029')
    private val INVISIBLE_UNICODE_CHARS = setOf('\uFEFF', '\u200B', '\u200C', '\u200D', '\u2060', '\u2028', '\u2029')
    private val SPACE_OR_INVISIBLE_PREFIX_CHARS = setOf(' ', '\u00A0', '\u3000') + INVISIBLE_UNICODE_CHARS

    private fun isC0Control(ch: Char): Boolean = ch < ' '

    /**
     * Inspects [raw] for direct, C0-control/invisible-Unicode obfuscated, or embedded-delimiter
     * (`\r`, `\n`, `\t`, `\u2028`, `\u2029`) spreadsheet formula injection triggers.
     */
    fun detectFormulaTrigger(raw: String): String? {
        if (raw.isEmpty()) return null
        val norm = CanonicalJson.normalizeNfc(raw)

        // Embedded-delimiter smuggling MUST be checked even when the cell starts with an apostrophe.
        for (idx in 0 until norm.length - 1) {
            if (norm[idx] in EMBEDDED_DELIMITERS) {
                var j = idx + 1
                while (j < norm.length &&
                    (norm[j] == '"' || norm[j] in SPACE_OR_INVISIBLE_PREFIX_CHARS || (isC0Control(norm[j]) && norm[j] != '\t'))
                ) {
                    j++
                }
                if (j < norm.length && (norm[j] in FORMULA_TRIGGERS || norm[j] == '\t')) {
                    return "MULTILINE_FORMULA_SMUGGLING"
                }
            }
        }
        if (norm.startsWith("'")) {
            if (norm.any { isC0Control(it) || it == '\u2028' || it == '\u2029' }) return "CONTROL_IN_QUOTED_CELL"
            return null
        }

        val first = norm[0]
        if (first in FORMULA_TRIGGERS) return "DIRECT_PREFIX_$first"
        if (isC0Control(first)) return "CONTROL_PREFIX_0x${first.code.toString(16)}"

        var i = 0
        var sawQuoteOrSpace = false
        while (i < norm.length && (norm[i] == '"' || isC0Control(norm[i]) || norm[i] in SPACE_OR_INVISIBLE_PREFIX_CHARS)) {
            sawQuoteOrSpace = true
            i++
        }
        if (sawQuoteOrSpace && i < norm.length) {
            val next = norm[i]
            if (next in FORMULA_TRIGGERS) return "ESCAPED_LEADING_TRIGGER_$next"
            if (isC0Control(next) || next == '\u2028' || next == '\u2029') {
                return "ESCAPED_LEADING_CONTROL_0x${next.code.toString(16)}"
            }
        }
        return null
    }

    /**
     * Neutralizes formula injection in an untrusted text cell by flattening delimiter controls
     * (`\r`, `\n`, `\t`, `\u2028`, `\u2029`), stripping remaining C0 control chars and leading
     * invisible Unicode characters, and prefixing a literal apostrophe (`'`) when not already prefixed.
     * Idempotent: already-clean cells starting with `'` without controls pass through unchanged.
     */
    fun neutralizeCell(raw: String, maxChars: Int = ArchiveSecurityLimits.DEFAULT.maxCellChars): CsvSanitizedCell {
        val norm = CanonicalJson.normalizeNfc(raw)
        if (norm.length > maxChars) {
            throw Layer0Error("ERR_CSV_CELL_TOO_LARGE", "CSV cell length=${norm.length} exceeds cap=$maxChars")
        }
        val trigger = detectFormulaTrigger(norm) ?: return CsvSanitizedCell(
            sanitized = norm,
            wasNeutralized = false,
            triggerKind = null,
        )
        val sb = StringBuilder(norm.length)
        var idx = 0
        while (idx < norm.length) {
            val ch = norm[idx]
            if (ch == '\r' && idx + 1 < norm.length && norm[idx + 1] == '\n') {
                sb.append(' ')
                idx += 2
            } else if (ch in EMBEDDED_DELIMITERS) {
                sb.append(' ')
                idx++
            } else if (isC0Control(ch)) {
                idx++
            } else {
                sb.append(ch)
                idx++
            }
        }
        val flattened = sb.toString().trimStart { it in INVISIBLE_UNICODE_CHARS }
        val result = if (flattened.startsWith("'")) flattened else "'$flattened"
        return CsvSanitizedCell(
            sanitized = result,
            wasNeutralized = true,
            triggerKind = trigger,
        )
    }

    /**
     * Neutralizes and RFC-4180 quotes a cell for safe CSV export so Excel / Hancom Cell /
     * LibreOffice never execute injected formulas.
     */
    fun formatSafeCsvCell(raw: String): String {
        val safe = neutralizeCell(raw).sanitized
        val needsQuoting = safe.any { it == ',' || it == '"' || it == '\n' || it == '\r' || it == '\u2028' || it == '\u2029' }
        return if (needsQuoting) {
            "\"${safe.replace("\"", "\"\"")}\""
        } else {
            safe
        }
    }

    /**
     * Strict RFC-4180 CSV parser supporting quoted commas, doubled quotes (`""`), UTF-8 BOM stripping,
     * and embedded newlines inside quotes, with eager per-character cell length enforcement.
     */
    fun parseCsvRecordsStrict(
        text: String,
        limits: ArchiveSecurityLimits = ArchiveSecurityLimits.DEFAULT,
    ): List<List<String>> {
        val norm = CanonicalJson.normalizeNfc(text).removePrefix("\uFEFF")
        val rows = mutableListOf<List<String>>()
        val currentRow = mutableListOf<String>()
        val cell = StringBuilder()
        var inQuotes = false
        var i = 0
        val n = norm.length

        fun appendChar(ch: Char) {
            if (cell.length >= limits.maxCellChars) {
                throw Layer0Error("ERR_CSV_CELL_TOO_LARGE", "CSV cell exceeded maxCellChars=${limits.maxCellChars}")
            }
            cell.append(ch)
        }

        fun pushCell() {
            currentRow.add(cell.toString())
            if (currentRow.size > limits.maxCsvColumns) {
                throw Layer0Error("ERR_CSV_COLUMN_LIMIT_EXCEEDED", "CSV row exceeded maxCsvColumns=${limits.maxCsvColumns}")
            }
            cell.clear()
        }

        fun pushRow() {
            if (currentRow.size > 1 || (currentRow.size == 1 && currentRow[0].isNotBlank())) {
                rows.add(currentRow.toList())
                if (rows.size > limits.maxCsvRows) {
                    throw Layer0Error("ERR_CSV_ROW_LIMIT_EXCEEDED", "CSV exceeded maxCsvRows=${limits.maxCsvRows}")
                }
            }
            currentRow.clear()
        }

        while (i < n) {
            val c = norm[i]
            if (inQuotes) {
                if (c == '"') {
                    if (i + 1 < n && norm[i + 1] == '"') {
                        appendChar('"')
                        i += 2
                    } else {
                        inQuotes = false
                        i++
                    }
                } else {
                    appendChar(c)
                    i++
                }
            } else {
                when (c) {
                    '"' -> {
                        if (cell.isEmpty()) {
                            inQuotes = true
                        } else {
                            appendChar(c)
                        }
                        i++
                    }
                    ',' -> {
                        pushCell()
                        i++
                    }
                    '\r' -> {
                        pushCell()
                        pushRow()
                        i += if (i + 1 < n && norm[i + 1] == '\n') 2 else 1
                    }
                    '\n' -> {
                        pushCell()
                        pushRow()
                        i++
                    }
                    else -> {
                        appendChar(c)
                        i++
                    }
                }
            }
        }
        if (inQuotes) {
            throw Layer0Error("ERR_CSV_UNCLOSED_QUOTE", "Malformed CSV: unclosed quoted field at EOF")
        }
        if (cell.isNotEmpty() || currentRow.isNotEmpty()) {
            pushCell()
            pushRow()
        }
        return rows
    }
}
