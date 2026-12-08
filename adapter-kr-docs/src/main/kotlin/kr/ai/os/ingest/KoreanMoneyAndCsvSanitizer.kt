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

    private fun isAsciiDigit(ch: Char): Boolean = ch in '0'..'9'

    /**
     * Parses Korean accounting currency strings into exact integer minor units (`Long`).
     * Supports `△1,234,000`, `▲500,000`, `(1,234,000)`, `-1,234,000`, `₩1,234,000원`, and `+500,000`.
     * Enforces strict ASCII digits (`0..9`) to prevent fullwidth/Unicode digit corruption,
     * rejects non-zero decimals (`ERR_FLOAT_FORBIDDEN`), trailing dots, and ambiguous double signs.
     */
    fun parseKoreanAmountMinor(raw: String): Long {
        val norm = CanonicalJson.normalizeNfc(raw).trim { it in STRIPPABLE_WS || it == '\r' || it == '\n' }
        if (norm.isEmpty()) {
            throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Blank Korean amount string")
        }

        var working = norm
            .replace("KRW", "", ignoreCase = true)
            .replace("원", "")
            .replace("₩", "")
            .replace("\uFFE6", "")
            .trim { it in STRIPPABLE_WS }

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
        if (working.isEmpty()) {
            throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "No digits in Korean amount: '$raw'")
        }
        if (working[0] in NEGATIVE_PREFIX_CHARS || working[0] == '+' || working.startsWith("(") || working.endsWith(")")) {
            throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Nested/double sign marker forbidden in amount: '$raw'")
        }

        working = working
            .replace("₩", "")
            .replace("\uFFE6", "")
            .replace(",", "")
            .replace("_", "")
            .trim { it in STRIPPABLE_WS }

        if (working.contains('.')) {
            val parts = working.split('.')
            if (parts.size != 2 ||
                parts[0].isEmpty() ||
                parts[1].isEmpty() ||
                !parts[0].all(::isAsciiDigit) ||
                !parts[1].all(::isAsciiDigit)
            ) {
                throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Malformed decimal Korean amount: '$raw'")
            }
            if (parts[1].any { it != '0' }) {
                throw Layer0Error(
                    "ERR_FLOAT_FORBIDDEN",
                    "Fractional KRW minor amount forbidden for integer ledger: '$raw'",
                )
            }
            working = parts[0]
        }

        if (working.isEmpty() || !working.all(::isAsciiDigit)) {
            throw Layer0Error("ERR_INVALID_KOREAN_AMOUNT", "Non-ASCII-digit characters in Korean amount: '$raw'")
        }

        var magnitude = 0L
        for (ch in working) {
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
        val norm = CanonicalJson.normalizeNfc(raw)
            .replace("%", "")
            .replace(",", "")
            .trim { it in STRIPPABLE_WS || it == '\r' || it == '\n' }
        if (norm.isEmpty()) {
            throw Layer0Error("ERR_INVALID_SCALED_DECIMAL", "Blank scaled decimal string")
        }
        var working = norm
        var negative = false
        if (working[0] in NEGATIVE_PREFIX_CHARS) {
            negative = true
            working = working.substring(1).trim { it in STRIPPABLE_WS }
        } else if (working.startsWith("+")) {
            working = working.substring(1).trim { it in STRIPPABLE_WS }
        }
        val parts = working.split('.')
        if (parts.size > 2 || parts[0].isEmpty() || !parts[0].all(::isAsciiDigit)) {
            throw Layer0Error("ERR_INVALID_SCALED_DECIMAL", "Invalid scaled decimal '$raw'")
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
        val combinedDigits = parts[0] + paddedFrac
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
    private val CONTROL_TRIGGERS = setOf('\t', '\r', '\n')
    private val SPACE_PREFIX_CHARS = setOf(' ', '\u00A0', '\u3000', '\uFEFF', '\u000B', '\u000C', '\u200B')

    /**
     * Inspects [raw] for direct, obfuscated, or multi-line spreadsheet formula injection triggers.
     */
    fun detectFormulaTrigger(raw: String): String? {
        if (raw.isEmpty()) return null
        val norm = CanonicalJson.normalizeNfc(raw)

        // Multi-line formula smuggling MUST be checked even when the cell starts with an apostrophe.
        for (idx in 0 until norm.length - 1) {
            if (norm[idx] == '\r' || norm[idx] == '\n') {
                var j = idx + 1
                while (j < norm.length && (norm[j] == '"' || norm[j] in SPACE_PREFIX_CHARS)) j++
                if (j < norm.length && (norm[j] in FORMULA_TRIGGERS || norm[j] == '\t')) {
                    return "MULTILINE_FORMULA_SMUGGLING"
                }
            }
        }
        if (norm.startsWith("'")) {
            if (norm.any { it in CONTROL_TRIGGERS }) return "CONTROL_IN_QUOTED_CELL"
            return null
        }

        val first = norm[0]
        if (first in FORMULA_TRIGGERS) return "DIRECT_PREFIX_$first"
        if (first in CONTROL_TRIGGERS) return "CONTROL_PREFIX_0x${first.code.toString(16)}"

        var i = 0
        var sawQuoteOrSpace = false
        while (i < norm.length && (norm[i] == '"' || norm[i] in SPACE_PREFIX_CHARS)) {
            sawQuoteOrSpace = true
            i++
        }
        if (sawQuoteOrSpace && i < norm.length) {
            val next = norm[i]
            if (next in FORMULA_TRIGGERS) return "ESCAPED_LEADING_TRIGGER_$next"
            if (next in CONTROL_TRIGGERS) return "ESCAPED_LEADING_CONTROL_0x${next.code.toString(16)}"
        }
        return null
    }

    /**
     * Neutralizes formula injection in an untrusted text cell by flattening control characters
     * (`\r`, `\n`, `\t`) and prefixing a literal apostrophe (`'`) when not already prefixed.
     * Idempotent: already-clean cells starting with `'` without control chars pass through unchanged.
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
        val flattened = norm
            .replace("\r\n", " ")
            .replace('\r', ' ')
            .replace('\n', ' ')
            .replace('\t', ' ')
            .trimStart('\uFEFF', '\u200B')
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
        val needsQuoting = safe.any { it == ',' || it == '"' || it == '\n' || it == '\r' }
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
