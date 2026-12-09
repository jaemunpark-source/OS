package kr.ai.os.ingest

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Layer0Error
import org.testng.annotations.Test
import java.nio.charset.Charset
import kotlin.random.Random
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class KrDocsMoneyAndFormulaPropertyTest {
    private val cp949: Charset = Charset.forName("x-windows-949")

    private fun formatWithCommas(absValue: Long): String {
        val raw = absValue.toString()
        val sb = StringBuilder(raw.length + raw.length / 3)
        for (i in raw.indices) {
            if (i > 0 && (raw.length - i) % 3 == 0) sb.append(',')
            sb.append(raw[i])
        }
        return sb.toString()
    }

    private fun toFullWidthDigits(input: String): String = buildString(input.length) {
        for (ch in input) {
            append(if (ch in '0'..'9') (ch.code - '0'.code + 0xFF10).toChar() else ch)
        }
    }

    @Test
    fun test01_seededKoreanAmountParserRoundTripAcrossSignCurrencyAndInt64Bounds() {
        val rng = Random(20261210L)
        val currencyPrefixes = listOf("", "₩", "₩ ", "KRW ", "￦")
        val currencySuffixes = listOf("", "원", " 원", " KRW")
        val negStyles = listOf("MINUS", "FULLWIDTH_MINUS", "TRIANGLE", "FILLED_TRIANGLE", "PARENS")

        assertEquals(Long.MAX_VALUE, KoreanAmountParser.parseKoreanAmountMinor(Long.MAX_VALUE.toString()))
        assertEquals(-Long.MAX_VALUE, KoreanAmountParser.parseKoreanAmountMinor("△${formatWithCommas(Long.MAX_VALUE)}"))

        for (i in 0 until 500) {
            val magnitude = when (i % 5) {
                0 -> 0L
                1 -> rng.nextLong(1L, 1_000L)
                2 -> rng.nextLong(1_000L, 10_000_000L)
                3 -> rng.nextLong(10_000_000L, 50_000_000_000L)
                else -> rng.nextLong(1L, 1_000_000_000_000L)
            }
            val isNegative = magnitude > 0L && rng.nextBoolean()
            val digits = if (rng.nextBoolean()) formatWithCommas(magnitude) else magnitude.toString()
            val prefix = currencyPrefixes[rng.nextInt(currencyPrefixes.size)]
            val suffix = if (prefix.isEmpty()) currencySuffixes[rng.nextInt(currencySuffixes.size)] else ""

            val rendered = if (!isNegative) {
                "$prefix$digits$suffix"
            } else {
                when (negStyles[rng.nextInt(negStyles.size)]) {
                    "MINUS" -> "-$prefix$digits$suffix"
                    "FULLWIDTH_MINUS" -> "－$prefix$digits$suffix"
                    "TRIANGLE" -> "△$prefix$digits$suffix"
                    "FILLED_TRIANGLE" -> "▲$prefix$digits$suffix"
                    else -> "($prefix$digits$suffix)"
                }
            }
            val expected = if (isNegative) -magnitude else magnitude
            val actual = KoreanAmountParser.parseKoreanAmountMinor(rendered)
            assertEquals(expected, actual, "Seeded case #$i failed for raw='$rendered'")
        }
    }

    @Test
    fun test02_seededKoreanAmountParserRejectsFractionalFloatsOverflowAndDoubleSigns() {
        val rng = Random(20261211L)
        for (i in 0 until 200) {
            val whole = rng.nextLong(1L, 10_000_000L)
            val frac = rng.nextInt(1, 99)
            val negPrefix = if (rng.nextBoolean()) "△" else ""
            val rawFloat = "$negPrefix${formatWithCommas(whole)}.$frac"
            val err = assertFailsWith<Layer0Error>("Fractional money '$rawFloat' must fail closed") {
                KoreanAmountParser.parseKoreanAmountMinor(rawFloat)
            }
            assertEquals("ERR_FLOAT_FORBIDDEN", err.code, "Fractional money '$rawFloat' must emit ERR_FLOAT_FORBIDDEN")
        }
        for (overflowRaw in listOf("9223372036854775808", "-9223372036854775809", "99999999999999999999")) {
            val err = assertFailsWith<Layer0Error>("Int64 overflow/underflow amount '$overflowRaw' must fail closed") {
                KoreanAmountParser.parseKoreanAmountMinor(overflowRaw)
            }
            assertEquals("ERR_INVALID_KOREAN_AMOUNT", err.code)
        }
        val minLongErr = assertFailsWith<Layer0Error>("Long.MIN_VALUE exceeds parser's symmetric [-Long.MAX_VALUE, Long.MAX_VALUE] range") {
            KoreanAmountParser.parseKoreanAmountMinor(Long.MIN_VALUE.toString())
        }
        assertEquals("ERR_INVALID_KOREAN_AMOUNT", minLongErr.code)
        for (bad in listOf("(-100)", "△-150,000", "--500", "▲(20,000)", toFullWidthDigits("1,234"))) {
            assertFailsWith<Layer0Error>("Malformed/double-sign/non-ASCII amount '$bad' must fail closed") {
                KoreanAmountParser.parseKoreanAmountMinor(bad)
            }
        }
    }

    @Test
    fun test03_seededCsvFormulaNeutralizerEliminatesAllTriggersIdempotently() {
        val rng = Random(20261212L)
        val formulaTriggers = listOf("=", "+", "-", "@")
        val leadingNoise = listOf("", " ", "  ", "\u00A0", "\u200B", "\n", "\r", "\t", " \r", " \t")
        val bodies = listOf(
            "HYPERLINK(\"http://evil.invalid\",\"click\")",
            "SUM(A1:A99)",
            "cmd|' /C calc'!A0",
            "매입세금계산서_정산",
            "1+1",
            "IMPORTXML(\"http://169.254.169.254\",\"/\")",
        )

        for (i in 0 until 500) {
            val hostile = if (i % 6 == 0) {
                val ctrl = if (rng.nextBoolean()) "\t" else "\r"
                "$ctrl${bodies[rng.nextInt(bodies.size)]}"
            } else {
                val noise = leadingNoise[rng.nextInt(leadingNoise.size)]
                val trig = formulaTriggers[rng.nextInt(formulaTriggers.size)]
                val body = bodies[rng.nextInt(bodies.size)]
                "$noise$trig$body"
            }

            val res = CsvSecuritySanitizer.neutralizeCell(hostile)
            assertTrue(res.wasNeutralized, "Hostile cell #$i '$hostile' must be neutralized")
            assertNull(
                CsvSecuritySanitizer.detectFormulaTrigger(res.sanitized),
                "Neutralized cell #$i '${res.sanitized}' must retain zero active formula trigger",
            )
            val second = CsvSecuritySanitizer.neutralizeCell(res.sanitized)
            assertFalse(second.wasNeutralized, "Neutralization must be idempotent on #$i")
            assertEquals(res.sanitized, second.sanitized)
        }
    }

    @Test
    fun test04_seededCp949ByteTruncationIsPrefixMaximalAndMojibakeFree() {
        val rng = Random(20261213L)
        val alphabet = listOf(
            "가", "나", "다", "매", "입", "정", "산", "원", "자", "재", "세", "금",
            "A", "B", "1", "2", "-", "_", " ", "(주)", "한빛",
        )

        for (i in 0 until 500) {
            val tokenCount = rng.nextInt(1, 25)
            val raw = buildString {
                repeat(tokenCount) { append(alphabet[rng.nextInt(alphabet.size)]) }
            }
            val normRaw = CanonicalJson.normalizeNfc(raw)
            val maxBytes = 10 + rng.nextInt(16)
            val truncated = Cp949ApParser.truncateCp949BytesSafe(raw, maxBytes)
            val encoded = truncated.toByteArray(cp949)
            val rawEncodedSize = normRaw.toByteArray(cp949).size

            assertTrue(encoded.size <= maxBytes, "Case #$i exceeded maxBytes=$maxBytes: actual=${encoded.size}")
            assertTrue(normRaw.startsWith(truncated), "Case #$i truncated '$truncated' is not a prefix of '$normRaw'")
            if (rawEncodedSize <= maxBytes) {
                assertEquals(normRaw, truncated, "Case #$i within budget must not be truncated")
            } else {
                assertTrue(truncated.isNotEmpty(), "Case #$i with maxBytes=$maxBytes must retain non-empty prefix")
                val nextChar = normRaw[truncated.length]
                val nextSize = (truncated + nextChar).toByteArray(cp949).size
                assertTrue(nextSize > maxBytes, "Case #$i truncation was not maximal: adding '$nextChar' takes $nextSize <= $maxBytes")
            }
            assertFalse(truncated.contains('\uFFFD'), "Case #$i produced Unicode replacement char")
            assertEquals(truncated, String(encoded, cp949), "Case #$i must round-trip cleanly through CP949")
        }
    }
}
