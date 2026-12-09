package kr.ai.os.ingest

import kr.ai.os.core.Layer0Error
import org.testng.annotations.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class Acc004KrDocsAcceptanceLockedTest {
    @Test
    fun test01_acc004KrDocsParsesTriangleAndMixedSignsForbidsFloatsAndNeutralizesCsvFormulas() {
        assertEquals(-150_000L, KoreanAmountParser.parseKoreanAmountMinor("△150,000"))
        assertEquals(-150_000L, KoreanAmountParser.parseKoreanAmountMinor("▲150,000"))
        assertEquals(-150_000L, KoreanAmountParser.parseKoreanAmountMinor("(150,000)"))
        assertEquals(-150_000L, KoreanAmountParser.parseKoreanAmountMinor("－₩150,000"))
        assertEquals(1_250_000L, KoreanAmountParser.parseKoreanAmountMinor("₩ 1,250,000원"))

        val floatErr = assertFailsWith<Layer0Error> {
            KoreanAmountParser.parseKoreanAmountMinor("△150,000.50")
        }
        assertEquals("ERR_FLOAT_FORBIDDEN", floatErr.code)

        val doubleSignErr = assertFailsWith<Layer0Error> {
            KoreanAmountParser.parseKoreanAmountMinor("△-150,000")
        }
        assertEquals("ERR_INVALID_KOREAN_AMOUNT", doubleSignErr.code)

        val formulaRes = CsvSecuritySanitizer.neutralizeCell("=HYPERLINK(\"http://attacker.invalid\",\"pay\")")
        assertTrue(formulaRes.wasNeutralized)
        assertNull(CsvSecuritySanitizer.detectFormulaTrigger(formulaRes.sanitized))
    }
}
