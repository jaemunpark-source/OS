package kr.ai.os.accounting

import kr.ai.os.core.MinorAmount
import org.testng.annotations.Test
import kotlin.test.assertEquals

class Layer1AccountingStubTest {
    @Test
    fun `wave1 stub resolves core layer0 dependency`() {
        val zeroKrw = MinorAmount(0L, "KRW", 0)
        assertEquals(":layer1-accounting", Layer1AccountingModule.MODULE_ID)
        assertEquals(0L, zeroKrw.amountMinor)
    }
}
