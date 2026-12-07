package kr.ai.os.onboarding

import kr.ai.os.core.MinorAmount
import org.testng.annotations.Test
import kotlin.test.assertEquals

class OnboardingSbsIngestStubTest {
    @Test
    fun `wave2 stub resolves core layer0 dependency`() {
        val zeroKrw = MinorAmount(0L, "KRW", 0)
        assertEquals(":onboarding-sbs-ingest", OnboardingSbsIngestModule.MODULE_ID)
        assertEquals(0L, zeroKrw.amountMinor)
    }
}
