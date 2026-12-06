package kr.ai.os.cpa

import kr.ai.os.core.EntityId
import org.testng.annotations.Test
import kotlin.test.assertEquals

class CpaVerifierStubTest {
    @Test
    fun `wave1 stub resolves core layer0 dependency`() {
        val sampleEntity = EntityId("ENT_F6_STUB")
        assertEquals(":cpa-verifier", CpaVerifierModule.MODULE_ID)
        assertEquals("ENT_F6_STUB", sampleEntity.value)
    }
}
