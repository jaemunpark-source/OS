package kr.ai.os.memory

import kr.ai.os.core.OriginTaint
import org.testng.annotations.Test
import kotlin.test.assertEquals

class MemoryEngineStubTest {
    @Test
    fun `wave1 stub resolves core layer0 dependency`() {
        assertEquals(":memory-engine", MemoryEngineModule.MODULE_ID)
        assertEquals("EXTERNAL_UNTRUSTED", OriginTaint.EXTERNAL_UNTRUSTED.name)
    }
}
