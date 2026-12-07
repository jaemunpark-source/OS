package kr.ai.os.gateway

import kr.ai.os.core.OriginTaint
import org.testng.annotations.Test
import kotlin.test.assertEquals

class ModelGatewayHarnessStubTest {
    @Test
    fun `wave2 stub resolves core layer0 dependency`() {
        assertEquals(":model-gateway-harness", ModelGatewayHarnessModule.MODULE_ID)
        assertEquals("EXTERNAL_UNTRUSTED", OriginTaint.EXTERNAL_UNTRUSTED.name)
    }
}
