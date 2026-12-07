package kr.ai.os.approval

import kr.ai.os.core.EntityId
import org.testng.annotations.Test
import kotlin.test.assertEquals

class ApprovalDeskStubTest {
    @Test
    fun `wave2 stub resolves core layer0 dependency`() {
        val sampleEntity = EntityId("ENT_APPROVAL_STUB")
        assertEquals(":approval-desk", ApprovalDeskModule.MODULE_ID)
        assertEquals("ENT_APPROVAL_STUB", sampleEntity.value)
    }
}
