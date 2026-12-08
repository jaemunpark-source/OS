package kr.ai.os.dark.distressradar

import kr.ai.os.dark.wall.DarkEntityId
import kr.ai.os.dark.wall.DarkModelInvocationPort
import kr.ai.os.dark.wall.DarkPackError
import kr.ai.os.dark.wall.DarkPgConfig
import kr.ai.os.dark.wall.DarkWallDatabase
import kr.ai.os.dark.wall.DarkWallPgTestSandbox
import org.testng.annotations.Test
import kotlin.test.assertEquals
import kotlin.test.fail
import java.time.LocalDate
import java.util.concurrent.atomic.AtomicInteger

class DistressRadarDisabledRefusalTest {
    @Test
    fun testDefaultDisabledVerifiedRefusesRuntimeWithZeroDbRowsZeroModelCallsAndZeroNtsCalls() {
        val cfg = DarkPgConfig()
        DarkWallPgTestSandbox.ensureDatabaseAndDarkWall(cfg, resetSchemas = true)

        val modelCalls = AtomicInteger(0)
        val countingModelPort = object : DarkModelInvocationPort {
            override fun invokeModel(leafId: String, promptPayload: String): String {
                modelCalls.incrementAndGet()
                return "unexpected"
            }
        }
        val ntsStub = OfflineStubNtsStatusClient()

        // Default constructor uses DISABLED_VERIFIED policy
        val defaultEngine = DistressRadarEngine(
            ntsStatusClient = ntsStub,
            modelPort = countingModelPort,
        )
        val entityId = DarkEntityId("ENT_SYNTH_MFG_01")
        val target = CounterpartyRadarTarget(
            entityId = entityId,
            partyId = "PARTY_SYNTH_SUPP_01",
            canonicalName = "주식회사 합성정밀부품",
            bizRegNo = "1234567890",
            dartCorpCode = "00999001",
        )

        DarkWallDatabase.createPool(cfg, cfg.darkEphemeralWriterRole, cfg.darkEphemeralWriterPassword, "dr-disabled", maxPoolSize = 2).use { wrPool ->
            val (beforePl, beforeDr) = DarkWallDatabase.countEphemeralRows(wrPool)
            assertEquals(beforePl, 0L)
            assertEquals(beforeDr, 0L)

            try {
                defaultEngine.evaluateAndPersistAlerts(
                    ephemeralWriterPool = wrPool,
                    enclaveEntityId = entityId,
                    targets = listOf(target),
                    lawStamp = DistressRadarEngine.defaultCreditInfoLawStamp(LocalDate.of(2026, 12, 7)),
                )
                fail("Expected ERR_DARK_LEAF_DISABLED_VERIFIED when default DISABLED_VERIFIED")
            } catch (e: DarkPackError) {
                assertEquals(e.code, "ERR_DARK_LEAF_DISABLED_VERIFIED")
            }

            val (afterPl, afterDr) = DarkWallDatabase.countEphemeralRows(wrPool)
            assertEquals(afterPl, 0L, "0 DB rows MUST be written while DISABLED_VERIFIED")
            assertEquals(afterDr, 0L, "0 DB rows MUST be written while DISABLED_VERIFIED")
            assertEquals(modelCalls.get(), 0, "0 model calls MUST be invoked while DISABLED_VERIFIED")
            assertEquals(ntsStub.auditLogSnapshot().size, 0, "0 NTS API calls MUST be invoked while DISABLED_VERIFIED")
        }
    }
}
