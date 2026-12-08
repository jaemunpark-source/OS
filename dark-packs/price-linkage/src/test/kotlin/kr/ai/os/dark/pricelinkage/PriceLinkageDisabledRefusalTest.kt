package kr.ai.os.dark.pricelinkage

import kr.ai.os.dark.wall.DarkEntityId
import kr.ai.os.dark.wall.DarkModelInvocationPort
import kr.ai.os.dark.wall.DarkPackError
import kr.ai.os.dark.wall.DarkPgConfig
import kr.ai.os.dark.wall.DarkWallDatabase
import kr.ai.os.dark.wall.DarkWallPgTestSandbox
import kr.ai.os.dark.wall.ScaledDecimal
import org.testng.annotations.Test
import kotlin.test.assertEquals
import kotlin.test.fail
import java.time.LocalDate
import java.util.concurrent.atomic.AtomicInteger

class PriceLinkageDisabledRefusalTest {
    @Test
    fun testDefaultDisabledVerifiedRefusesRuntimeWithZeroDbRowsAndZeroModelCalls() {
        val cfg = DarkPgConfig()
        DarkWallPgTestSandbox.ensureDatabaseAndDarkWall(cfg, resetSchemas = true)

        val modelCalls = AtomicInteger(0)
        val countingModelPort = object : DarkModelInvocationPort {
            override fun invokeModel(leafId: String, promptPayload: String): String {
                modelCalls.incrementAndGet()
                return "unexpected"
            }
        }

        // Default constructor uses DISABLED_VERIFIED policy
        val defaultEngine = PriceLinkageEngine(modelPort = countingModelPort)
        val spec = PriceLinkageContractSpec(
            entityId = DarkEntityId("ENT_SYNTH_MFG_01"),
            contractCode = "DISABLED-TEST-CTR",
            counterpartyPartyId = "PARTY_SYNTH_SUPP_01",
            contractSignedOn = LocalDate.of(2026, 12, 4),
            effectiveFromOn = LocalDate.of(2026, 12, 4),
            effectiveToOn = LocalDate.of(2027, 6, 3),
            supplyAmountMinor = 200_000_000L,
            vatAmountMinor = 20_000_000L,
            baseUnitPriceMinor = 20_000L,
            deliveredQty = 10_000L,
            inputLines = listOf(
                PriceLinkageInputLine(
                    inputCode = "ENG-ELEC",
                    inputNameKo = "전력",
                    category = MajorInputCategory.MAJOR_ENERGY,
                    energyKind = EnergyInputKind.KEPCO_TOU_ELECTRICITY,
                    contractInputCostMinor = 30_000_000L,
                    baseInputCostPerUnitMinor = 3_000L,
                    baseIndex = ScaledDecimal.parseExact("160.00"),
                    comparisonIndex = ScaledDecimal.parseExact("180.00"),
                    indexProvenance = IndexSourceProvenance(
                        LinkageIndexSource.KEPCO_TOU_TARIFF,
                        "KEPCO_2026_12",
                        LocalDate.of(2026, 12, 7),
                    ),
                    triggerBps = 500,
                ),
            ),
        )

        DarkWallDatabase.createPool(cfg, cfg.darkEphemeralWriterRole, cfg.darkEphemeralWriterPassword, "pl-disabled", maxPoolSize = 2).use { wrPool ->
            val (beforePl, beforeDr) = DarkWallDatabase.countEphemeralRows(wrPool)
            assertEquals(beforePl, 0L)
            assertEquals(beforeDr, 0L)

            try {
                defaultEngine.evaluateAndPersistDraft(
                    ephemeralWriterPool = wrPool,
                    spec = spec,
                    lawStamp = PriceLinkageEngine.defaultAct21340LawStamp(LocalDate.of(2026, 12, 7)),
                )
                fail("Expected ERR_DARK_LEAF_DISABLED_VERIFIED when default DISABLED_VERIFIED")
            } catch (e: DarkPackError) {
                assertEquals(e.code, "ERR_DARK_LEAF_DISABLED_VERIFIED")
            }

            val (afterPl, afterDr) = DarkWallDatabase.countEphemeralRows(wrPool)
            assertEquals(afterPl, 0L, "0 DB rows MUST be written while DISABLED_VERIFIED")
            assertEquals(afterDr, 0L, "0 DB rows MUST be written while DISABLED_VERIFIED")
            assertEquals(modelCalls.get(), 0, "0 model calls MUST be invoked while DISABLED_VERIFIED")
        }
    }
}
