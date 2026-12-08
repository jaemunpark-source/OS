package kr.ai.os.dark.pricelinkage

import kr.ai.os.dark.wall.DarkEntityId
import kr.ai.os.dark.wall.DarkLeafActivationState
import kr.ai.os.dark.wall.DarkLeafRuntimePolicy
import kr.ai.os.dark.wall.DarkPackError
import kr.ai.os.dark.wall.DarkPgConfig
import kr.ai.os.dark.wall.DarkWallDatabase
import kr.ai.os.dark.wall.DarkWallPgTestSandbox
import kr.ai.os.dark.wall.LawVersionStamp
import kr.ai.os.dark.wall.ScaledDecimal
import org.testng.annotations.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail
import java.time.LocalDate

class PriceLinkageEngineTest {
    private val entityId = DarkEntityId("ENT_SYNTH_MFG_01")
    private val shadowEngine = PriceLinkageEngine(
        runtimePolicy = DarkLeafRuntimePolicy(
            leafId = PriceLinkageEngine.LEAF_ID,
            activationState = DarkLeafActivationState.SHADOW_CLEAN_ROOM_EVAL,
        ),
    )
    private val postEffectiveDate = LocalDate.of(2026, 12, 7)
    private val activeLawStamp = PriceLinkageEngine.defaultAct21340LawStamp(postEffectiveDate)

    private fun baseContract(
        contractCode: String,
        supplyMinor: Long = 200_000_000L,
        vatMinor: Long = 20_000_000L,
        startDate: LocalDate = LocalDate.of(2026, 12, 4),
        endDate: LocalDate = LocalDate.of(2027, 6, 3),
        baseUnitPriceMinor: Long = 20_000L,
        deliveredQty: Long = 10_000L,
        isSmallEnterprise: Boolean = false,
        hasNonLinkageAgreement: Boolean = false,
        coercionSuspected: Boolean = false,
        aggregatedRenewalDays: Int? = null,
        aggregatedSplitVatIncludedAmountMinor: Long? = null,
        contractSplittingSuspected: Boolean = false,
        lines: List<PriceLinkageInputLine>,
    ): PriceLinkageContractSpec = PriceLinkageContractSpec(
        entityId = entityId,
        contractCode = contractCode,
        counterpartyPartyId = "PARTY_SYNTH_SUPP_01",
        contractSignedOn = startDate,
        effectiveFromOn = startDate,
        effectiveToOn = endDate,
        supplyAmountMinor = supplyMinor,
        vatAmountMinor = vatMinor,
        baseUnitPriceMinor = baseUnitPriceMinor,
        deliveredQty = deliveredQty,
        isPrincipalSmallEnterprise = isSmallEnterprise,
        hasWrittenNonLinkageAgreement = hasNonLinkageAgreement,
        nonLinkageCoercionSuspected = coercionSuspected,
        aggregatedRenewalDurationDays = aggregatedRenewalDays,
        aggregatedSplitVatIncludedAmountMinor = aggregatedSplitVatIncludedAmountMinor,
        contractSplittingSuspected = contractSplittingSuspected,
        inputLines = lines,
    )

    @Test
    fun testPacket01UpwardKepcoTouIndustrialElectricityAct21340ZeroDrift() {
        val baseSchedule = KepcoTouTariffSchedule(
            season = KepcoTouSeason.WINTER,
            tariffCode = "IND_B_HV_A_OPT2_2026Q4",
            lightLoadRatePerKwh = ScaledDecimal(9610L, 2),
            midLoadRatePerKwh = ScaledDecimal(14920L, 2),
            peakLoadRatePerKwh = ScaledDecimal(23190L, 2),
            climateChargePerKwh = ScaledDecimal(900L, 2),
            fuelAdjustmentPerKwh = ScaledDecimal(500L, 2),
        )
        val hikedSchedule = baseSchedule.copy(
            tariffCode = "IND_B_HV_A_OPT2_2027Q1",
            lightLoadRatePerKwh = ScaledDecimal(10931L, 2),
            midLoadRatePerKwh = ScaledDecimal(16878L, 2),
            peakLoadRatePerKwh = ScaledDecimal(26141L, 2),
        )
        val usage = KepcoTouUsageProfile(lightLoadKwh = 300_000L, midLoadKwh = 500_000L, peakLoadKwh = 200_000L)
        val baseTariff = KepcoTouTariffCalculator.computeWeightedUnitTariff(baseSchedule, usage)
        val currTariff = KepcoTouTariffCalculator.computeWeightedUnitTariff(hikedSchedule, usage)
        // Base: (110.10*0.3 + 163.20*0.5 + 245.90*0.2) = 33.03 + 81.60 + 49.18 = 163.81 KRW/kWh
        assertEquals(baseTariff, ScaledDecimal(16381L, 2))
        // Curr: (123.31*0.3 + 182.78*0.5 + 275.41*0.2) = 36.993 + 91.39 + 55.082 = 183.465 -> 183.47 KRW/kWh (+12.00%)
        assertEquals(currTariff, ScaledDecimal(18347L, 2))

        val spec = baseContract(
            contractCode = "PKT-01-KEPCO-TOU-UP",
            lines = listOf(
                PriceLinkageInputLine(
                    inputCode = "ENG-ELEC-TOU",
                    inputNameKo = "산업용(을) 고압A 전력",
                    category = MajorInputCategory.MAJOR_ENERGY,
                    energyKind = EnergyInputKind.KEPCO_TOU_ELECTRICITY,
                    contractInputCostMinor = 30_000_000L, // 15% of ₩200M
                    baseInputCostPerUnitMinor = 3_000L,
                    baseIndex = baseTariff,
                    comparisonIndex = currTariff,
                    indexProvenance = IndexSourceProvenance(
                        LinkageIndexSource.KEPCO_TOU_TARIFF,
                        "KEPCO_TOU_IND_B_HV_A_2026_12",
                        postEffectiveDate,
                    ),
                    triggerBps = 500, // ±5%
                    capBps = null,
                ),
            ),
        )

        val pkt = shadowEngine.evaluateDraftPacket(spec, activeLawStamp)
        assertTrue(pkt.eligibility.eligible)
        assertEquals(pkt.triggerDirection, PriceLinkageTriggerDirection.UPWARD_ADJUSTMENT)
        // Exact integer math: 3000 * (18347 - 16381) / 16381 = 3000 * 1966 / 16381 = 5898000 / 16381 = 360.0512... -> 360 KRW/unit
        assertEquals(pkt.unitDeltaMinor, 360L)
        assertEquals(pkt.adjustedUnitPriceMinor, 20_360L)
        assertEquals(pkt.totalAdjustmentMinor, 3_600_000L)
        assertEquals(pkt.adjustedLineTotalMinor, 203_600_000L)
        assertTrue(pkt.draftOnly)
        assertFalse(pkt.autoSendAllowed)
        assertFalse(pkt.coreLedgerWritePerformed)
    }

    @Test
    fun testPacket02DownwardKogasIndustrialLngZeroDrift() {
        val spec = baseContract(
            contractCode = "PKT-02-KOGAS-LNG-DOWN",
            supplyMinor = 300_000_000L,
            vatMinor = 30_000_000L,
            baseUnitPriceMinor = 30_000L,
            deliveredQty = 10_000L,
            lines = listOf(
                PriceLinkageInputLine(
                    inputCode = "ENG-LNG-IND",
                    inputNameKo = "산업용 천연가스(LNG)",
                    category = MajorInputCategory.MAJOR_ENERGY,
                    energyKind = EnergyInputKind.KOGAS_LNG_INDUSTRIAL,
                    contractInputCostMinor = 37_500_000L, // 12.5%
                    baseInputCostPerUnitMinor = 3_750L,
                    baseIndex = ScaledDecimal.parseExact("20.0000"),
                    comparisonIndex = ScaledDecimal.parseExact("18.0000"), // exact -10.00%
                    indexProvenance = IndexSourceProvenance(
                        LinkageIndexSource.KOGAS_LNG_INDUSTRIAL,
                        "FTC_C4_01:KOGAS_IND_2026_12",
                        postEffectiveDate,
                    ),
                    triggerBps = 500,
                ),
            ),
        )
        val pkt = shadowEngine.evaluateDraftPacket(spec, activeLawStamp)
        assertTrue(pkt.eligibility.eligible)
        assertEquals(pkt.triggerDirection, PriceLinkageTriggerDirection.DOWNWARD_ADJUSTMENT)
        // Exact: 3750 * (-0.10) = -375 KRW/unit; total = -3,750,000 KRW
        assertEquals(pkt.unitDeltaMinor, -375L)
        assertEquals(pkt.adjustedUnitPriceMinor, 29_625L)
        assertEquals(pkt.totalAdjustmentMinor, -3_750_000L)
        assertEquals(pkt.adjustedLineTotalMinor, 296_250_000L)
    }

    @Test
    fun testPacket03And04ExactPlusMinus8PctAnd5PctCapClamping() {
        // Packet 03: Upward +14.50% raw copper clamped strictly at +8.00% cap
        val specCap8 = baseContract(
            contractCode = "PKT-03-CAP-8PCT-UP",
            lines = listOf(
                PriceLinkageInputLine(
                    inputCode = "RAW-CU-LME",
                    inputNameKo = "전기동(LME)",
                    category = MajorInputCategory.MAJOR_RAW_MATERIAL,
                    contractInputCostMinor = 50_000_000L, // 25%
                    baseInputCostPerUnitMinor = 5_000L,
                    baseIndex = ScaledDecimal.parseExact("10000.00"),
                    comparisonIndex = ScaledDecimal.parseExact("11450.00"), // +14.50%
                    indexProvenance = IndexSourceProvenance(
                        LinkageIndexSource.LME_OFFICIAL_COMMODITY,
                        "FTC_C4_01:LME_CU_CASH",
                        postEffectiveDate,
                    ),
                    triggerBps = 300,
                    capBps = 800, // ±8% cap
                ),
            ),
        )
        val pkt8 = shadowEngine.evaluateDraftPacket(specCap8, activeLawStamp)
        assertTrue(pkt8.lineResults.single().capApplied)
        assertEquals(pkt8.lineResults.single().rawIndexChangeBps, 1450L)
        assertEquals(pkt8.lineResults.single().effectiveAppliedRateBps, 800L)
        // Exact: 5000 * 800 / 10000 = +400 KRW/unit
        assertEquals(pkt8.unitDeltaMinor, 400L)
        assertEquals(pkt8.totalAdjustmentMinor, 4_000_000L)

        // Packet 04: Downward -9.20% industrial fuel clamped strictly at -5.00% cap
        val specCap5 = baseContract(
            contractCode = "PKT-04-CAP-5PCT-DOWN",
            lines = listOf(
                PriceLinkageInputLine(
                    inputCode = "ENG-FUEL-DIESEL",
                    inputNameKo = "산업용 경유",
                    category = MajorInputCategory.MAJOR_ENERGY,
                    energyKind = EnergyInputKind.FUEL_OIL_DIESEL,
                    contractInputCostMinor = 40_000_000L, // 20%
                    baseInputCostPerUnitMinor = 4_000L,
                    baseIndex = ScaledDecimal.parseExact("1500.00"),
                    comparisonIndex = ScaledDecimal.parseExact("1362.00"), // -9.20%
                    indexProvenance = IndexSourceProvenance(
                        LinkageIndexSource.KNOC_OPINET_FUEL,
                        "FTC_C4_01:OPINET_IND_DIESEL",
                        postEffectiveDate,
                    ),
                    triggerBps = 300,
                    capBps = 500, // ±5% cap
                ),
            ),
        )
        val pkt5 = shadowEngine.evaluateDraftPacket(specCap5, activeLawStamp)
        assertTrue(pkt5.lineResults.single().capApplied)
        assertEquals(pkt5.lineResults.single().rawIndexChangeBps, -920L)
        assertEquals(pkt5.lineResults.single().effectiveAppliedRateBps, -500L)
        // Exact: 4000 * (-500) / 10000 = -200 KRW/unit
        assertEquals(pkt5.unitDeltaMinor, -200L)
        assertEquals(pkt5.totalAdjustmentMinor, -2_000_000L)
    }

    @Test
    fun testPacket05And06TriggerDeadbandVsExactBoundary() {
        // Packet 05: +4.99% with ±5.00% trigger -> NO_TRIGGER_WITHIN_BAND
        val specNoTrig = baseContract(
            contractCode = "PKT-05-DEADBAND-499BPS",
            lines = listOf(
                PriceLinkageInputLine(
                    inputCode = "ENG-ELEC",
                    inputNameKo = "전력",
                    category = MajorInputCategory.MAJOR_ENERGY,
                    energyKind = EnergyInputKind.KEPCO_TOU_ELECTRICITY,
                    contractInputCostMinor = 30_000_000L,
                    baseInputCostPerUnitMinor = 3_000L,
                    baseIndex = ScaledDecimal.parseExact("10000"),
                    comparisonIndex = ScaledDecimal.parseExact("10499"), // +4.99%
                    indexProvenance = IndexSourceProvenance(LinkageIndexSource.KEPCO_TOU_TARIFF, "KEPCO_2026_12", postEffectiveDate),
                    triggerBps = 500,
                ),
            ),
        )
        val pktNoTrig = shadowEngine.evaluateDraftPacket(specNoTrig, activeLawStamp)
        assertTrue(pktNoTrig.eligibility.eligible)
        assertEquals(pktNoTrig.triggerDirection, PriceLinkageTriggerDirection.NO_TRIGGER_WITHIN_BAND)
        assertEquals(pktNoTrig.unitDeltaMinor, 0L)
        assertEquals(pktNoTrig.totalAdjustmentMinor, 0L)

        // Packet 06: exact +5.00% with ±5.00% trigger -> TRIGGERS cleanly
        val specExactTrig = baseContract(
            contractCode = "PKT-06-EXACT-TRIGGER-500BPS",
            lines = listOf(
                specNoTrig.inputLines.single().copy(comparisonIndex = ScaledDecimal.parseExact("10500")),
            ),
        )
        val pktExactTrig = shadowEngine.evaluateDraftPacket(specExactTrig, activeLawStamp)
        assertEquals(pktExactTrig.triggerDirection, PriceLinkageTriggerDirection.UPWARD_ADJUSTMENT)
        assertEquals(pktExactTrig.unitDeltaMinor, 150L) // 3000 * 5% = +150
        assertEquals(pktExactTrig.totalAdjustmentMinor, 1_500_000L)
    }

    @Test
    fun testPacket07And08ExactTenPercentEnergyShareBoundary() {
        // Packet 07: exactly 10.00% (15M / 150M) -> ELIGIBLE
        val spec10 = baseContract(
            contractCode = "PKT-07-EXACT-10PCT-ENERGY",
            supplyMinor = 150_000_000L,
            vatMinor = 15_000_000L,
            baseUnitPriceMinor = 15_000L,
            deliveredQty = 10_000L,
            lines = listOf(
                PriceLinkageInputLine(
                    inputCode = "ENG-LNG",
                    inputNameKo = "LNG",
                    category = MajorInputCategory.MAJOR_ENERGY,
                    energyKind = EnergyInputKind.KOGAS_LNG_INDUSTRIAL,
                    contractInputCostMinor = 15_000_000L,
                    baseInputCostPerUnitMinor = 1_500L,
                    baseIndex = ScaledDecimal.parseExact("100.00"),
                    comparisonIndex = ScaledDecimal.parseExact("110.00"),
                    indexProvenance = IndexSourceProvenance(LinkageIndexSource.KOGAS_LNG_INDUSTRIAL, "KOGAS_2026_12", postEffectiveDate),
                    triggerBps = 500,
                ),
            ),
        )
        val pkt10 = shadowEngine.evaluateDraftPacket(spec10, activeLawStamp)
        assertTrue(pkt10.eligibility.eligible)
        assertEquals(pkt10.lineResults.single().costShareBps, 1_000L)
        assertEquals(pkt10.unitDeltaMinor, 150L)

        // Packet 08: 9.99% (14,985,000 / 150,000,000) -> INELIGIBLE
        val spec999 = spec10.copy(
            contractCode = "PKT-08-BELOW-10PCT-ENERGY",
            inputLines = listOf(spec10.inputLines.single().copy(contractInputCostMinor = 14_985_000L)),
        )
        val pkt999 = shadowEngine.evaluateDraftPacket(spec999, activeLawStamp)
        assertFalse(pkt999.eligibility.eligible)
        assertEquals(pkt999.eligibility.reasonCode, "INELIGIBLE_COST_SHARE_BELOW_10PCT")
        assertEquals(pkt999.unitDeltaMinor, 0L)
    }

    @Test
    fun testPacket09And10VatIncluded100MThresholdBoundary() {
        val sampleLine = PriceLinkageInputLine(
            inputCode = "ENG-ELEC",
            inputNameKo = "전력",
            category = MajorInputCategory.MAJOR_ENERGY,
            energyKind = EnergyInputKind.KEPCO_TOU_ELECTRICITY,
            contractInputCostMinor = 15_000_000L,
            baseInputCostPerUnitMinor = 1_500L,
            baseIndex = ScaledDecimal.parseExact("100.00"),
            comparisonIndex = ScaledDecimal.parseExact("110.00"),
            indexProvenance = IndexSourceProvenance(LinkageIndexSource.KEPCO_TOU_TARIFF, "KEPCO_2026_12", postEffectiveDate),
            triggerBps = 500,
        )
        // Packet 09: Supply ₩95M + VAT ₩9.5M = ₩104.5M (>₩1억 VAT-incl!) -> ELIGIBLE
        val specOver100mVat = baseContract(
            contractCode = "PKT-09-VAT-INCL-104_5M",
            supplyMinor = 95_000_000L,
            vatMinor = 9_500_000L,
            baseUnitPriceMinor = 9_500L,
            deliveredQty = 10_000L,
            lines = listOf(sampleLine),
        )
        val pktOver = shadowEngine.evaluateDraftPacket(specOver100mVat, activeLawStamp)
        assertTrue(pktOver.eligibility.eligible, "₩95M supply + ₩9.5M VAT = ₩104.5M MUST be eligible (>₩1억 VAT-incl)")
        assertEquals(pktOver.eligibility.vatIncludedContractAmountMinor, 104_500_000L)
        assertEquals(pktOver.unitDeltaMinor, 150L)

        // Packet 10: Exact ₩100,000,000 VAT-incl -> EXEMPT/INELIGIBLE (<= ₩1억)
        val specExact100m = baseContract(
            contractCode = "PKT-10-EXACT-100M-VAT-EXEMPT",
            supplyMinor = 90_909_091L,
            vatMinor = 9_090_909L,
            baseUnitPriceMinor = 9_091L,
            deliveredQty = 10_000L,
            lines = listOf(sampleLine),
        )
        val pktExact = shadowEngine.evaluateDraftPacket(specExact100m, activeLawStamp)
        assertFalse(pktExact.eligibility.eligible)
        assertEquals(pktExact.eligibility.reasonCode, "INELIGIBLE_CONTRACT_UNDER_100M_KRW_VAT_INCL")
        assertEquals(pktExact.unitDeltaMinor, 0L)

        // Packet 10B: Two split ₩60M contracts (₩54,545,455 supply + ₩5,454,545 VAT each -> ₩120M aggregated)
        // MUST clear the >₩1억 VAT-included statutory floor and compute the exact adjustment!
        val splitLine = PriceLinkageInputLine(
            inputCode = "ENG-ELEC-SPLIT",
            inputNameKo = "전력",
            category = MajorInputCategory.MAJOR_ENERGY,
            energyKind = EnergyInputKind.KEPCO_TOU_ELECTRICITY,
            contractInputCostMinor = 10_909_091L, // 20% of ₩54,545,455 supply
            baseInputCostPerUnitMinor = 2_000L,
            baseIndex = ScaledDecimal.parseExact("100.00"),
            comparisonIndex = ScaledDecimal.parseExact("110.00"), // exact +10%
            indexProvenance = IndexSourceProvenance(LinkageIndexSource.KEPCO_TOU_TARIFF, "KEPCO_2026_12", postEffectiveDate),
            triggerBps = 500,
        )
        val specSplitOver100m = baseContract(
            contractCode = "PKT-10B-SPLIT-2X60M-ELIGIBLE",
            supplyMinor = 54_545_455L,
            vatMinor = 5_454_545L,
            baseUnitPriceMinor = 10_000L,
            deliveredQty = 5_000L,
            aggregatedSplitVatIncludedAmountMinor = 120_000_000L,
            lines = listOf(splitLine),
        )
        assertEquals(60_000_000L, specSplitOver100m.vatIncludedContractAmountMinor)
        assertEquals(120_000_000L, specSplitOver100m.effectiveVatIncludedContractAmountMinor)
        val pktSplitOver = shadowEngine.evaluateDraftPacket(specSplitOver100m, activeLawStamp)
        assertTrue(pktSplitOver.eligibility.eligible, "Aggregated split ₩120M contracts MUST clear >₩1억 floor")
        assertEquals(60_000_000L, pktSplitOver.eligibility.vatIncludedContractAmountMinor)
        assertEquals(120_000_000L, pktSplitOver.eligibility.effectiveVatIncludedContractAmountMinor)
        assertEquals(200L, pktSplitOver.unitDeltaMinor) // 2000 * 10% = +200
        assertEquals(1_000_000L, pktSplitOver.totalAdjustmentMinor) // 200 * 5000

        // Aggregated split exactly ₩100,000,000 remains ineligible (<= ₩1억)
        val pktSplitExact100m = shadowEngine.evaluateDraftPacket(
            specSplitOver100m.copy(
                contractCode = "PKT-10C-SPLIT-EXACT-100M",
                aggregatedSplitVatIncludedAmountMinor = 100_000_000L,
            ),
            activeLawStamp,
        )
        assertFalse(pktSplitExact100m.eligibility.eligible)
        assertEquals("INELIGIBLE_CONTRACT_UNDER_100M_KRW_VAT_INCL", pktSplitExact100m.eligibility.reasonCode)

        // Suspected contract splitting (쪼개기) evasion MUST fail closed
        try {
            shadowEngine.evaluateDraftPacket(
                specSplitOver100m.copy(
                    contractCode = "PKT-10D-SPLIT-EVASION",
                    contractSplittingSuspected = true,
                ),
                activeLawStamp,
            )
            fail("Expected ERR_CONTRACT_SPLITTING_EVASION_VOID")
        } catch (e: DarkPackError) {
            assertEquals("ERR_CONTRACT_SPLITTING_EVASION_VOID", e.code)
        }
    }

    @Test
    fun testPacket11Duration90Vs91DaysAndRenewalAggregation() {
        val sampleLine = PriceLinkageInputLine(
            inputCode = "ENG-ELEC",
            inputNameKo = "전력",
            category = MajorInputCategory.MAJOR_ENERGY,
            energyKind = EnergyInputKind.KEPCO_TOU_ELECTRICITY,
            contractInputCostMinor = 30_000_000L,
            baseInputCostPerUnitMinor = 3_000L,
            baseIndex = ScaledDecimal.parseExact("100.00"),
            comparisonIndex = ScaledDecimal.parseExact("110.00"),
            indexProvenance = IndexSourceProvenance(LinkageIndexSource.KEPCO_TOU_TARIFF, "KEPCO_2026_12", postEffectiveDate),
            triggerBps = 500,
        )
        // Exact 90 days inclusive (2026-12-04 to 2027-03-03 = 90 days) -> INELIGIBLE
        val spec90 = baseContract(
            contractCode = "PKT-11A-90D-EXEMPT",
            startDate = LocalDate.of(2026, 12, 4),
            endDate = LocalDate.of(2027, 3, 3),
            lines = listOf(sampleLine),
        )
        assertEquals(spec90.singleTermDurationDays, 90)
        val pkt90 = shadowEngine.evaluateDraftPacket(spec90, activeLawStamp)
        assertFalse(pkt90.eligibility.eligible)
        assertEquals(pkt90.eligibility.reasonCode, "INELIGIBLE_DURATION_LE_90_DAYS")

        // 91 days inclusive (2026-12-04 to 2027-03-04 = 91 days) -> ELIGIBLE
        val spec91 = spec90.copy(
            contractCode = "PKT-11B-91D-ELIGIBLE",
            effectiveToOn = LocalDate.of(2027, 3, 4),
        )
        assertEquals(spec91.singleTermDurationDays, 91)
        val pkt91 = shadowEngine.evaluateDraftPacket(spec91, activeLawStamp)
        assertTrue(pkt91.eligibility.eligible)
        assertEquals(pkt91.unitDeltaMinor, 300L)

        // Renewed short-term split contracts aggregating 120 days -> ELIGIBLE
        val specRenewed = spec90.copy(
            contractCode = "PKT-11C-RENEWED-120D",
            aggregatedRenewalDurationDays = 120,
        )
        assertTrue(shadowEngine.evaluateDraftPacket(specRenewed, activeLawStamp).eligibility.eligible)
    }

    @Test
    fun testPacket12ExcessOnlyModeWith80PctReflectionRatio() {
        val spec = baseContract(
            contractCode = "PKT-12-EXCESS-80PCT-REFLECT",
            lines = listOf(
                PriceLinkageInputLine(
                    inputCode = "ENG-STEAM",
                    inputNameKo = "산업용 스팀열원",
                    category = MajorInputCategory.MAJOR_ENERGY,
                    energyKind = EnergyInputKind.INDUSTRIAL_STEAM_HEAT,
                    contractInputCostMinor = 40_000_000L, // 20%
                    baseInputCostPerUnitMinor = 4_000L,
                    baseIndex = ScaledDecimal.parseExact("100.00"),
                    comparisonIndex = ScaledDecimal.parseExact("111.00"), // +11.00%
                    indexProvenance = IndexSourceProvenance(LinkageIndexSource.LAWMCP_STATUTORY_INDEX, "LAWMCP:STEAM_2026_12", postEffectiveDate),
                    triggerBps = 500, // ±5% -> excess = +6%
                    reflectionRatioBps = 8_000, // 80% reflection
                    adjustmentMode = LinkageAdjustmentMode.EXCESS_OVER_TRIGGER,
                ),
            ),
        )
        val pkt = shadowEngine.evaluateDraftPacket(spec, activeLawStamp)
        assertTrue(pkt.eligibility.eligible)
        assertEquals(pkt.lineResults.single().effectiveAppliedRateBps, 600L)
        // Exact: 4000 * 6% * 80% = 4000 * 0.048 = 192 KRW/unit
        assertEquals(pkt.unitDeltaMinor, 192L)
        assertEquals(pkt.totalAdjustmentMinor, 1_920_000L)
    }

    @Test
    fun testPacket13PreDec3_2026EnergyExpansionGateVsRawMaterial() {
        val preDate = LocalDate.of(2026, 12, 2)
        val preStamp = LawVersionStamp(
            statuteId = "Act_21340_PRE_COMMENCEMENT",
            lawVersion = "KR_SUBCONTRACT_LINKAGE_PRE_2026_12_03",
            asOfDate = preDate,
            lawEffectiveFromDate = LocalDate.of(2023, 10, 4),
            lawEffectiveThroughDate = LocalDate.of(2026, 12, 31),
            sourceAuthority = "FTC_C4_01+LAWMCP",
        )
        val energyLine = PriceLinkageInputLine(
            inputCode = "ENG-ELEC",
            inputNameKo = "산업용 전력",
            category = MajorInputCategory.MAJOR_ENERGY,
            energyKind = EnergyInputKind.KEPCO_TOU_ELECTRICITY,
            contractInputCostMinor = 30_000_000L,
            baseInputCostPerUnitMinor = 3_000L,
            baseIndex = ScaledDecimal.parseExact("100.00"),
            comparisonIndex = ScaledDecimal.parseExact("112.00"),
            indexProvenance = IndexSourceProvenance(LinkageIndexSource.KEPCO_TOU_TARIFF, "KEPCO_2026_12_02", preDate),
            triggerBps = 500,
        )
        val rawMaterialLine = PriceLinkageInputLine(
            inputCode = "RAW-CU-LME",
            inputNameKo = "전기동(LME)",
            category = MajorInputCategory.MAJOR_RAW_MATERIAL,
            contractInputCostMinor = 30_000_000L,
            baseInputCostPerUnitMinor = 3_000L,
            baseIndex = ScaledDecimal.parseExact("100.00"),
            comparisonIndex = ScaledDecimal.parseExact("112.00"),
            indexProvenance = IndexSourceProvenance(LinkageIndexSource.LME_OFFICIAL_COMMODITY, "FTC_C4_01:LME_CU", preDate),
            triggerBps = 500,
        )

        // 1. Pre-Dec 3, 2026: MAJOR_RAW_MATERIAL IS eligible (enacted Oct 4, 2023)
        val preRawSpec = baseContract(
            contractCode = "PKT-13A-RAW-PRE-DEC3",
            startDate = LocalDate.of(2026, 11, 1),
            endDate = LocalDate.of(2027, 5, 1),
            lines = listOf(rawMaterialLine),
        )
        val pktPreRaw = shadowEngine.evaluateDraftPacket(preRawSpec, preStamp)
        assertTrue(pktPreRaw.eligibility.eligible, "Raw-material linkage MUST remain eligible before Dec 3, 2026")
        assertEquals(360L, pktPreRaw.unitDeltaMinor)

        // 2. Pre-Dec 3, 2026: MAJOR_ENERGY is NOT eligible
        val preEnergySpec = baseContract(
            contractCode = "PKT-13B-ENERGY-PRE-DEC3",
            startDate = LocalDate.of(2026, 11, 1),
            endDate = LocalDate.of(2027, 5, 1),
            lines = listOf(energyLine),
        )
        val pktPreEnergy = shadowEngine.evaluateDraftPacket(preEnergySpec, preStamp)
        assertFalse(pktPreEnergy.eligibility.eligible, "Energy linkage MUST NOT apply before Dec 3, 2026")
        assertEquals("PRE_EFFECTIVE_ACT_21340_ENERGY_EXPANSION", pktPreEnergy.eligibility.reasonCode)
        assertEquals(0L, pktPreEnergy.unitDeltaMinor)

        // 3. Post-Dec 3, 2026 evaluation on an UNRENEWED contract signed before Dec 3, 2026 -> INELIGIBLE (Act 21340 Addenda)
        val pktRetroBlocked = shadowEngine.evaluateDraftPacket(preEnergySpec, activeLawStamp)
        assertFalse(pktRetroBlocked.eligibility.eligible, "Unrenewed pre-Dec 3 contract MUST NOT retroactively force energy linkage")
        assertEquals("PRE_EFFECTIVE_ACT_21340_ENERGY_EXPANSION", pktRetroBlocked.eligibility.reasonCode)

        // 4. Contract signed pre-Dec 3 but RENEWED on Dec 4, 2026 -> ELIGIBLE under Act 21340!
        val renewedEnergySpec = preEnergySpec.copy(
            contractCode = "PKT-13C-ENERGY-RENEWED-DEC4",
            contractRenewedOn = LocalDate.of(2026, 12, 4),
        )
        val pktRenewed = shadowEngine.evaluateDraftPacket(renewedEnergySpec, activeLawStamp)
        assertTrue(pktRenewed.eligibility.eligible, "Contract renewed on/after Dec 3, 2026 MUST be eligible for energy linkage")
        assertEquals(360L, pktRenewed.unitDeltaMinor)

        // 5. New contract signed on Dec 3, 2026 evaluated on Dec 3, 2026 -> ELIGIBLE!
        val dec3Stamp = PriceLinkageEngine.defaultAct21340LawStamp(LocalDate.of(2026, 12, 3))
        val dec3EnergySpec = baseContract(
            contractCode = "PKT-13D-ENERGY-SIGNED-DEC3",
            startDate = LocalDate.of(2026, 12, 3),
            endDate = LocalDate.of(2027, 6, 3),
            lines = listOf(energyLine),
        )
        val pktDec3Energy = shadowEngine.evaluateDraftPacket(dec3EnergySpec, dec3Stamp)
        assertTrue(pktDec3Energy.eligibility.eligible, "Energy linkage MUST activate on 2026-12-03")
        assertEquals(360L, pktDec3Energy.unitDeltaMinor)
    }

    @Test
    fun testPacket14MultiInputBasketAndLivePgEphemeralPersistence() {
        val spec = baseContract(
            contractCode = "PKT-14-BASKET-AL-PLUS-KEPCO",
            lines = listOf(
                PriceLinkageInputLine(
                    inputCode = "RAW-AL-LME",
                    inputNameKo = "알루미늄 잉곳",
                    category = MajorInputCategory.MAJOR_RAW_MATERIAL,
                    contractInputCostMinor = 36_000_000L, // 18%
                    baseInputCostPerUnitMinor = 3_600L,
                    baseIndex = ScaledDecimal.parseExact("2500.00"),
                    comparisonIndex = ScaledDecimal.parseExact("2750.00"), // +10%
                    indexProvenance = IndexSourceProvenance(LinkageIndexSource.LME_OFFICIAL_COMMODITY, "FTC_C4_01:LME_AL", postEffectiveDate),
                    triggerBps = 500,
                    capBps = 800, // clamped +8% -> 3600 * 8% = +288
                ),
                PriceLinkageInputLine(
                    inputCode = "ENG-ELEC",
                    inputNameKo = "전력",
                    category = MajorInputCategory.MAJOR_ENERGY,
                    energyKind = EnergyInputKind.KEPCO_TOU_ELECTRICITY,
                    contractInputCostMinor = 22_000_000L, // 11%
                    baseInputCostPerUnitMinor = 2_200L,
                    baseIndex = ScaledDecimal.parseExact("160.00"),
                    comparisonIndex = ScaledDecimal.parseExact("144.00"), // -10%
                    indexProvenance = IndexSourceProvenance(LinkageIndexSource.KEPCO_TOU_TARIFF, "KEPCO_2026_12", postEffectiveDate),
                    triggerBps = 500,
                    capBps = 500, // clamped -5% -> 2200 * -5% = -110
                ),
            ),
        )
        val pkt = shadowEngine.evaluateDraftPacket(spec, activeLawStamp)
        assertTrue(pkt.eligibility.eligible)
        assertEquals(2, pkt.eligibility.eligibleInputCount)
        // Net unit delta = +288 + (-110) = +178 KRW/unit; total = +1,780,000 KRW
        assertEquals(178L, pkt.unitDeltaMinor)
        assertEquals(20_178L, pkt.adjustedUnitPriceMinor)
        assertEquals(1_780_000L, pkt.totalAdjustmentMinor)
        assertEquals(201_780_000L, pkt.adjustedLineTotalMinor)

        // Verify canonical SHA-256 matches serialized packet.toCanonicalMap()
        val expectedSha = kr.ai.os.dark.wall.DarkCanonicalJson.sha256Tagged(
            kr.ai.os.dark.wall.DarkCanonicalJson.serialize(pkt.toCanonicalMap()),
        )
        assertEquals(expectedSha, pkt.canonicalPacketSha256)

        // Live PG18 check: read contract via l0_dark_readonly and persist draft via l0_dark_ephemeral_writer
        val cfg = DarkPgConfig()
        DarkWallPgTestSandbox.ensureDatabaseAndDarkWall(cfg, resetSchemas = true)
        DarkWallPgTestSandbox.seedSyntheticCoreFixtures(cfg, entityId.value)
        DarkWallDatabase.createPool(cfg, cfg.darkReadonlyRole, cfg.darkReadonlyPassword, "pl-ro", maxPoolSize = 2).use { roPool ->
            val contracts = DarkWallDatabase.queryContractsReadOnly(roPool, entityId)
            assertEquals(1, contracts.size)
            assertEquals("SYNTH-CTR-2026-001", contracts.single().contractCode)
        }
        DarkWallDatabase.createPool(cfg, cfg.darkEphemeralWriterRole, cfg.darkEphemeralWriterPassword, "pl-wr", maxPoolSize = 2).use { wrPool ->
            shadowEngine.persistDraftPacket(wrPool, pkt)
            val (plCount, _) = DarkWallDatabase.countEphemeralRows(wrPool)
            assertEquals(1L, plCount)
            wrPool.connection.use { conn ->
                conn.prepareStatement("SELECT packet_payload_json::text, packet_sha256 FROM dark_packs.price_linkage_draft_packet WHERE draft_packet_id = ?").use { ps ->
                    ps.setObject(1, pkt.draftPacketId)
                    ps.executeQuery().use { rs ->
                        assertTrue(rs.next())
                        val dbJsonNode = kr.ai.os.dark.wall.DarkCanonicalJson.mapper.readTree(rs.getString(1))
                        val dbMap = kr.ai.os.dark.wall.DarkCanonicalJson.mapper.convertValue(dbJsonNode, Map::class.java)
                        val recomputed = kr.ai.os.dark.wall.DarkCanonicalJson.sha256Tagged(
                            kr.ai.os.dark.wall.DarkCanonicalJson.serialize(dbMap),
                        )
                        assertEquals(rs.getString(2), recomputed, "Persisted packet_payload_json SHA-256 MUST equal packet_sha256")
                    }
                }
            }
        }
    }

    @Test
    fun testGuardrailsBlockSmesPisStaleLawCoercionAndOver10PctTrigger() {
        // 1. smes.go.kr/pis dependency MUST be rejected
        try {
            IndexSourceProvenance(LinkageIndexSource.FTC_C4_01, "https://www.smes.go.kr/pis/price", postEffectiveDate)
            fail("Expected ERR_DEPRECATED_SMES_PIS_SOURCE_FORBIDDEN")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_DEPRECATED_SMES_PIS_SOURCE_FORBIDDEN")
        }

        // 2. Trigger threshold > 10% (1001 bps) MUST be rejected
        try {
            PriceLinkageInputLine(
                inputCode = "ENG-ELEC",
                inputNameKo = "전력",
                category = MajorInputCategory.MAJOR_ENERGY,
                energyKind = EnergyInputKind.KEPCO_TOU_ELECTRICITY,
                contractInputCostMinor = 30_000_000L,
                baseInputCostPerUnitMinor = 3_000L,
                baseIndex = ScaledDecimal.parseExact("100"),
                comparisonIndex = ScaledDecimal.parseExact("120"),
                indexProvenance = IndexSourceProvenance(LinkageIndexSource.KEPCO_TOU_TARIFF, "KEPCO_2026_12", postEffectiveDate),
                triggerBps = 1_001,
            )
            fail("Expected ERR_INVALID_TRIGGER_THRESHOLD_BPS")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_INVALID_TRIGGER_THRESHOLD_BPS")
        }

        val validLine = PriceLinkageInputLine(
            inputCode = "ENG-ELEC",
            inputNameKo = "전력",
            category = MajorInputCategory.MAJOR_ENERGY,
            energyKind = EnergyInputKind.KEPCO_TOU_ELECTRICITY,
            contractInputCostMinor = 30_000_000L,
            baseInputCostPerUnitMinor = 3_000L,
            baseIndex = ScaledDecimal.parseExact("100"),
            comparisonIndex = ScaledDecimal.parseExact("112"),
            indexProvenance = IndexSourceProvenance(LinkageIndexSource.KEPCO_TOU_TARIFF, "KEPCO_2026_12", postEffectiveDate),
            triggerBps = 500,
        )

        // 3. Stale law stamp MUST fail closed with ERR_DARK_LAW_VERSION_STALE, and blank lawVersion with ERR_DARK_LAW_VERSION_MISSING
        val staleStamp = activeLawStamp.copy(asOfDate = LocalDate.of(2028, 1, 2))
        try {
            shadowEngine.evaluateDraftPacket(baseContract("STALE-CTR", lines = listOf(validLine)), staleStamp)
            fail("Expected ERR_DARK_LAW_VERSION_STALE")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_DARK_LAW_VERSION_STALE")
        }
        try {
            shadowEngine.evaluateDraftPacket(
                baseContract("BLANK-LAW-CTR", lines = listOf(validLine)),
                activeLawStamp.copy(lawVersion = "   "),
            )
            fail("Expected ERR_DARK_LAW_VERSION_MISSING")
        } catch (e: DarkPackError) {
            assertEquals("ERR_DARK_LAW_VERSION_MISSING", e.code)
        }

        // 4. Coerced non-linkage agreement MUST fail closed
        try {
            shadowEngine.evaluateDraftPacket(
                baseContract("COERCED-CTR", hasNonLinkageAgreement = true, coercionSuspected = true, lines = listOf(validLine)),
                activeLawStamp,
            )
            fail("Expected ERR_COERCED_NON_LINKAGE_VOID")
        } catch (e: DarkPackError) {
            assertEquals(e.code, "ERR_COERCED_NON_LINKAGE_VOID")
        }

        // 5. Non-KRW currency MUST fail closed
        try {
            baseContract("USD-CTR", lines = listOf(validLine)).copy(currencyCode = "USD")
            fail("Expected ERR_UNSUPPORTED_CURRENCY")
        } catch (e: DarkPackError) {
            assertEquals("ERR_UNSUPPORTED_CURRENCY", e.code)
        }

        // 6. Future index provenance referenceDate > asOfDate MUST fail closed
        val futureLine = validLine.copy(
            indexProvenance = IndexSourceProvenance(
                LinkageIndexSource.KEPCO_TOU_TARIFF,
                "KEPCO_FUTURE",
                postEffectiveDate.plusDays(1),
            ),
        )
        try {
            shadowEngine.evaluateDraftPacket(baseContract("FUTURE-IDX-CTR", lines = listOf(futureLine)), activeLawStamp)
            fail("Expected ERR_FUTURE_INDEX_REFERENCE_DATE")
        } catch (e: DarkPackError) {
            assertEquals("ERR_FUTURE_INDEX_REFERENCE_DATE", e.code)
        }
    }
}
