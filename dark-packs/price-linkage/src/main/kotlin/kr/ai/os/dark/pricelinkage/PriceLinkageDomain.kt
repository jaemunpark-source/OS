package kr.ai.os.dark.pricelinkage

import kr.ai.os.dark.wall.DarkEntityId
import kr.ai.os.dark.wall.DarkPackError
import kr.ai.os.dark.wall.ExactIntegerMath
import kr.ai.os.dark.wall.LawVersionStamp
import kr.ai.os.dark.wall.PreLiveGateMetadata
import kr.ai.os.dark.wall.ScaledDecimal
import java.math.BigInteger
import java.time.LocalDate
import java.util.UUID

enum class MajorInputCategory {
    MAJOR_RAW_MATERIAL,
    MAJOR_ENERGY,
}

enum class EnergyInputKind {
    KEPCO_TOU_ELECTRICITY,
    KOGAS_LNG_INDUSTRIAL,
    FUEL_OIL_DIESEL,
    INDUSTRIAL_STEAM_HEAT,
}

/**
 * Approved statutory/official price & energy index feeds (FTC C4-01 + lawmcp rules).
 * Deprecated smes.go.kr/pis feeds are permanently forbidden.
 */
enum class LinkageIndexSource {
    FTC_C4_01,
    LAWMCP_STATUTORY_INDEX,
    KEPCO_TOU_TARIFF,
    KOGAS_LNG_INDUSTRIAL,
    LME_OFFICIAL_COMMODITY,
    KNOC_OPINET_FUEL,
    KOSTAT_PPI,
    BOK_ECOS_INDEX,
}

data class IndexSourceProvenance(
    val source: LinkageIndexSource,
    val feedReference: String,
    val referenceDate: LocalDate,
) {
    init {
        val lower = feedReference.lowercase()
        if (feedReference.isBlank()) {
            throw DarkPackError("ERR_INVALID_INDEX_PROVENANCE", "feedReference must be non-blank")
        }
        if (lower.contains("smes.go.kr") || lower.contains("/pis") || lower.contains("smes_pis")) {
            throw DarkPackError(
                "ERR_DEPRECATED_SMES_PIS_SOURCE_FORBIDDEN",
                "smes.go.kr/pis dependency is forbidden; use FTC C4-01 / lawmcp / KEPCO / KOGAS official feeds: '$feedReference'",
            )
        }
    }

    fun toCanonicalMap(): Map<String, Any> = linkedMapOf(
        "source" to source.name,
        "feed_reference" to feedReference,
        "reference_date" to referenceDate.toString(),
    )
}

enum class KepcoTouSeason {
    SUMMER,
    SPRING_FALL,
    WINTER,
}

/**
 * KEPCO Industrial(B) High-Voltage TOU tariff schedule in exact ScaledDecimal (KRW/kWh, scale=2).
 */
data class KepcoTouTariffSchedule(
    val season: KepcoTouSeason,
    val tariffCode: String,
    val lightLoadRatePerKwh: ScaledDecimal,
    val midLoadRatePerKwh: ScaledDecimal,
    val peakLoadRatePerKwh: ScaledDecimal,
    val climateChargePerKwh: ScaledDecimal = ScaledDecimal(900L, 2),
    val fuelAdjustmentPerKwh: ScaledDecimal = ScaledDecimal(500L, 2),
)

data class KepcoTouUsageProfile(
    val lightLoadKwh: Long,
    val midLoadKwh: Long,
    val peakLoadKwh: Long,
) {
    val totalKwh: Long = Math.addExact(Math.addExact(lightLoadKwh, midLoadKwh), peakLoadKwh)

    init {
        if (lightLoadKwh < 0 || midLoadKwh < 0 || peakLoadKwh < 0) {
            throw DarkPackError("ERR_INVALID_KEPCO_USAGE", "kWh usage values must be non-negative")
        }
        if (totalKwh <= 0L) {
            throw DarkPackError("ERR_INVALID_KEPCO_USAGE", "Total KEPCO TOU kWh must be positive")
        }
    }
}

/**
 * Deterministic 100% integer KEPCO TOU weighted tariff calculator (0 floats).
 */
object KepcoTouTariffCalculator {
    fun computeWeightedUnitTariff(
        schedule: KepcoTouTariffSchedule,
        usage: KepcoTouUsageProfile,
        outputScale: Short = 2,
    ): ScaledDecimal {
        val rates = listOf(
            schedule.lightLoadRatePerKwh,
            schedule.midLoadRatePerKwh,
            schedule.peakLoadRatePerKwh,
            schedule.climateChargePerKwh,
            schedule.fuelAdjustmentPerKwh,
        )
        val commonScale = maxOf(outputScale.toInt(), rates.maxOf { it.scale.toInt() })
        fun scaled(d: ScaledDecimal): BigInteger =
            BigInteger.valueOf(d.v).multiply(ExactIntegerMath.pow10(commonScale - d.scale.toInt()))

        val surcharge = scaled(schedule.climateChargePerKwh).add(scaled(schedule.fuelAdjustmentPerKwh))
        val lightEffective = scaled(schedule.lightLoadRatePerKwh).add(surcharge)
        val midEffective = scaled(schedule.midLoadRatePerKwh).add(surcharge)
        val peakEffective = scaled(schedule.peakLoadRatePerKwh).add(surcharge)

        val weightedNum = lightEffective.multiply(BigInteger.valueOf(usage.lightLoadKwh))
            .add(midEffective.multiply(BigInteger.valueOf(usage.midLoadKwh)))
            .add(peakEffective.multiply(BigInteger.valueOf(usage.peakLoadKwh)))
        val totalKwh = BigInteger.valueOf(usage.totalKwh)

        val scaleShift = commonScale - outputScale.toInt()
        val denominator = totalKwh.multiply(ExactIntegerMath.pow10(scaleShift))
        val rounded = ExactIntegerMath.divideRoundHalfUpLong(weightedNum, denominator)
        return ScaledDecimal(rounded, outputScale)
    }
}

enum class LinkageAdjustmentMode {
    FULL_RATE_ON_TRIGGER,
    EXCESS_OVER_TRIGGER,
}

enum class PriceLinkageTriggerDirection {
    UPWARD_ADJUSTMENT,
    DOWNWARD_ADJUSTMENT,
    NO_TRIGGER_WITHIN_BAND,
    NOT_ELIGIBLE,
}

data class PriceLinkageInputLine(
    val inputCode: String,
    val inputNameKo: String,
    val category: MajorInputCategory,
    val energyKind: EnergyInputKind? = null,
    val contractInputCostMinor: Long,
    val baseInputCostPerUnitMinor: Long,
    val baseIndex: ScaledDecimal,
    val comparisonIndex: ScaledDecimal,
    val indexProvenance: IndexSourceProvenance,
    val triggerBps: Int,
    val capBps: Int? = null,
    val reflectionRatioBps: Int = 10_000,
    val adjustmentMode: LinkageAdjustmentMode = LinkageAdjustmentMode.FULL_RATE_ON_TRIGGER,
) {
    init {
        if (inputCode.isBlank()) throw DarkPackError("ERR_INVALID_INPUT_LINE", "inputCode must be non-blank")
        if (category == MajorInputCategory.MAJOR_ENERGY && energyKind == null) {
            throw DarkPackError("ERR_INVALID_ENERGY_INPUT", "MAJOR_ENERGY input '$inputCode' requires energyKind")
        }
        if (contractInputCostMinor < 0 || baseInputCostPerUnitMinor < 0) {
            throw DarkPackError("ERR_INVALID_INPUT_COST", "Input cost must be non-negative")
        }
        if (baseIndex.v <= 0 || comparisonIndex.v <= 0) {
            throw DarkPackError("ERR_INVALID_INDEX_VALUE", "Base and comparison indices must be strictly positive")
        }
        // Korean Subcontracting Act §16 / Win-Win Cooperation Act §21 statutory ceiling: trigger threshold <= 10% (1000 bps).
        if (triggerBps !in 1..1_000) {
            throw DarkPackError(
                "ERR_INVALID_TRIGGER_THRESHOLD_BPS",
                "Statutory adjustment trigger must be in 1..1000 bps (<=10%), got $triggerBps",
            )
        }
        if (capBps != null && capBps <= 0) {
            throw DarkPackError("ERR_INVALID_CAP_BPS", "capBps must be positive when provided, got $capBps")
        }
        if (reflectionRatioBps !in 1..10_000) {
            throw DarkPackError("ERR_INVALID_REFLECTION_RATIO", "reflectionRatioBps must be in 1..10000, got $reflectionRatioBps")
        }
    }
}

data class PriceLinkageContractSpec(
    val entityId: DarkEntityId,
    val contractCode: String,
    val counterpartyPartyId: String,
    val contractSignedOn: LocalDate,
    val effectiveFromOn: LocalDate,
    val effectiveToOn: LocalDate,
    val supplyAmountMinor: Long,
    val vatAmountMinor: Long,
    val baseUnitPriceMinor: Long,
    val deliveredQty: Long,
    val currencyCode: String = "KRW",
    val isPrincipalSmallEnterprise: Boolean = false,
    val hasWrittenNonLinkageAgreement: Boolean = false,
    val nonLinkageCoercionSuspected: Boolean = false,
    val aggregatedRenewalDurationDays: Int? = null,
    val aggregatedSplitVatIncludedAmountMinor: Long? = null,
    val contractSplittingSuspected: Boolean = false,
    val contractRenewedOn: LocalDate? = null,
    val inputLines: List<PriceLinkageInputLine>,
) {
    init {
        if (contractCode.isBlank() || counterpartyPartyId.isBlank()) {
            throw DarkPackError("ERR_INVALID_CONTRACT_SPEC", "contractCode and counterpartyPartyId must be non-blank")
        }
        if (currencyCode != "KRW") {
            throw DarkPackError(
                "ERR_UNSUPPORTED_CURRENCY",
                "R3-02 statutory price-linkage supports KRW minor units only, got '$currencyCode'",
            )
        }
        if (effectiveToOn.isBefore(effectiveFromOn)) {
            throw DarkPackError("ERR_INVALID_CONTRACT_DURATION", "effectiveToOn < effectiveFromOn")
        }
        if (contractRenewedOn != null && contractRenewedOn.isBefore(contractSignedOn)) {
            throw DarkPackError("ERR_INVALID_RENEWAL_DATE", "contractRenewedOn < contractSignedOn")
        }
        if (supplyAmountMinor <= 0 || vatAmountMinor < 0) {
            throw DarkPackError("ERR_INVALID_CONTRACT_AMOUNT", "supplyAmountMinor must be > 0 and vatAmountMinor >= 0")
        }
        if (aggregatedSplitVatIncludedAmountMinor != null && aggregatedSplitVatIncludedAmountMinor <= 0L) {
            throw DarkPackError(
                "ERR_INVALID_CONTRACT_AMOUNT",
                "aggregatedSplitVatIncludedAmountMinor must be > 0 when provided",
            )
        }
        if (baseUnitPriceMinor <= 0 || deliveredQty < 0) {
            throw DarkPackError("ERR_INVALID_UNIT_OR_QTY", "baseUnitPriceMinor must be > 0 and deliveredQty >= 0")
        }
        if (inputLines.isEmpty()) {
            throw DarkPackError("ERR_EMPTY_INPUT_LINES", "At least one major input line is required")
        }
    }

    val vatIncludedContractAmountMinor: Long get() = Math.addExact(supplyAmountMinor, vatAmountMinor)

    val effectiveVatIncludedContractAmountMinor: Long
        get() = maxOf(vatIncludedContractAmountMinor, aggregatedSplitVatIncludedAmountMinor ?: 0L)

    val effectiveContractSigningDate: LocalDate
        get() = if (contractRenewedOn != null && contractRenewedOn.isAfter(contractSignedOn)) {
            contractRenewedOn
        } else {
            contractSignedOn
        }

    val singleTermDurationDays: Int
        get() = Math.toIntExact((effectiveToOn.toEpochDay() - effectiveFromOn.toEpochDay()) + 1L)

    val effectiveDurationDays: Int
        get() = maxOf(singleTermDurationDays, aggregatedRenewalDurationDays ?: 0)
}

data class PriceLinkageLineResult(
    val inputCode: String,
    val category: MajorInputCategory,
    val energyKind: EnergyInputKind?,
    val costShareBps: Long,
    val eligibleLine: Boolean,
    val lineIneligibilityReason: String?,
    val rawIndexChangeBps: Long,
    val effectiveAppliedRateBps: Long,
    val capApplied: Boolean,
    val triggerDirection: PriceLinkageTriggerDirection,
    val unitDeltaMinor: Long,
    val totalLineAdjustmentMinor: Long,
    val indexProvenance: IndexSourceProvenance,
) {
    fun toCanonicalMap(): Map<String, Any?> = linkedMapOf(
        "input_code" to inputCode,
        "category" to category.name,
        "energy_kind" to energyKind?.name,
        "cost_share_bps" to costShareBps,
        "eligible_line" to eligibleLine,
        "line_ineligibility_reason" to lineIneligibilityReason,
        "raw_index_change_bps" to rawIndexChangeBps,
        "effective_applied_rate_bps" to effectiveAppliedRateBps,
        "cap_applied" to capApplied,
        "trigger_direction" to triggerDirection.name,
        "unit_delta_minor" to unitDeltaMinor,
        "total_line_adjustment_minor" to totalLineAdjustmentMinor,
        "index_provenance" to indexProvenance.toCanonicalMap(),
    )
}

data class PriceLinkageEligibilityResult(
    val eligible: Boolean,
    val reasonCode: String,
    val vatIncludedContractAmountMinor: Long,
    val effectiveVatIncludedContractAmountMinor: Long = vatIncludedContractAmountMinor,
    val effectiveDurationDays: Int,
    val eligibleInputCount: Int,
) {
    fun toCanonicalMap(): Map<String, Any> = linkedMapOf(
        "eligible" to eligible,
        "reason_code" to reasonCode,
        "vat_included_contract_amount_minor" to vatIncludedContractAmountMinor,
        "effective_vat_included_contract_amount_minor" to effectiveVatIncludedContractAmountMinor,
        "effective_duration_days" to effectiveDurationDays,
        "eligible_input_count" to eligibleInputCount,
    )
}

/**
 * Human-reviewable draft adjustment packet ONLY.
 * Zero auto-send and zero core ledger writes are encoded structurally.
 */
data class PriceLinkageDraftPacket(
    val draftPacketId: UUID,
    val entityId: DarkEntityId,
    val contractCode: String,
    val counterpartyPartyId: String,
    val lawStamp: LawVersionStamp,
    val preLiveGate: PreLiveGateMetadata,
    val eligibility: PriceLinkageEligibilityResult,
    val triggerDirection: PriceLinkageTriggerDirection,
    val deliveredQty: Long,
    val baseUnitPriceMinor: Long,
    val unitDeltaMinor: Long,
    val adjustedUnitPriceMinor: Long,
    val baseLineTotalMinor: Long,
    val totalAdjustmentMinor: Long,
    val adjustedLineTotalMinor: Long,
    val currencyCode: String,
    val lineResults: List<PriceLinkageLineResult>,
    val canonicalPacketSha256: String,
) {
    val draftOnly: Boolean = true
    val autoSendAllowed: Boolean = false
    val coreLedgerWritePerformed: Boolean = false
    val requiresHumanReviewAndSignature: Boolean = true

    init {
        if (adjustedUnitPriceMinor != Math.addExact(baseUnitPriceMinor, unitDeltaMinor)) {
            throw DarkPackError("ERR_CONSERVATION_DRIFT", "Unit price conservation violated")
        }
        if (adjustedLineTotalMinor != Math.addExact(baseLineTotalMinor, totalAdjustmentMinor)) {
            throw DarkPackError("ERR_CONSERVATION_DRIFT", "Line total conservation violated")
        }
    }

    fun toCanonicalMap(): Map<String, Any?> = linkedMapOf(
        "draft_packet_id" to draftPacketId.toString(),
        "entity_id" to entityId.value,
        "contract_code" to contractCode,
        "counterparty_party_id" to counterpartyPartyId,
        "law_stamp" to lawStamp.toCanonicalMap(),
        "pre_live_gate" to preLiveGate.toCanonicalMap(),
        "eligibility" to eligibility.toCanonicalMap(),
        "trigger_direction" to triggerDirection.name,
        "delivered_qty" to deliveredQty,
        "base_unit_price_minor" to baseUnitPriceMinor,
        "unit_delta_minor" to unitDeltaMinor,
        "adjusted_unit_price_minor" to adjustedUnitPriceMinor,
        "base_line_total_minor" to baseLineTotalMinor,
        "total_adjustment_minor" to totalAdjustmentMinor,
        "adjusted_line_total_minor" to adjustedLineTotalMinor,
        "currency_code" to currencyCode,
        "draft_only" to draftOnly,
        "auto_send_allowed" to autoSendAllowed,
        "core_ledger_write_performed" to coreLedgerWritePerformed,
        "requires_human_review_and_signature" to requiresHumanReviewAndSignature,
        "line_results" to lineResults.map { it.toCanonicalMap() },
    )
}
