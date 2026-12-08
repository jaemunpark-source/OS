package kr.ai.os.dark.pricelinkage

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.dark.wall.DarkCanonicalJson
import kr.ai.os.dark.wall.DarkLeafActivationState
import kr.ai.os.dark.wall.DarkLeafRuntimeGuard
import kr.ai.os.dark.wall.DarkLeafRuntimePolicy
import kr.ai.os.dark.wall.DarkModelInvocationPort
import kr.ai.os.dark.wall.DarkPackError
import kr.ai.os.dark.wall.DeterministicZeroModelPort
import kr.ai.os.dark.wall.ExactIntegerMath
import kr.ai.os.dark.wall.LawVersionStamp
import java.math.BigInteger
import java.time.LocalDate
import java.util.UUID

/**
 * R3-02 Price-Linkage Margin Defense Engine (납품대금 연동제 — Act No. 21340, effective 2026-12-03).
 *
 * - 100% exact integer minor units / ScaledDecimal + BigInteger cross-multiplication (0 floats).
 * - Defaults strictly to DISABLED_VERIFIED; refuses execution with 0 DB rows written and 0 model calls.
 * - Emits human-reviewable draft adjustment packets ONLY (0 auto-send, 0 core ledger writes).
 */
class PriceLinkageEngine(
    private val runtimePolicy: DarkLeafRuntimePolicy = defaultDisabledPolicy(),
    @Suppress("UNUSED_PARAMETER")
    private val modelPort: DarkModelInvocationPort = DeterministicZeroModelPort,
) {
    companion object {
        const val LEAF_ID = "R3-02"
        const val STATUTE_ID_ACT_21340 = "Act_21340_2026_12_03"
        const val LAW_VERSION_ACT_21340 = "KR_SUBCONTRACT_LINKAGE_ACT_21340_2026_12_03"
        val ACT_21340_ENERGY_EFFECTIVE_DATE: LocalDate = LocalDate.of(2026, 12, 3)

        // Statutory thresholds under Subcontracting Act §16 / Win-Win Cooperation Act §21 & Act 21340:
        // - Single contract amount > ₩100,000,000 (VAT-included)
        // - Contract duration > 90 days
        // - Major raw material OR major energy cost share >= 10% (1,000 bps) of contract supply price
        const val STATUTORY_CONTRACT_VAT_INCL_FLOOR_KRW = 100_000_000L
        const val STATUTORY_DURATION_FLOOR_DAYS = 90
        const val STATUTORY_MAJOR_COST_SHARE_BPS = 1_000L
        private val BPS_SCALE = BigInteger.valueOf(10_000L)
        private val MAJOR_SHARE_BPS_BI = BigInteger.valueOf(STATUTORY_MAJOR_COST_SHARE_BPS)

        fun defaultDisabledPolicy(): DarkLeafRuntimePolicy = DarkLeafRuntimePolicy(
            leafId = LEAF_ID,
            activationState = DarkLeafActivationState.DISABLED_VERIFIED,
        )

        fun defaultAct21340LawStamp(asOfDate: LocalDate): LawVersionStamp = LawVersionStamp(
            statuteId = STATUTE_ID_ACT_21340,
            lawVersion = LAW_VERSION_ACT_21340,
            asOfDate = asOfDate,
            lawEffectiveFromDate = ACT_21340_ENERGY_EFFECTIVE_DATE,
            lawEffectiveThroughDate = LocalDate.of(2027, 12, 31),
            sourceAuthority = "FTC_C4_01+LAWMCP",
        )
    }

    fun evaluateDraftPacket(
        spec: PriceLinkageContractSpec,
        lawStamp: LawVersionStamp,
        draftPacketId: UUID = UUID.randomUUID(),
    ): PriceLinkageDraftPacket {
        DarkLeafRuntimeGuard.assertRunnable(runtimePolicy, lawStamp)

        if (spec.hasWrittenNonLinkageAgreement && spec.nonLinkageCoercionSuspected) {
            throw DarkPackError(
                "ERR_COERCED_NON_LINKAGE_VOID",
                "Written non-linkage agreement flagged for coercion is legally void under Subcontracting Act §16",
            )
        }
        if (spec.contractSplittingSuspected) {
            throw DarkPackError(
                "ERR_CONTRACT_SPLITTING_EVASION_VOID",
                "Suspected contract splitting (쪼개기) to evade the >100M KRW VAT-included linkage floor is void under Subcontracting Act §16",
            )
        }
        for (line in spec.inputLines) {
            if (line.indexProvenance.referenceDate.isAfter(lawStamp.asOfDate)) {
                throw DarkPackError(
                    "ERR_FUTURE_INDEX_REFERENCE_DATE",
                    "Index provenance referenceDate (${line.indexProvenance.referenceDate}) for '${line.inputCode}' exceeds asOfDate (${lawStamp.asOfDate})",
                )
            }
        }

        val contractLevelIneligibility = evaluateContractLevelEligibility(spec)
        val supplyBi = BigInteger.valueOf(spec.supplyAmountMinor)

        val lineResults = spec.inputLines.map { line ->
            evaluateSingleInputLine(
                spec = spec,
                line = line,
                supplyBi = supplyBi,
                lawStamp = lawStamp,
                contractLevelIneligibility = contractLevelIneligibility,
            )
        }

        val eligibleLineCount = lineResults.count { it.eligibleLine }
        val overallEligible = contractLevelIneligibility == null && eligibleLineCount > 0
        val overallReason = when {
            contractLevelIneligibility != null -> contractLevelIneligibility
            eligibleLineCount > 0 -> "ELIGIBLE_STATUTORY_LINKAGE"
            lineResults.all { it.lineIneligibilityReason == "PRE_EFFECTIVE_ACT_21340_ENERGY_EXPANSION" } ->
                "PRE_EFFECTIVE_ACT_21340_ENERGY_EXPANSION"
            else -> "INELIGIBLE_COST_SHARE_BELOW_10PCT"
        }

        val totalUnitDelta = lineResults.fold(0L) { acc, lr -> Math.addExact(acc, lr.unitDeltaMinor) }
        val adjustedUnitPrice = Math.addExact(spec.baseUnitPriceMinor, totalUnitDelta)
        if (adjustedUnitPrice < 0L) {
            throw DarkPackError(
                "ERR_NEGATIVE_ADJUSTED_UNIT_PRICE",
                "Computed adjusted unit price is negative ($adjustedUnitPrice) for contract '${spec.contractCode}'",
            )
        }

        val baseLineTotal = Math.multiplyExact(spec.baseUnitPriceMinor, spec.deliveredQty)
        val totalAdjustment = Math.multiplyExact(totalUnitDelta, spec.deliveredQty)
        val adjustedLineTotal = Math.addExact(baseLineTotal, totalAdjustment)

        val overallDirection = when {
            !overallEligible -> PriceLinkageTriggerDirection.NOT_ELIGIBLE
            totalUnitDelta > 0L -> PriceLinkageTriggerDirection.UPWARD_ADJUSTMENT
            totalUnitDelta < 0L -> PriceLinkageTriggerDirection.DOWNWARD_ADJUSTMENT
            else -> PriceLinkageTriggerDirection.NO_TRIGGER_WITHIN_BAND
        }

        val eligibility = PriceLinkageEligibilityResult(
            eligible = overallEligible,
            reasonCode = overallReason,
            vatIncludedContractAmountMinor = spec.vatIncludedContractAmountMinor,
            effectiveVatIncludedContractAmountMinor = spec.effectiveVatIncludedContractAmountMinor,
            effectiveDurationDays = spec.effectiveDurationDays,
            eligibleInputCount = eligibleLineCount,
        )

        val draftWithoutSha = PriceLinkageDraftPacket(
            draftPacketId = draftPacketId,
            entityId = spec.entityId,
            contractCode = spec.contractCode,
            counterpartyPartyId = spec.counterpartyPartyId,
            lawStamp = lawStamp,
            preLiveGate = runtimePolicy.preLiveGate,
            eligibility = eligibility,
            triggerDirection = overallDirection,
            deliveredQty = spec.deliveredQty,
            baseUnitPriceMinor = spec.baseUnitPriceMinor,
            unitDeltaMinor = totalUnitDelta,
            adjustedUnitPriceMinor = adjustedUnitPrice,
            baseLineTotalMinor = baseLineTotal,
            totalAdjustmentMinor = totalAdjustment,
            adjustedLineTotalMinor = adjustedLineTotal,
            currencyCode = spec.currencyCode,
            lineResults = lineResults,
            canonicalPacketSha256 = "",
        )
        val canonicalSha = DarkCanonicalJson.sha256Tagged(DarkCanonicalJson.serialize(draftWithoutSha.toCanonicalMap()))
        return draftWithoutSha.copy(canonicalPacketSha256 = canonicalSha)
    }

    /**
     * Evaluates and persists a non-authoritative draft adjustment packet strictly into
     * isolated `dark_packs.price_linkage_draft_packet` using `l0_dark_ephemeral_writer`.
     * Refuses BEFORE touching JDBC when DISABLED_VERIFIED (0 DB rows written).
     */
    fun evaluateAndPersistDraft(
        ephemeralWriterPool: HikariDataSource,
        spec: PriceLinkageContractSpec,
        lawStamp: LawVersionStamp,
        draftPacketId: UUID = UUID.randomUUID(),
    ): PriceLinkageDraftPacket {
        DarkLeafRuntimeGuard.assertRunnable(runtimePolicy, lawStamp)
        val packet = evaluateDraftPacket(spec, lawStamp, draftPacketId)
        persistDraftPacket(ephemeralWriterPool, packet)
        return packet
    }

    fun persistDraftPacket(ephemeralWriterPool: HikariDataSource, packet: PriceLinkageDraftPacket) {
        DarkLeafRuntimeGuard.assertRunnable(runtimePolicy, packet.lawStamp)
        val payloadJson = DarkCanonicalJson.serialize(packet.toCanonicalMap())
        val expectedSha = DarkCanonicalJson.sha256Tagged(payloadJson)
        if (packet.canonicalPacketSha256 != expectedSha) {
            throw DarkPackError(
                "ERR_CANONICAL_HASH_MISMATCH",
                "Persisted draft packet hash mismatch: packet=${packet.canonicalPacketSha256} vs canonical=$expectedSha",
            )
        }
        val sql = """
            INSERT INTO dark_packs.price_linkage_draft_packet (
                draft_packet_id, entity_id, contract_code, counterparty_party_id,
                law_statute_id, law_version, as_of_date, law_effective_from_date, law_effective_through_date,
                eligible, ineligibility_reason, trigger_direction,
                delivered_qty_minor, base_unit_price_minor, adjusted_unit_price_minor,
                unit_delta_minor, total_adjustment_minor, currency_code,
                draft_only, auto_send_allowed, authoritative_ledger_write,
                packet_payload_json, packet_sha256
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                TRUE, FALSE, FALSE, ?::jsonb, ?
            )
        """.trimIndent()
        ephemeralWriterPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(sql).use { ps ->
                    ps.setObject(1, packet.draftPacketId)
                    ps.setString(2, packet.entityId.value)
                    ps.setString(3, packet.contractCode)
                    ps.setString(4, packet.counterpartyPartyId)
                    ps.setString(5, packet.lawStamp.statuteId)
                    ps.setString(6, packet.lawStamp.lawVersion)
                    ps.setObject(7, packet.lawStamp.asOfDate)
                    ps.setObject(8, packet.lawStamp.lawEffectiveFromDate)
                    ps.setObject(9, packet.lawStamp.lawEffectiveThroughDate)
                    ps.setBoolean(10, packet.eligibility.eligible)
                    ps.setString(11, if (packet.eligibility.eligible) null else packet.eligibility.reasonCode)
                    ps.setString(12, packet.triggerDirection.name)
                    ps.setLong(13, packet.deliveredQty)
                    ps.setLong(14, packet.baseUnitPriceMinor)
                    ps.setLong(15, packet.adjustedUnitPriceMinor)
                    ps.setLong(16, packet.unitDeltaMinor)
                    ps.setLong(17, packet.totalAdjustmentMinor)
                    ps.setString(18, packet.currencyCode)
                    ps.setString(19, payloadJson)
                    ps.setString(20, packet.canonicalPacketSha256)
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (e: Exception) {
                runCatching { conn.rollback() }.onFailure { rbErr -> e.addSuppressed(rbErr) }
                throw e
            }
        }
    }

    private fun evaluateContractLevelEligibility(spec: PriceLinkageContractSpec): String? {
        if (spec.isPrincipalSmallEnterprise) return "EXEMPT_PRINCIPAL_SMALL_ENTERPRISE"
        if (spec.hasWrittenNonLinkageAgreement) return "EXEMPT_MUTUAL_NON_LINKAGE_AGREEMENT"
        if (spec.effectiveVatIncludedContractAmountMinor <= STATUTORY_CONTRACT_VAT_INCL_FLOOR_KRW) {
            return "INELIGIBLE_CONTRACT_UNDER_100M_KRW_VAT_INCL"
        }
        if (spec.effectiveDurationDays <= STATUTORY_DURATION_FLOOR_DAYS) {
            return "INELIGIBLE_DURATION_LE_90_DAYS"
        }
        return null
    }

    private fun evaluateSingleInputLine(
        spec: PriceLinkageContractSpec,
        line: PriceLinkageInputLine,
        supplyBi: BigInteger,
        lawStamp: LawVersionStamp,
        contractLevelIneligibility: String?,
    ): PriceLinkageLineResult {
        val inputCostBi = BigInteger.valueOf(line.contractInputCostMinor)
        val costShareBps = ExactIntegerMath.ratioToBpsHalfUp(inputCostBi, supplyBi)
        val meetsTenPctExact = inputCostBi.multiply(BPS_SCALE) >= supplyBi.multiply(MAJOR_SHARE_BPS_BI)

        val (baseAligned, currAligned, _) = ExactIntegerMath.alignScales(line.baseIndex, line.comparisonIndex)
        val deltaIndex = currAligned.subtract(baseAligned)
        val rawChangeBps = ExactIntegerMath.ratioToBpsHalfUp(deltaIndex, baseAligned)

        // Act No. 21340 Addenda: mandatory energy-cost linkage applies to contracts entered into or renewed
        // on or after 2026-12-03, evaluated on asOfDate >= 2026-12-03.
        val energyPreEffective = line.category == MajorInputCategory.MAJOR_ENERGY && (
            lawStamp.asOfDate.isBefore(ACT_21340_ENERGY_EFFECTIVE_DATE) ||
                spec.effectiveContractSigningDate.isBefore(ACT_21340_ENERGY_EFFECTIVE_DATE)
            )
        val lineIneligibility = when {
            contractLevelIneligibility != null -> contractLevelIneligibility
            energyPreEffective -> "PRE_EFFECTIVE_ACT_21340_ENERGY_EXPANSION"
            !meetsTenPctExact -> "INELIGIBLE_COST_SHARE_BELOW_10PCT"
            else -> null
        }

        if (lineIneligibility != null) {
            return PriceLinkageLineResult(
                inputCode = line.inputCode,
                category = line.category,
                energyKind = line.energyKind,
                costShareBps = costShareBps,
                eligibleLine = false,
                lineIneligibilityReason = lineIneligibility,
                rawIndexChangeBps = rawChangeBps,
                effectiveAppliedRateBps = 0L,
                capApplied = false,
                triggerDirection = PriceLinkageTriggerDirection.NOT_ELIGIBLE,
                unitDeltaMinor = 0L,
                totalLineAdjustmentMinor = 0L,
                indexProvenance = line.indexProvenance,
            )
        }

        // Exact integer trigger check: |deltaIndex| * 10,000 >= baseAligned * triggerBps
        val triggerBi = BigInteger.valueOf(line.triggerBps.toLong())
        val absDelta = deltaIndex.abs()
        val triggered = absDelta.multiply(BPS_SCALE) >= baseAligned.multiply(triggerBi)
        if (!triggered || deltaIndex.signum() == 0) {
            return PriceLinkageLineResult(
                inputCode = line.inputCode,
                category = line.category,
                energyKind = line.energyKind,
                costShareBps = costShareBps,
                eligibleLine = true,
                lineIneligibilityReason = null,
                rawIndexChangeBps = rawChangeBps,
                effectiveAppliedRateBps = 0L,
                capApplied = false,
                triggerDirection = PriceLinkageTriggerDirection.NO_TRIGGER_WITHIN_BAND,
                unitDeltaMinor = 0L,
                totalLineAdjustmentMinor = 0L,
                indexProvenance = line.indexProvenance,
            )
        }

        // Exact rational rate (rateNum / rateDen):
        // - FULL_RATE_ON_TRIGGER: deltaIndex / baseAligned
        // - EXCESS_OVER_TRIGGER: sign * (|deltaIndex| * 10,000 - baseAligned * triggerBps) / (baseAligned * 10,000)
        val sign = deltaIndex.signum()
        var rateNum: BigInteger
        var rateDen: BigInteger
        if (line.adjustmentMode == LinkageAdjustmentMode.FULL_RATE_ON_TRIGGER) {
            rateNum = deltaIndex
            rateDen = baseAligned
        } else {
            val excessNum = absDelta.multiply(BPS_SCALE).subtract(baseAligned.multiply(triggerBi))
            rateNum = if (sign < 0) excessNum.negate() else excessNum
            rateDen = baseAligned.multiply(BPS_SCALE)
        }

        // Exact cap clamping: if |rateNum / rateDen| > capBps / 10,000, clamp to ±capBps / 10,000
        var capApplied = false
        if (line.capBps != null) {
            val capBi = BigInteger.valueOf(line.capBps.toLong())
            if (rateNum.abs().multiply(BPS_SCALE) > rateDen.multiply(capBi)) {
                capApplied = true
                rateNum = if (sign < 0) capBi.negate() else capBi
                rateDen = BPS_SCALE
            }
        }

        val effectiveRateBps = ExactIntegerMath.ratioToBpsHalfUp(rateNum, rateDen)
        val unitDeltaNum = BigInteger.valueOf(line.baseInputCostPerUnitMinor)
            .multiply(rateNum)
            .multiply(BigInteger.valueOf(line.reflectionRatioBps.toLong()))
        val unitDeltaDen = rateDen.multiply(BPS_SCALE)
        val unitDeltaMinor = ExactIntegerMath.divideRoundHalfUpLong(unitDeltaNum, unitDeltaDen)
        val totalLineAdjustmentMinor = Math.multiplyExact(unitDeltaMinor, spec.deliveredQty)

        val direction = when {
            unitDeltaMinor > 0L -> PriceLinkageTriggerDirection.UPWARD_ADJUSTMENT
            unitDeltaMinor < 0L -> PriceLinkageTriggerDirection.DOWNWARD_ADJUSTMENT
            else -> PriceLinkageTriggerDirection.NO_TRIGGER_WITHIN_BAND
        }

        return PriceLinkageLineResult(
            inputCode = line.inputCode,
            category = line.category,
            energyKind = line.energyKind,
            costShareBps = costShareBps,
            eligibleLine = true,
            lineIneligibilityReason = null,
            rawIndexChangeBps = rawChangeBps,
            effectiveAppliedRateBps = effectiveRateBps,
            capApplied = capApplied,
            triggerDirection = direction,
            unitDeltaMinor = unitDeltaMinor,
            totalLineAdjustmentMinor = totalLineAdjustmentMinor,
            indexProvenance = line.indexProvenance,
        )
    }
}
