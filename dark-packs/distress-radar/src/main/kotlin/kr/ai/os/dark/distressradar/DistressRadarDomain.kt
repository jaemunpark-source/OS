package kr.ai.os.dark.distressradar

import kr.ai.os.dark.wall.DarkCanonicalJson
import kr.ai.os.dark.wall.DarkEntityId
import kr.ai.os.dark.wall.DarkPackError
import kr.ai.os.dark.wall.LawVersionStamp
import kr.ai.os.dark.wall.PreLiveGateMetadata
import java.time.LocalDate
import java.util.UUID

/**
 * Closed set of RAW FACTUAL counterparty distress flags ONLY.
 * Strictly zero proprietary credit score, credit grade, default probability, or pooled score
 * (Credit Information Use and Protection Act §§2, 6).
 */
enum class FactualDistressFlagCode {
    CONSECUTIVE_OPERATING_LOSS_2Y,
    CAPITAL_IMPAIRMENT_PCT_BPS,
    GOING_CONCERN_AUDIT_NOTE,
    REHABILITATION_COMMENCEMENT_NOTICE,
    NTS_CLOSURE_OR_SUSPENSION,
}

data class FactualDistressFlag(
    val code: FactualDistressFlagCode,
    val sourceSystem: String,
    val observedDate: LocalDate,
    val metricName: String,
    val metricValueMinor: Long?,
    val evidenceRef: String,
    val factualSummaryKo: String,
) {
    fun toCanonicalMap(): Map<String, Any?> = linkedMapOf(
        "code" to code.name,
        "source_system" to sourceSystem,
        "observed_date" to observedDate.toString(),
        "metric_name" to metricName,
        "metric_value_minor" to metricValueMinor,
        "evidence_ref" to evidenceRef,
        "factual_summary_ko" to factualSummaryKo,
    )
}

/**
 * Hard legal fence enforcing Credit Information Act §§2, 6 and single-tenant enclave isolation.
 */
object CreditInfoActFence {
    private val FORBIDDEN_FIELD_TOKENS = setOf(
        "credit_score",
        "credit_rating",
        "credit_grade",
        "grade",
        "rating",
        "default_probability",
        "probability_of_default",
        "pd_bps",
        "risk_score",
        "risk_grade",
        "composite_score",
        "pooled_score",
        "cross_tenant",
        "bureau_score",
    )

    fun assertSingleTenantEnclave(enclaveEntityId: DarkEntityId, targetEntityIds: Collection<DarkEntityId>) {
        val foreign = targetEntityIds.filter { it != enclaveEntityId }.distinct()
        if (foreign.isNotEmpty()) {
            throw DarkPackError(
                "ERR_CROSS_TENANT_POOLING_FORBIDDEN",
                "Distress radar is strictly single-tenant inside enclave '${enclaveEntityId.value}'; rejected foreign entities: ${foreign.map { it.value }}",
            )
        }
    }

    fun assertNoCreditScoreOrGradeFields(value: Any?, path: String = "$") {
        when (value) {
            is Map<*, *> -> {
                for ((k, v) in value) {
                    val keyLower = DarkCanonicalJson.normalizeNfc(k.toString()).lowercase()
                    if (keyLower in FORBIDDEN_FIELD_TOKENS || FORBIDDEN_FIELD_TOKENS.any { keyLower.contains(it) }) {
                        throw DarkPackError(
                            "ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD",
                            "Credit Information Act §§2, 6 fence blocked forbidden scoring/grading field '$k' at $path",
                        )
                    }
                    assertNoCreditScoreOrGradeFields(v, "$path.$k")
                }
            }
            is Iterable<*> -> value.forEachIndexed { idx, item ->
                assertNoCreditScoreOrGradeFields(item, "$path[$idx]")
            }
            is Array<*> -> value.forEachIndexed { idx, item ->
                assertNoCreditScoreOrGradeFields(item, "$path[$idx]")
            }
            else -> Unit
        }
    }
}

data class CounterpartyRadarTarget(
    val entityId: DarkEntityId,
    val partyId: String,
    val canonicalName: String,
    val bizRegNo: String? = null,
    val dartCorpCode: String? = null,
) {
    init {
        if (partyId.isBlank() || canonicalName.isBlank()) {
            throw DarkPackError("ERR_INVALID_COUNTERPARTY_TARGET", "partyId and canonicalName must be non-blank")
        }
    }
}

data class FactualDistressAlertPacket(
    val alertId: UUID,
    val entityId: DarkEntityId,
    val counterpartyPartyId: String,
    val canonicalName: String,
    val bizRegNo: String?,
    val dartCorpCode: String?,
    val lawStamp: LawVersionStamp,
    val preLiveGate: PreLiveGateMetadata,
    val maxRceptDt: LocalDate?,
    val excludedFutureLookaheadCount: Int,
    val flags: List<FactualDistressFlag>,
    val evidenceSources: List<String>,
    val canonicalAlertSha256: String,
) {
    val singleTenantEnclaveOnly: Boolean = true
    val rawFactualFlagsOnly: Boolean = true

    init {
        if (maxRceptDt != null && maxRceptDt.isAfter(lawStamp.asOfDate)) {
            throw DarkPackError(
                "ERR_PIT_FUTURE_LOOKAHEAD_VIOLATION",
                "maxRceptDt ($maxRceptDt) exceeds asOfDate (${lawStamp.asOfDate})",
            )
        }
        for (flag in flags) {
            if (flag.observedDate.isAfter(lawStamp.asOfDate)) {
                throw DarkPackError(
                    "ERR_PIT_FUTURE_LOOKAHEAD_VIOLATION",
                    "Flag ${flag.code} observedDate (${flag.observedDate}) exceeds asOfDate (${lawStamp.asOfDate})",
                )
            }
        }
        CreditInfoActFence.assertNoCreditScoreOrGradeFields(toCanonicalMap())
    }

    fun toCanonicalMap(): Map<String, Any?> = linkedMapOf(
        "alert_id" to alertId.toString(),
        "entity_id" to entityId.value,
        "counterparty_party_id" to counterpartyPartyId,
        "canonical_name" to canonicalName,
        "biz_reg_no" to bizRegNo,
        "dart_corp_code" to dartCorpCode,
        "law_stamp" to lawStamp.toCanonicalMap(),
        "pre_live_gate" to preLiveGate.toCanonicalMap(),
        "max_rcept_dt" to maxRceptDt?.toString(),
        "excluded_future_lookahead_count" to excludedFutureLookaheadCount,
        "single_tenant_enclave_only" to singleTenantEnclaveOnly,
        "raw_factual_flags_only" to rawFactualFlagsOnly,
        "factual_flags" to flags.map { it.toCanonicalMap() },
        "evidence_sources" to evidenceSources,
    )
}
