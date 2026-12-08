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
    init {
        CreditInfoActFence.assertNoForbiddenScoringText(metricName, "FactualDistressFlag.metricName")
        CreditInfoActFence.assertNoForbiddenScoringText(factualSummaryKo, "FactualDistressFlag.factualSummaryKo")
        val expectedMetric = ALLOWED_METRIC_NAMES_BY_CODE.getValue(code)
        if (metricName != expectedMetric) {
            throw DarkPackError(
                "ERR_CREDIT_INFO_ACT_FORBIDDEN_METRIC",
                "FactualDistressFlag($code) only allows factual metricName='$expectedMetric', got '$metricName'",
            )
        }
    }

    fun toCanonicalMap(): Map<String, Any?> = linkedMapOf(
        "code" to code.name,
        "source_system" to sourceSystem,
        "observed_date" to observedDate.toString(),
        "metric_name" to metricName,
        "metric_value_minor" to metricValueMinor,
        "evidence_ref" to evidenceRef,
        "factual_summary_ko" to factualSummaryKo,
    )

    companion object {
        val ALLOWED_METRIC_NAMES_BY_CODE: Map<FactualDistressFlagCode, String> = mapOf(
            FactualDistressFlagCode.CONSECUTIVE_OPERATING_LOSS_2Y to "consecutive_operating_loss_years",
            FactualDistressFlagCode.CAPITAL_IMPAIRMENT_PCT_BPS to "capital_impairment_pct_bps",
            FactualDistressFlagCode.GOING_CONCERN_AUDIT_NOTE to "audit_opinion_going_concern",
            FactualDistressFlagCode.REHABILITATION_COMMENCEMENT_NOTICE to "scourt_board_gubun",
            FactualDistressFlagCode.NTS_CLOSURE_OR_SUSPENSION to "nts_status_code_num",
        )
        val ALLOWED_METRIC_NAMES: Set<String> = ALLOWED_METRIC_NAMES_BY_CODE.values.toSet()
    }
}

/**
 * Hard legal fence enforcing Credit Information Act §§2, 6 and single-tenant enclave isolation.
 */
object CreditInfoActFence {
    private val FORBIDDEN_COMPOUND_OR_KO_RX = Regex(
        """(?:credit[_\-\s]?(?:score|rating|grade)|default[_\-\s]?probability|probability[_\-\s]?of[_\-\s]?default|pd[_\-\s]?bps|risk[_\-\s]?(?:score|grade|rating)|composite[_\-\s]?score|pooled[_\-\s]?score|cross[_\-\s]?tenant|bureau[_\-\s]?score|신용점수|신용등급|신용평점|부도확률)""",
        RegexOption.IGNORE_CASE,
    )
    private val FORBIDDEN_FIELD_RX = Regex(
        """(?:credit[_\-\s]?(?:score|rating|grade)|default[_\-\s]?probability|probability[_\-\s]?of[_\-\s]?default|pd[_\-\s]?bps|risk[_\-\s]?(?:score|grade|rating)|composite[_\-\s]?score|pooled[_\-\s]?score|cross[_\-\s]?tenant|bureau[_\-\s]?score|신용점수|신용등급|신용평점|부도확률|(?:^|[_\-\s])(?:grade|rating)(?:$|[_\-\s]))""",
        RegexOption.IGNORE_CASE,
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

    fun assertNoForbiddenScoringText(text: String, path: String) {
        val norm = DarkCanonicalJson.normalizeNfc(text)
        if (FORBIDDEN_FIELD_RX.containsMatchIn(norm)) {
            throw DarkPackError(
                "ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD",
                "Credit Information Act §§2, 6 fence blocked forbidden scoring/grading term in '$path': '$text'",
            )
        }
    }

    fun assertNoCreditScoreOrGradeFields(value: Any?, path: String = "$") {
        when (value) {
            is Map<*, *> -> {
                for ((k, v) in value) {
                    val keyNorm = DarkCanonicalJson.normalizeNfc(k.toString())
                    if (FORBIDDEN_FIELD_RX.containsMatchIn(keyNorm)) {
                        throw DarkPackError(
                            "ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD",
                            "Credit Information Act §§2, 6 fence blocked forbidden scoring/grading field '$k' at $path",
                        )
                    }
                    if (keyNorm == "metric_name" || keyNorm == "metricName") {
                        val metricStr = v as? String ?: throw DarkPackError(
                            "ERR_CREDIT_INFO_ACT_FORBIDDEN_METRIC",
                            "Credit Information Act §§2, 6 fence requires allowlisted string metric_name at $path.$k",
                        )
                        assertNoForbiddenScoringText(metricStr, "$path.$k")
                        if (metricStr !in FactualDistressFlag.ALLOWED_METRIC_NAMES) {
                            throw DarkPackError(
                                "ERR_CREDIT_INFO_ACT_FORBIDDEN_METRIC",
                                "Credit Information Act §§2, 6 fence blocked unallowlisted metric_name '$metricStr' at $path.$k",
                            )
                        }
                    } else if (keyNorm == "factual_summary_ko" || keyNorm == "factualSummaryKo") {
                        if (v is String) {
                            assertNoForbiddenScoringText(v, "$path.$k")
                        }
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
            is String -> {
                val norm = DarkCanonicalJson.normalizeNfc(value)
                if (FORBIDDEN_COMPOUND_OR_KO_RX.containsMatchIn(norm)) {
                    throw DarkPackError(
                        "ERR_CREDIT_INFO_ACT_FORBIDDEN_FIELD",
                        "Credit Information Act §§2, 6 fence blocked forbidden scoring/grading value at $path: '$value'",
                    )
                }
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
