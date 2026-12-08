package kr.ai.os.dark.wall

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule
import com.fasterxml.jackson.module.kotlin.registerKotlinModule
import java.math.BigDecimal
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.text.Normalizer
import java.time.Instant
import java.time.LocalDate
import java.util.TreeMap
import java.util.UUID

class DarkPackError(val code: String, override val message: String) : RuntimeException("$code: $message")

@JvmInline
value class DarkEntityId(val value: String) {
    init {
        if (value.isBlank() || value.length > 64) {
            throw DarkPackError("ERR_INVALID_ENTITY_ID", "Invalid entity_id: '$value'")
        }
    }
}

data class MinorAmount(
    val amountMinor: Long,
    val unitCode: String = "KRW",
    val unitScale: Short = 0,
) {
    init {
        if (unitCode.isBlank()) {
            throw DarkPackError("ERR_INVALID_UNIT", "Blank unit_code")
        }
        if (unitScale < 0 || unitScale > 18) {
            throw DarkPackError("ERR_INVALID_UNIT_SCALE", "unit_scale must be 0..18, got $unitScale")
        }
    }
}

/**
 * Exact non-integer decimal envelope: { "v": "<int64_str>", "scale": <0..18> }.
 * Strictly integer-backed with zero floating-point representation.
 */
data class ScaledDecimal(
    val v: Long,
    val scale: Short,
) {
    init {
        if (scale < 0 || scale > 18) {
            throw DarkPackError("ERR_INVALID_UNIT_SCALE", "ScaledDecimal scale must be 0..18, got $scale")
        }
    }

    fun toCanonicalMap(): Map<String, Any> = linkedMapOf(
        "v" to v.toString(),
        "scale" to scale.toInt(),
    )

    companion object {
        fun ofInt(value: Long): ScaledDecimal = ScaledDecimal(value, 0)

        fun parseExact(raw: String): ScaledDecimal {
            val trimmed = Normalizer.normalize(raw.trim(), Normalizer.Form.NFC).replace(",", "")
            if (trimmed.isEmpty()) {
                throw DarkPackError("ERR_INVALID_SCALED_DECIMAL", "Empty numeric string")
            }
            if (!Regex("""^[+-]?\d+(?:\.\d+)?$""").matches(trimmed)) {
                throw DarkPackError("ERR_INVALID_SCALED_DECIMAL", "Non-decimal or scientific notation rejected: '$raw'")
            }
            val dotIdx = trimmed.indexOf('.')
            if (dotIdx < 0) {
                return try {
                    ScaledDecimal(trimmed.toLong(), 0)
                } catch (e: NumberFormatException) {
                    throw DarkPackError("ERR_INT64_OVERFLOW", "ScaledDecimal integer exceeds Int64 range: '$raw'")
                }
            }
            val frac = trimmed.substring(dotIdx + 1)
            if (frac.length > 18) {
                throw DarkPackError("ERR_INVALID_UNIT_SCALE", "Scale exceeds 18 digits: '$raw'")
            }
            val unscaledStr = trimmed.substring(0, dotIdx) + frac
            val unscaled = try {
                unscaledStr.toLong()
            } catch (e: NumberFormatException) {
                throw DarkPackError("ERR_INT64_OVERFLOW", "ScaledDecimal unscaled digits exceed Int64 range: '$raw'")
            }
            return ScaledDecimal(unscaled, frac.length.toShort())
        }
    }
}

object ExactIntegerMath {
    private val TEN = BigInteger.TEN
    private val TWO = BigInteger.valueOf(2L)
    private val TEN_THOUSAND = BigInteger.valueOf(10_000L)

    fun pow10(exp: Int): BigInteger {
        if (exp < 0 || exp > 36) {
            throw DarkPackError("ERR_INVALID_UNIT_SCALE", "pow10 exponent out of range: $exp")
        }
        return TEN.pow(exp)
    }

    /**
     * Aligns two ScaledDecimals to their max scale and returns (aScaled, bScaled, commonScale).
     */
    fun alignScales(a: ScaledDecimal, b: ScaledDecimal): Triple<BigInteger, BigInteger, Short> {
        val targetScale = maxOf(a.scale.toInt(), b.scale.toInt())
        val aVal = BigInteger.valueOf(a.v).multiply(pow10(targetScale - a.scale.toInt()))
        val bVal = BigInteger.valueOf(b.v).multiply(pow10(targetScale - b.scale.toInt()))
        return Triple(aVal, bVal, targetScale.toShort())
    }

    /**
     * Exact symmetric HALF_UP integer division (ties round away from zero).
     */
    fun divideRoundHalfUp(numerator: BigInteger, denominator: BigInteger): BigInteger {
        if (denominator == BigInteger.ZERO) {
            throw DarkPackError("ERR_DIVISION_BY_ZERO", "Denominator must be non-zero")
        }
        val negative = (numerator.signum() < 0) xor (denominator.signum() < 0)
        val absNum = numerator.abs()
        val absDen = denominator.abs()
        val qr = absNum.divideAndRemainder(absDen)
        var q = qr[0]
        val r = qr[1]
        if (r.multiply(TWO) >= absDen) {
            q = q.add(BigInteger.ONE)
        }
        return if (negative) q.negate() else q
    }

    fun divideRoundHalfUpLong(numerator: BigInteger, denominator: BigInteger): Long {
        val result = divideRoundHalfUp(numerator, denominator)
        if (result < BigInteger.valueOf(Long.MIN_VALUE) || result > BigInteger.valueOf(Long.MAX_VALUE)) {
            throw DarkPackError("ERR_INT64_OVERFLOW", "Result exceeds Int64 range: $result")
        }
        return result.longValueExact()
    }

    /**
     * Exact basis points (10,000 bps = 100.00%) using symmetric HALF_UP rounding.
     */
    fun ratioToBpsHalfUp(numerator: BigInteger, denominator: BigInteger): Long =
        divideRoundHalfUpLong(numerator.multiply(TEN_THOUSAND), denominator)
}

object DarkCanonicalJson {
    val mapper: ObjectMapper = ObjectMapper()
        .registerKotlinModule()
        .registerModule(JavaTimeModule())

    fun normalizeNfc(s: String): String = Normalizer.normalize(s, Normalizer.Form.NFC)

    fun assertNoFloats(value: Any?, path: String = "$") {
        when (value) {
            null, is String, is Boolean, is Byte, is Short, is Int, is Long, is BigInteger -> Unit
            is Float, is Double, is BigDecimal ->
                throw DarkPackError("ERR_FLOAT_FORBIDDEN", "Floating-point number forbidden at $path: $value")
            is JsonNode -> {
                if (value.isFloatingPointNumber) {
                    throw DarkPackError("ERR_FLOAT_FORBIDDEN", "Floating-point JSON node forbidden at $path: $value")
                }
                if (value.isObject) {
                    value.fields().forEachRemaining { (k, v) -> assertNoFloats(v, "$path.$k") }
                } else if (value.isArray) {
                    value.forEachIndexed { idx, v -> assertNoFloats(v, "$path[$idx]") }
                }
            }
            is Map<*, *> -> value.forEach { (k, v) -> assertNoFloats(v, "$path.$k") }
            is Iterable<*> -> value.forEachIndexed { idx, v -> assertNoFloats(v, "$path[$idx]") }
            is Array<*> -> value.forEachIndexed { idx, v -> assertNoFloats(v, "$path[$idx]") }
            else -> Unit
        }
    }

    private fun canonicalize(value: Any?): Any? = when (value) {
        null -> null
        is String -> normalizeNfc(value)
        is Boolean, is Byte, is Short, is Int, is Long -> value
        is BigInteger -> value.toString()
        is ScaledDecimal -> value.toCanonicalMap()
        is Float, is Double, is BigDecimal ->
            throw DarkPackError("ERR_FLOAT_FORBIDDEN", "Floating-point value forbidden in canonical JSON: $value")
        is UUID -> value.toString()
        is Instant -> value.toString()
        is LocalDate -> value.toString()
        is Map<*, *> -> {
            val sorted = TreeMap<String, Any?>()
            for ((k, v) in value) {
                sorted[normalizeNfc(k.toString())] = canonicalize(v)
            }
            sorted
        }
        is Iterable<*> -> value.map { canonicalize(it) }
        is Array<*> -> value.map { canonicalize(it) }
        else -> normalizeNfc(value.toString())
    }

    fun serialize(value: Any?): String {
        assertNoFloats(value)
        val canon = canonicalize(value)
        return mapper.writeValueAsString(canon)
    }

    fun sha256Tagged(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(StandardCharsets.UTF_8))
        val hex = StringBuilder(digest.size * 2)
        for (b in digest) {
            hex.append(String.format("%02x", b))
        }
        return "sha256:$hex"
    }
}

/**
 * Mandatory law-version and as-of-date exam stamp carried by every dark-leaf calculator and exam.
 * Fails closed with ERR_DARK_LAW_VERSION_STALE whenever asOfDate > lawEffectiveThroughDate,
 * and ERR_DARK_LAW_VERSION_NOT_YET_EFFECTIVE whenever asOfDate < lawEffectiveFromDate.
 */
data class LawVersionStamp(
    val statuteId: String,
    val lawVersion: String,
    val asOfDate: LocalDate,
    val lawEffectiveFromDate: LocalDate,
    val lawEffectiveThroughDate: LocalDate,
    val sourceAuthority: String,
) {
    fun assertValidAndNotStale() {
        if (statuteId.isBlank() || lawVersion.isBlank() || sourceAuthority.isBlank()) {
            throw DarkPackError("ERR_DARK_LAW_VERSION_MISSING", "LawVersionStamp fields must be non-blank")
        }
        if (lawEffectiveThroughDate.isBefore(lawEffectiveFromDate)) {
            throw DarkPackError(
                "ERR_DARK_LAW_VERSION_INVALID_WINDOW",
                "lawEffectiveThroughDate ($lawEffectiveThroughDate) < lawEffectiveFromDate ($lawEffectiveFromDate)",
            )
        }
        if (asOfDate.isBefore(lawEffectiveFromDate)) {
            throw DarkPackError(
                "ERR_DARK_LAW_VERSION_NOT_YET_EFFECTIVE",
                "Law version '$lawVersion' ($statuteId) is not effective until $lawEffectiveFromDate; asOfDate=$asOfDate rejected fail-closed",
            )
        }
        if (asOfDate.isAfter(lawEffectiveThroughDate)) {
            throw DarkPackError(
                "ERR_DARK_LAW_VERSION_STALE",
                "Law version '$lawVersion' ($statuteId) expired on $lawEffectiveThroughDate; asOfDate=$asOfDate rejected fail-closed",
            )
        }
    }

    fun toCanonicalMap(): Map<String, Any> = linkedMapOf(
        "statute_id" to statuteId,
        "law_version" to lawVersion,
        "as_of_date" to asOfDate.toString(),
        "law_effective_from_date" to lawEffectiveFromDate.toString(),
        "law_effective_through_date" to lawEffectiveThroughDate.toString(),
        "source_authority" to sourceAuthority,
    )
}

enum class DarkLeafActivationState {
    DISABLED_VERIFIED,
    SHADOW_CLEAN_ROOM_EVAL,
    LIVE,
}

/**
 * Explicit F-11 / A-04 pre-LIVE promotion gate metadata:
 * requires >= 50 blind traps in OS-sealed-evals + blind human-expert sampling (N=30 pre-LIVE / 15 quarterly).
 */
data class PreLiveGateMetadata(
    val gateIds: List<String> = listOf("F-11", "A-04"),
    val requiredMinBlindTraps: Int = 50,
    val requiredPreLiveHumanSampleN: Int = 30,
    val requiredQuarterlyHumanSampleN: Int = 15,
    val sealedEvalRepoRef: String = "jaemunpark-source/OS-sealed-evals",
    val observedBlindTrapsPassed: Int = 0,
    val observedPreLiveHumanSampleN: Int = 0,
    val observedQuarterlyHumanSampleN: Int = 0,
    val founderAndStatutorySignOff: Boolean = false,
) {
    init {
        if (requiredMinBlindTraps < 50) {
            throw DarkPackError("ERR_PRE_LIVE_GATE_FLOOR_WEAKENED", "requiredMinBlindTraps must be >= 50")
        }
        if (requiredPreLiveHumanSampleN < 30) {
            throw DarkPackError("ERR_PRE_LIVE_GATE_FLOOR_WEAKENED", "requiredPreLiveHumanSampleN must be >= 30")
        }
        if (requiredQuarterlyHumanSampleN < 15) {
            throw DarkPackError("ERR_PRE_LIVE_GATE_FLOOR_WEAKENED", "requiredQuarterlyHumanSampleN must be >= 15")
        }
    }

    fun isEligibleForLive(): Boolean =
        observedBlindTrapsPassed >= requiredMinBlindTraps &&
            observedPreLiveHumanSampleN >= requiredPreLiveHumanSampleN &&
            founderAndStatutorySignOff

    fun toCanonicalMap(): Map<String, Any> = linkedMapOf(
        "gate_ids" to gateIds,
        "required_min_blind_traps" to requiredMinBlindTraps,
        "required_pre_live_human_sample_n" to requiredPreLiveHumanSampleN,
        "required_quarterly_human_sample_n" to requiredQuarterlyHumanSampleN,
        "sealed_eval_repo_ref" to sealedEvalRepoRef,
        "observed_blind_traps_passed" to observedBlindTrapsPassed,
        "observed_pre_live_human_sample_n" to observedPreLiveHumanSampleN,
        "observed_quarterly_human_sample_n" to observedQuarterlyHumanSampleN,
        "founder_and_statutory_sign_off" to founderAndStatutorySignOff,
    )
}

data class DarkLeafRuntimePolicy(
    val leafId: String,
    val activationState: DarkLeafActivationState = DarkLeafActivationState.DISABLED_VERIFIED,
    val preLiveGate: PreLiveGateMetadata = PreLiveGateMetadata(),
)

/**
 * Port representing any optional model invocation inside dark-packs.
 * Both R3-02 and R3-09 are 100% deterministic Kotlin/JVM engines and invoke 0 models;
 * injecting this port lets DISABLED_VERIFIED refusal tests prove 0 model calls mechanically.
 */
interface DarkModelInvocationPort {
    fun invokeModel(leafId: String, promptPayload: String): String
}

object DeterministicZeroModelPort : DarkModelInvocationPort {
    override fun invokeModel(leafId: String, promptPayload: String): String {
        throw DarkPackError(
            "ERR_DARK_LEAF_MODEL_CALL_FORBIDDEN",
            "Deterministic dark leaf '$leafId' must not invoke external or local AI models",
        )
    }
}

object DarkLeafRuntimeGuard {
    fun assertRunnable(policy: DarkLeafRuntimePolicy, lawStamp: LawVersionStamp) {
        when (policy.activationState) {
            DarkLeafActivationState.DISABLED_VERIFIED ->
                throw DarkPackError(
                    "ERR_DARK_LEAF_DISABLED_VERIFIED",
                    "Dark leaf '${policy.leafId}' is DISABLED_VERIFIED; execution refused fail-closed (0 DB writes, 0 model calls)",
                )
            DarkLeafActivationState.LIVE -> {
                if (!policy.preLiveGate.isEligibleForLive()) {
                    throw DarkPackError(
                        "ERR_DARK_LEAF_PRE_LIVE_GATE_UNMET",
                        "Dark leaf '${policy.leafId}' cannot run LIVE without F-11/A-04 gates " +
                            "(blindTraps=${policy.preLiveGate.observedBlindTrapsPassed}/${policy.preLiveGate.requiredMinBlindTraps}, " +
                            "humanSampleN=${policy.preLiveGate.observedPreLiveHumanSampleN}/${policy.preLiveGate.requiredPreLiveHumanSampleN}, " +
                            "signOff=${policy.preLiveGate.founderAndStatutorySignOff})",
                    )
                }
            }
            DarkLeafActivationState.SHADOW_CLEAN_ROOM_EVAL -> Unit
        }
        lawStamp.assertValidAndNotStale()
    }
}
