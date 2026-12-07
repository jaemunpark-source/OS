package kr.ai.os.core

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule
import com.fasterxml.jackson.module.kotlin.registerKotlinModule
import java.math.BigDecimal
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.text.Normalizer
import java.time.Instant
import java.time.LocalDate
import java.util.TreeMap
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

class Layer0Error(val code: String, override val message: String) : RuntimeException("$code: $message")

@JvmInline
value class EntityId(val value: String) {
    init {
        if (value.isBlank() || value.length > 64) {
            throw Layer0Error("ERR_INVALID_ENTITY_ID", "Invalid entity_id: '$value'")
        }
    }
}

@JvmInline
value class PeriodId(val value: String) {
    init {
        if (!PERIOD_REGEX.matches(value)) {
            throw Layer0Error("ERR_INVALID_ATTRIBUTED_PERIOD", "Invalid attributed_period: '$value'")
        }
    }

    companion object {
        val PERIOD_REGEX = Regex("^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$")
    }
}

/**
 * Exact integer minor-unit monetary or quantity value. Floating-point money is permanently forbidden.
 */
data class MinorAmount(
    val amountMinor: Long,
    val unitCode: String = "KRW",
    val unitScale: Short = 0,
) {
    init {
        if (unitCode.isBlank()) throw Layer0Error("ERR_INVALID_UNIT", "Blank unit_code")
        if (unitScale < 0 || unitScale > 18) {
            throw Layer0Error("ERR_INVALID_UNIT_SCALE", "unit_scale must be 0..18, got $unitScale")
        }
    }
}

/**
 * Exact non-integer ratio envelope: { "v": "<int64_str>", "scale": <0..18> }.
 */
data class ScaledDecimal(
    val v: Long,
    val scale: Short,
) {
    init {
        if (scale < 0 || scale > 18) {
            throw Layer0Error("ERR_INVALID_UNIT_SCALE", "ScaledDecimal scale must be 0..18, got $scale")
        }
    }

    fun toCanonicalMap(): Map<String, Any> = mapOf("v" to v.toString(), "scale" to scale.toInt())
}

enum class OriginTaint {
    INTERNAL_TRUSTED,
    EXTERNAL_ORACLE_VERIFIED,
    EXTERNAL_UNTRUSTED,
}

/**
 * Compiled 17-channel intake allow-list matching Spec 4A v5.2 §4.5 and PostgreSQL CHECK constraints.
 */
enum class SourceChannel(val originTaint: OriginTaint) {
    MANUAL_FORM(OriginTaint.INTERNAL_TRUSTED),
    ERP_REPLAY(OriginTaint.INTERNAL_TRUSTED),

    BANK_FEED(OriginTaint.EXTERNAL_ORACLE_VERIFIED),
    TAX_FEED(OriginTaint.EXTERNAL_ORACLE_VERIFIED),
    INTER_ENTITY_ATTEST(OriginTaint.EXTERNAL_ORACLE_VERIFIED),
    MESSENGER_ATTEST(OriginTaint.EXTERNAL_ORACLE_VERIFIED),
    ESIGN_BILATERAL(OriginTaint.EXTERNAL_ORACLE_VERIFIED),
    OFFICIAL_NUMERIC_ORACLE_API(OriginTaint.EXTERNAL_ORACLE_VERIFIED),

    DOC_UPLOAD(OriginTaint.EXTERNAL_UNTRUSTED),
    PDF_UPLOAD(OriginTaint.EXTERNAL_UNTRUSTED),
    CAD_OBJECT(OriginTaint.EXTERNAL_UNTRUSTED),
    CHAT_FORWARD(OriginTaint.EXTERNAL_UNTRUSTED),
    EMAIL_FORWARD(OriginTaint.EXTERNAL_UNTRUSTED),
    VOICE_NOTE(OriginTaint.EXTERNAL_UNTRUSTED),
    PORTAL_UPLOAD(OriginTaint.EXTERNAL_UNTRUSTED),
    PUBLIC_WEB_CRAWL_FEED(OriginTaint.EXTERNAL_UNTRUSTED),
    EXTERNAL_SYSTEM_SNAPSHOT_READ(OriginTaint.EXTERNAL_UNTRUSTED);

    companion object {
        fun parseStrict(raw: String, claimedTaint: OriginTaint? = null): SourceChannel {
            val channel = entries.firstOrNull { it.name == raw }
                ?: throw Layer0Error("ERR_UNAUTHORIZED_INTAKE_CHANNEL", "Channel '$raw' not in compiled 17-channel allow-list")
            if (claimedTaint != null && claimedTaint != channel.originTaint) {
                throw Layer0Error(
                    "ERR_TAINT_DOWNGRADE_FORBIDDEN",
                    "Channel '$raw' requires ${channel.originTaint}, got $claimedTaint",
                )
            }
            return channel
        }
    }
}

enum class ActorKind { HUMAN, AGENT, SYSTEM_SCHEDULER, SYSTEM_ATTESTATION_VERIFIER, SYSTEM_NOTARY }

enum class OriginSurface { APPROVAL_DESK_R5, STAFF_WORKSPACE_R6, PACK_JOB }

data class ActorRef(
    val actorKind: ActorKind,
    val actorId: String,
    val seatId: String? = null,
    val personTokenId: String? = null,
    val principalKeyId: String? = null,
    val agentId: String? = null,
    val sponsorSeatId: String? = null,
    val hw2faVerified: Boolean = false,
) {
    fun toCanonicalMap(): Map<String, Any?> = linkedMapOf(
        "actor_kind" to actorKind.name,
        "actor_id" to actorId,
        "seat_id" to seatId,
        "person_token_id" to personTokenId,
        "principal_key_id" to principalKeyId,
        "agent_id" to agentId,
        "sponsor_seat_id" to sponsorSeatId,
    )
}

data class TaintEnvelope(
    val origin: OriginTaint = OriginTaint.INTERNAL_TRUSTED,
    val verified: Boolean = true,
    val fenceTags: List<String> = emptyList(),
    val overlayIds: List<String> = emptyList(),
    val crosswalkState: Int = 1,
) {
    fun toCanonicalMap(): Map<String, Any?> = linkedMapOf(
        "origin" to origin.name,
        "verified" to verified,
        "fence_tags" to fenceTags.sorted(),
        "overlay_ids" to overlayIds.sorted(),
        "crosswalk_state" to crosswalkState,
    )
}

data class LedgerLegInput(
    val bookId: String = "STATUTORY",
    val compartmentId: String = "DEFAULT",
    val resourceClass: String = "CURRENCY",
    val itemId: String = "",
    val lotId: String = "",
    val accountOrBinId: String,
    val stockStatus: String = "N_A",
    val amount: MinorAmount,
    val functionalCurrency: String = "KRW",
    val functionalAmount: Long = amount.amountMinor,
    val partyId: String? = null,
    val orderOrProjectId: String? = null,
    val orgUnitId: String? = null,
    val costCenterId: String? = null,
    val allowNegativeBin: Boolean = false,
    val isExternalCustody: Boolean = false,
    val isCashLeg: Boolean = false,
    val anchorRefIdx: Short? = null,
)

data class EvidenceInput(
    val evidenceId: UUID = UUID.randomUUID(),
    val compartmentId: String = "DEFAULT",
    val sourceChannel: String,
    val claimedTaint: OriginTaint? = null,
    val plaintextSha256: String,
    val ciphertextSha256: String,
    val storageUri: String,
    val encryptionKeyTokenId: String,
    val piiVaultRefs: List<String> = emptyList(),
    val documentLinkUri: String? = null,
    val retentionUntilOn: LocalDate? = null,
)

data class SubmitBundle(
    val bundleId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val actor: ActorRef,
    val chainId: String = "default",
    val packId: String = "sys.core",
    val moduleId: String = "CORE",
    val recordType: String = "sys.record",
    val recordId: UUID = UUID.randomUUID(),
    val occurredOn: LocalDate,
    val attributedPeriod: PeriodId,
    val bookId: String = "STATUTORY",
    val compartmentId: String = "DEFAULT",
    val status: String = "POSTED",
    val payload: Map<String, Any?> = emptyMap(),
    val freeTextSlots: Map<String, String> = emptyMap(),
    val piiSubjectTokens: List<String> = emptyList(),
    val legs: List<LedgerLegInput> = emptyList(),
    val evidence: List<EvidenceInput> = emptyList(),
    val taint: TaintEnvelope = TaintEnvelope(),
    val originSurface: OriginSurface = OriginSurface.PACK_JOB,
    val stageAsProposal: Boolean = false,
    val batchGroupKey: String? = null,
    val exposureMinor: Long = 0L,
    val currencyCode: String = "KRW",
    val expectedVersion: Int? = null,
    val targetRef: UUID? = null,
    val uiLaneLabel: String = "DIRECT",
    val requires2fa: Boolean = false,
    val isBindingExternalContract: Boolean = false,
    val isSpotOverride: Boolean = false,
    val isUnwindCard: Boolean = false,
    val hasC05Conflict: Boolean = false,
    val violationFlags: List<String> = emptyList(),
    val requiredHighRiskAcks: List<String> = emptyList(),
    val queueOutboxExportKey: String? = null,
    val queueOutboxChannel: String? = null,
    val modelOrigin: String = "NONE",
    val modelSnapshotId: String = "NONE",
    val networkState: String = "ROOM1_ZERO_EGRESS",
    val paymentInitiationRequested: Boolean = false,
    val governingContractSignedOn: LocalDate? = null,
    val nowUtc: Instant? = null,
)

object CanonicalJson {
    val mapper: ObjectMapper = ObjectMapper()
        .registerKotlinModule()
        .registerModule(JavaTimeModule())

    private val SURVEILLANCE_KEYS = setOf(
        "dwell_ms", "review_seconds", "click_latency", "click_latency_ms",
        "scroll_pct", "screen_time", "screen_time_ms", "keystroke_count", "mouse_moves",
    )

    private val BANNED_CN_MODEL_TOKENS = listOf(
        "qwen", "glm", "deepseek", "kimi", "moonshot", "baichuan", "yi-", "minimax", "doubao", "ernie",
    )

    private val RAW_PII_PATTERN = Regex(
        """\b\d{6}-[1-4]\d{6}\b|\b01[016789]-\d{3,4}-\d{4}\b""",
    )

    fun normalizeNfc(s: String): String = Normalizer.normalize(s, Normalizer.Form.NFC)

    fun assertNotBannedModel(modelOrigin: String, modelSnapshotId: String = "NONE") {
        val orig = modelOrigin.uppercase()
        val snap = modelSnapshotId.lowercase()
        if (orig == "CN" || BANNED_CN_MODEL_TOKENS.any { orig.lowercase().contains(it) || snap.contains(it) }) {
            throw Layer0Error("ERR_CN_MODEL_BANNED", "Banned model origin/lineage rejected: $modelOrigin / $modelSnapshotId")
        }
    }

    fun assertNoFloats(value: Any?, path: String = "$") {
        when (value) {
            null, is String, is Boolean, is Byte, is Short, is Int, is Long -> Unit
            is Float, is Double, is BigDecimal ->
                throw Layer0Error("ERR_FLOAT_FORBIDDEN", "Floating-point number forbidden at $path: $value")
            is Map<*, *> -> value.forEach { (k, v) -> assertNoFloats(v, "$path.$k") }
            is Iterable<*> -> value.forEachIndexed { idx, v -> assertNoFloats(v, "$path[$idx]") }
            is Array<*> -> value.forEachIndexed { idx, v -> assertNoFloats(v, "$path[$idx]") }
            is JsonNode -> {
                if (value.isFloatingPointNumber) {
                    throw Layer0Error("ERR_FLOAT_FORBIDDEN", "Floating-point JSON node forbidden at $path: $value")
                }
                if (value.isObject) {
                    value.fields().forEachRemaining { (k, v) -> assertNoFloats(v, "$path.$k") }
                } else if (value.isArray) {
                    value.forEachIndexed { idx, v -> assertNoFloats(v, "$path[$idx]") }
                }
            }
            else -> Unit
        }
    }

    fun assertNoSurveillanceKeys(value: Any?, path: String = "$") {
        when (value) {
            is Map<*, *> -> value.forEach { (k, v) ->
                val ks = normalizeNfc(k.toString()).lowercase()
                if (ks in SURVEILLANCE_KEYS || ks.startsWith("keystroke_")) {
                    throw Layer0Error("ERR_SURVEILLANCE_KEY_FORBIDDEN", "Forbidden surveillance key '$ks' at $path")
                }
                assertNoSurveillanceKeys(v, "$path.$ks")
            }
            is Iterable<*> -> value.forEachIndexed { idx, v -> assertNoSurveillanceKeys(v, "$path[$idx]") }
            is Array<*> -> value.forEachIndexed { idx, v -> assertNoSurveillanceKeys(v, "$path[$idx]") }
            else -> Unit
        }
    }

    fun assertStructuredPayloadOnly(value: Any?, path: String = "$") {
        when (value) {
            is String -> {
                val norm = normalizeNfc(value)
                if (RAW_PII_PATTERN.containsMatchIn(norm)) {
                    throw Layer0Error("ERR_RAW_PII_IN_LEDGER", "Raw personal identifier detected in payload at $path")
                }
                if (norm.length > 64) {
                    throw Layer0Error(
                        "ERR_FREE_TEXT_MUST_USE_ENVELOPE",
                        "Prose >64 chars forbidden in payload_json at $path (len=${norm.length})",
                    )
                }
            }
            is Map<*, *> -> value.forEach { (k, v) -> assertStructuredPayloadOnly(v, "$path.$k") }
            is Iterable<*> -> value.forEachIndexed { idx, v -> assertStructuredPayloadOnly(v, "$path[$idx]") }
            is Array<*> -> value.forEachIndexed { idx, v -> assertStructuredPayloadOnly(v, "$path[$idx]") }
            else -> Unit
        }
    }

    private fun canonicalize(value: Any?): Any? = when (value) {
        null -> null
        is String -> normalizeNfc(value)
        is Boolean, is Byte, is Short, is Int, is Long -> value
        is Float, is Double, is BigDecimal ->
            throw Layer0Error("ERR_FLOAT_FORBIDDEN", "Floating-point value forbidden in canonical JSON: $value")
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

    fun sha256Bytes(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    fun sha256Tagged(text: String): String = sha256Tagged(text.toByteArray(StandardCharsets.UTF_8))

    fun sha256Tagged(bytes: ByteArray): String {
        val digest = sha256Bytes(bytes)
        val hex = StringBuilder(digest.size * 2)
        for (b in digest) {
            hex.append(String.format("%02x", b))
        }
        return "sha256:$hex"
    }

    fun advisoryKeyInt64(namespace: String, value: String): Long {
        val digest = sha256Bytes("$namespace:$value".toByteArray(StandardCharsets.UTF_8))
        var result = 0L
        for (i in 0 until 8) {
            result = (result shl 8) or (digest[i].toLong() and 0xffL)
        }
        return result
    }

    private fun hash16(text: String): ByteArray =
        sha256Bytes(normalizeNfc(text).toByteArray(StandardCharsets.UTF_8)).copyOfRange(0, 16)

    private fun uuidLeBytes(id: UUID): ByteArray {
        val buf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        buf.putLong(id.mostSignificantBits)
        buf.putLong(id.leastSignificantBits)
        return buf.array()
    }

    fun computeEventZkLeaf(
        entityId: String,
        eventId: UUID,
        recordedSeq: Long,
        occurredOn: LocalDate,
        governingContractSignedOn: LocalDate?,
        attributedPeriod: String,
        bookId: String,
        recordType: String,
        contentSha256: String,
    ): ByteArray {
        val contentHex = contentSha256.substringAfter(":")
        val contentBytes = ByteArray(contentHex.length / 2) { idx ->
            contentHex.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
        }
        val fixed = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
            .putLong(recordedSeq)
            .putInt(occurredOn.toEpochDay().toInt())
            .putInt(governingContractSignedOn?.toEpochDay()?.toInt() ?: 0)
            .array()
        val msg = "\u0000EV".toByteArray(StandardCharsets.US_ASCII) +
            hash16(entityId) +
            uuidLeBytes(eventId) +
            fixed +
            hash16(attributedPeriod) +
            hash16(bookId) +
            hash16(recordType) +
            contentBytes
        return sha256Bytes(msg)
    }

    fun computeLegZkLeaf(
        entityId: String,
        legId: UUID,
        eventId: UUID,
        recordedSeq: Long,
        occurredOn: LocalDate,
        attributedPeriod: String,
        bookId: String,
        accountOrBinId: String,
        unitCode: String,
        unitScale: Short,
        txnAmount: Long,
        functionalAmount: Long,
        anchorRefIdx: Short?,
    ): ByteArray {
        val fixed = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
            .putLong(recordedSeq)
            .putInt(occurredOn.toEpochDay().toInt())
            .putLong(txnAmount)
            .putLong(functionalAmount)
            .putShort(unitScale)
            .putShort(anchorRefIdx ?: (-1).toShort())
            .array()
        val msg = "\u0000LG".toByteArray(StandardCharsets.US_ASCII) +
            hash16(entityId) +
            uuidLeBytes(legId) +
            uuidLeBytes(eventId) +
            fixed +
            hash16(attributedPeriod) +
            hash16(bookId) +
            hash16(accountOrBinId) +
            hash16(unitCode)
        return sha256Bytes(msg)
    }
}

/**
 * Closed-set zero-PII OutboundTelemetryEnvelopeV1 validator (Spec 4E v1).
 */
object TelemetryValidator {
    private val ALLOWED_KINDS_DAY1 = setOf(
        "INFRA_HEALTH", "STATUTORY_RULE_COVERAGE", "UNMAPPED_STATUTORY_CLASS",
        "REPLAY_STATUS", "FIRM_AGGREGATE_CARD_LOAD",
    )
    private val COUNSEL_GATED_KINDS = setOf("AGGREGATE_MODULE_QUALITY_RATE")
    private val ALLOWED_TOP_KEYS = setOf(
        "schema_version", "tenant_opaque_hash", "window_utc_hour", "event_kind",
        "pack_clause_code", "error_code", "run_count", "pass_count", "fail_count",
        "p95_latency_ms", "input_tokens", "output_tokens", "firm_daily_card_count",
        "bucket_scope", "distinct_approver_bucket", "aggregate_edit_rate_bps",
    )
    private val FORBIDDEN_KEY_SUBSTRINGS = listOf(
        "name", "person", "user", "seat", "employee", "party", "vendor", "customer",
        "counterparty", "owner", "ceo", "rrn", "frn", "biz_reg", "account", "bank",
        "phone", "email", "kakao", "memo", "note", "text", "prose", "rule_expr", "sql",
        "won", "krw", "usd", "amount", "price", "cost", "margin", "rebate", "discount",
        "balance", "tolerance", "threshold", "dwell", "review_sec", "click", "scroll",
        "screen_time", "keystroke", "latency_human",
    )
    private val TENANT_HASH_RE = Regex("""^tnt_[a-f0-9]{16,32}$""")
    private val CLAUSE_CODE_RE = Regex("""^[A-Z0-9][A-Z0-9_-]{2,47}$""")
    private val HANGUL_RE = Regex("""[\uac00-\ud7a3\u3131-\u318e]""")
    private val registeredClauseCodes = ConcurrentHashMap.newKeySet<String>()

    fun registerPackClauseCodes(codes: Collection<String>) {
        for (c in codes) {
            if (!CLAUSE_CODE_RE.matches(c)) {
                throw Layer0Error("ERR_INVALID_PACK_CLAUSE_CODE", "Invalid clause code format: '$c'")
            }
            registeredClauseCodes.add(c)
        }
    }

    fun validate(
        payload: Map<String, Any?>,
        counselQ32Cleared: Boolean = false,
        q32InfraOnlyFallback: Boolean = false,
    ): List<String> {
        val errors = mutableListOf<String>()
        for ((k, v) in payload) {
            val kl = k.lowercase()
            if (FORBIDDEN_KEY_SUBSTRINGS.any { kl.contains(it) }) errors.add("ERR_FORBIDDEN_KEY:$k")
            if (k !in ALLOWED_TOP_KEYS) errors.add("ERR_UNKNOWN_KEY_NOT_ALLOWLISTED:$k")
            if (v is Map<*, *> || v is Iterable<*>) errors.add("ERR_NESTED_VALUE_FORBIDDEN:$k")
            if (v is Float || v is Double || v is BigDecimal) errors.add("ERR_FLOAT_FORBIDDEN:$k")
            if (v is String) {
                if (v.contains('\n') || v.contains('\r')) errors.add("ERR_NEWLINE_FORBIDDEN:$k")
                if (HANGUL_RE.containsMatchIn(v)) errors.add("ERR_FREE_TEXT_FORBIDDEN:$k")
            }
        }
        if (payload["schema_version"] != "OutboundTelemetryEnvelopeV1") errors.add("ERR_SCHEMA_VERSION_INVALID")
        val th = payload["tenant_opaque_hash"] as? String
        if (th == null || !TENANT_HASH_RE.matches(th)) errors.add("ERR_TENANT_HASH_INVALID")
        val pcc = payload["pack_clause_code"] as? String
        if (payload.containsKey("pack_clause_code") && (pcc == null || pcc !in registeredClauseCodes)) {
            errors.add("ERR_UNREGISTERED_PACK_CLAUSE_CODE")
        }
        val ek = payload["event_kind"] as? String
        if (ek == null) {
            errors.add("ERR_MISSING_EVENT_KIND")
        } else if (q32InfraOnlyFallback && ek != "INFRA_HEALTH") {
            errors.add("ERR_Q32_IF_B_INFRA_ONLY_FALLBACK_ACTIVE")
        } else if (ek in COUNSEL_GATED_KINDS) {
            if (!counselQ32Cleared) errors.add("ERR_COUNSEL_Q32_REQUIRED_FOR_QUALITY_RATE")
            val bucket = (payload["distinct_approver_bucket"] as? Number)?.toInt() ?: 0
            if (bucket < 5) errors.add("ERR_K_ANONYMITY_BELOW_5")
        } else if (ek !in ALLOWED_KINDS_DAY1) {
            errors.add("ERR_UNKNOWN_EVENT_KIND:$ek")
        }
        return errors
    }
}
