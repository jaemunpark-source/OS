package kr.ai.os.core

import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.text.Normalizer
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

object CardRenderSanitizer {
    private val VALID_CARD_TYPES = setOf(
        "CARD_1_STANDARD",
        "CARD_2_BATCH",
        "CARD_3_PLAN_FIRST",
        "CARD_4_OPTIONS_FIRST",
        "CARD_5U_UNWIND",
        "CARD_5O_SPOT_OVERRIDE",
        "CARD_5T_TRUTH_CONFLICT",
        "HARD_BLOCK_DENIAL",
        "MESSENGER_MIRROR",
    )

    private val VALID_AUDIENCES = setOf("END_USER_DESK", "MESSENGER_MIRROR", "CFO_AUDIT_PBC")

    private val PRECEDENT_FORBIDDEN_CARDS = setOf("CARD_2_BATCH", "CARD_5U_UNWIND", "CARD_5O_SPOT_OVERRIDE")

    private val denialTemplates = ConcurrentHashMap<String, String>(
        mapOf(
            "ACCESS_DENIED" to "요청하신 작업은 권한 정책상 처리할 수 없습니다. 담당 팀장 또는 관리자에게 문의해 주세요.",
            "POLICY_VIOLATION" to "회사 내부 통제 기준에 따라 해당 요청이 차단되었습니다. 근거 서류를 확인해 주세요.",
            "SAFETY_BLOCK" to "안전 정책에 따라 요청을 완료할 수 없습니다. 지원 참조번호와 함께 관리자에게 문의해 주세요.",
        ),
    )

    private val extraPackPatterns = CopyOnWriteArrayList<Pair<String, Regex>>()

    fun registerDenialTemplate(code: String, safeMessage: String) {
        denialTemplates[code] = CanonicalJson.normalizeNfc(safeMessage)
    }

    fun registerForbiddenPackPattern(label: String, pattern: Regex) {
        extraPackPatterns.add(label to pattern)
    }

    private val ZERO_WIDTH_RE = Regex("[\u00ad\u034f\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufe00-\ufe0f\ufeff]")

    private val FORBIDDEN_KEYS_BASE = setOf(
        "rule_id", "internal_rule_code", "b3a_rule_id", "dt_rule_id", "policy_ref",
        "card_id", "b3b_card_id", "eval_suite_sha256", "planted_trap", "trap_id",
        "prompt_template_sha256", "system_prompt", "prompt_text", "chain_of_thought",
        "reasoning_trace", "model_origin", "model_id", "model_name", "selector_latency_ms",
        "selector_status", "cache_hit", "cache_mode", "scrub_lane", "endpoint_region",
        "token_count", "response_ko", "raw_response_ko", "decision_table_source",
        "pack_id", "internal_table_name", "taint_envelope_json", "context_provenance_json", "tier",
    )

    private val FORBIDDEN_KEYS_NON_AUDIT = setOf("model_snapshot_id")

    private val FORBIDDEN_KEYS_MESSENGER_EXTRA = setOf(
        "approve_webhook_url", "inline_sign_token", "direct_approve_action",
    )

    // ASCII boundaries prevent Korean Hangul particles from bypassing word boundaries.
    private const val AB_L = "(?<![A-Za-z0-9_])"
    private const val AB_R = "(?![A-Za-z0-9_])"

    private val FORBIDDEN_VALUE_PATTERNS: List<Pair<String, Regex>> = listOf(
        "INTERNAL_B3A_RULE_CODE" to Regex("${AB_L}B3A-[A-Z0-9-]+$AB_R", RegexOption.IGNORE_CASE),
        "INTERNAL_DT_RULE_CODE" to Regex("${AB_L}DT-[A-Z]{2,5}-\\d{2,4}$AB_R", RegexOption.IGNORE_CASE),
        "INTERNAL_ROW_RULE_CODE" to Regex(
            "${AB_L}(?:PR|FN|SL|HR|TX|MF|LG|CN|RD|SV|RT|EX)(?!20\\d{2}-)\\d{4}-\\d{4}$AB_R",
            RegexOption.IGNORE_CASE,
        ),
        "INTERNAL_TIER_ENUM" to Regex("${AB_L}TIER_[AB]_[A-Z_]+$AB_R"),
        "INTERNAL_B3B_CARD_ID" to Regex("${AB_L}(?:b3b_card|card_b07|card_b3b)_[a-z0-9_-]+$AB_R", RegexOption.IGNORE_CASE),
        "PLANTED_TRAP_MARKER" to Regex("${AB_L}(?:TRAP[_-][A-Z0-9_-]+|planted_trap|eval_suite_sha256)$AB_R", RegexOption.IGNORE_CASE),
        "PROMPT_OR_COT_LEAK" to Regex(
            "${AB_L}(?:prompt_template_sha256|system_prompt|chain_of_thought|reasoning_trace|selector_latency_ms|model_origin|policy_ref)$AB_R",
            RegexOption.IGNORE_CASE,
        ),
        "INTERNAL_TABLE_NAME" to Regex(
            "${AB_L}(?:b3b_playbook_card|t3\\.sealed_act|staged_proposal|outbound_dispatch_outbox|memory_embeddings|memory_docs|leg_settlement_alloc|record_head|b3a_authority_matrix|entitlement_module)$AB_R",
            RegexOption.IGNORE_CASE,
        ),
        "SECRET_REFUSAL_ECHO" to Regex("${AB_L}SECRET_UNIT_COST_[A-Z0-9_]+$AB_R"),
    )

    private val MODEL_NAME_PATTERNS: List<Pair<String, Regex>> = listOf(
        "MODEL_ANTHROPIC_CLAUDE" to Regex(
            "${AB_L}(?:anthropic\\.claude[a-z0-9._-]*|claude[-_\\s]+(?:[0-9]|sonnet|opus|haiku)[a-z0-9._\\s-]*)$AB_R",
            RegexOption.IGNORE_CASE,
        ),
        "MODEL_GEMINI" to Regex("${AB_L}gemini[-_\\s]+[0-9][a-z0-9._\\s-]*$AB_R", RegexOption.IGNORE_CASE),
        "MODEL_OPENAI_GPT" to Regex("${AB_L}gpt[-_\\s]+[0-9][a-z0-9._\\s-]*$AB_R", RegexOption.IGNORE_CASE),
        "MODEL_QWEN_DEEPSEEK" to Regex("${AB_L}(?:qwen[-_\\s]*[0-9][a-z0-9._-]*|deepseek[-_\\s]*[0-9a-z._-]*)$AB_R", RegexOption.IGNORE_CASE),
    )

    private val B64_TOKEN_RE = Regex("[A-Za-z0-9+/_-]{8,}={0,2}")
    private val B64_DELIM_SPLIT_RE = Regex("[^A-Za-z0-9+/_=-]+")

    private fun deobfuscate(text: String): String {
        val stripped = ZERO_WIDTH_RE.replace(text, "")
        return Normalizer.normalize(stripped, Normalizer.Form.NFKC)
    }

    private fun urlDecodeVariants(text: String): List<String> {
        val variants = mutableListOf(text)
        var cur = text
        repeat(2) {
            val decoded = runCatching { URLDecoder.decode(cur.replace("+", "%2B"), StandardCharsets.UTF_8) }
                .getOrElse { cur }
            val nxt = deobfuscate(decoded)
            if (nxt == cur) return@repeat
            variants.add(nxt)
            cur = nxt
        }
        return variants
    }

    private fun tryDecodeBase64Segments(text: String): List<String> {
        val decodedChunks = mutableListOf<String>()
        val tokens = linkedSetOf<String>()
        for (part in B64_DELIM_SPLIT_RE.split(text)) {
            for (sub in part.split('/', '=')) {
                if (sub.length >= 8) tokens.add(sub)
            }
            for (m in B64_TOKEN_RE.findAll(part)) {
                tokens.add(m.value)
            }
        }
        for (token in tokens) {
            if (token.length < 8) continue
            val padded = token + "=".repeat((4 - (token.length % 4)) % 4)
            for (decoder in listOf(Base64.getDecoder(), Base64.getUrlDecoder())) {
                val raw = try {
                    decoder.decode(padded)
                } catch (_: IllegalArgumentException) {
                    continue
                }
                val decoded = String(raw, StandardCharsets.UTF_8)
                val printable = decoded.count { ch -> !Character.isISOControl(ch) || ch == '\n' || ch == '\t' }
                if (decoded.length >= 5 && printable.toDouble() / decoded.length >= 0.85) {
                    decodedChunks.add(deobfuscate(decoded))
                    break
                }
            }
        }
        return decodedChunks
    }

    private fun scanText(value: String, path: String, allowModelSnapshot: Boolean) {
        val norm = deobfuscate(value)
        val candidates = mutableListOf<String>()
        for (variant in urlDecodeVariants(norm)) {
            candidates.add(variant)
            candidates.addAll(tryDecodeBase64Segments(variant))
        }
        for (text in candidates) {
            for ((label, rx) in FORBIDDEN_VALUE_PATTERNS) {
                val m = rx.find(text)
                if (m != null) {
                    throw Layer0Error("ERR_UI_LEAK_BLOCKED", "$label detected at $path: '${m.value}'")
                }
            }
            for ((label, rx) in extraPackPatterns) {
                val m = rx.find(text)
                if (m != null) {
                    throw Layer0Error("ERR_UI_LEAK_BLOCKED", "$label detected at $path: '${m.value}'")
                }
            }
            if (!allowModelSnapshot) {
                for ((label, rx) in MODEL_NAME_PATTERNS) {
                    val m = rx.find(text)
                    if (m != null) {
                        throw Layer0Error("ERR_UI_LEAK_BLOCKED", "$label detected at $path: '${m.value}'")
                    }
                }
            }
        }
    }

    private fun scanRecursive(
        obj: Any?,
        path: String,
        audience: String,
        cardType: String,
        underModelSnapshotKey: Boolean = false,
    ) {
        when (obj) {
            is Map<*, *> -> {
                for ((k, v) in obj) {
                    val kNorm = deobfuscate(k.toString())
                    val kLower = kNorm.lowercase()
                    val childPath = "$path.$kNorm"
                    if (cardType in PRECEDENT_FORBIDDEN_CARDS &&
                        kLower in setOf("save_as_precedent", "precedent_opt_in") &&
                        v == true
                    ) {
                        throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "$cardType forbids $kNorm=true at $childPath")
                    }
                    if (kLower in FORBIDDEN_KEYS_BASE) {
                        throw Layer0Error("ERR_UI_LEAK_BLOCKED", "Forbidden internal key '$kNorm' at $childPath")
                    }
                    if (kLower in FORBIDDEN_KEYS_NON_AUDIT && audience != "CFO_AUDIT_PBC") {
                        throw Layer0Error("ERR_UI_LEAK_BLOCKED", "Audit-only key '$kNorm' forbidden for audience=$audience")
                    }
                    if (audience == "MESSENGER_MIRROR" && kLower in FORBIDDEN_KEYS_MESSENGER_EXTRA) {
                        throw Layer0Error("ERR_UI_LEAK_BLOCKED", "Chat-execution key '$kNorm' forbidden on messenger mirror")
                    }
                    val allowSnapHere = audience == "CFO_AUDIT_PBC" && kLower == "model_snapshot_id"
                    scanText(kNorm, "$childPath[key]", allowModelSnapshot = allowSnapHere)
                    scanRecursive(v, childPath, audience, cardType, underModelSnapshotKey = allowSnapHere)
                }
            }
            is Iterable<*> -> obj.forEachIndexed { idx, item ->
                scanRecursive(item, "$path[$idx]", audience, cardType, underModelSnapshotKey)
            }
            is String -> scanText(obj, path, allowModelSnapshot = underModelSnapshotKey)
            else -> Unit
        }
    }

    fun renderHardBlockDenial(denialCode: String, t3ActId: String, rawExtra: Map<String, Any?>? = null): Map<String, Any?> {
        if (!rawExtra.isNullOrEmpty()) {
            throw Layer0Error("ERR_UI_LEAK_BLOCKED", "HARD_BLOCK accepts only static denial_code + t3_act_id")
        }
        val msg = denialTemplates[denialCode]
            ?: throw Layer0Error("ERR_UI_LEAK_BLOCKED", "Unknown static denial_code: $denialCode")
        return sanitizeCard(
            mapOf(
                "card_type" to "HARD_BLOCK_DENIAL",
                "denial_code" to denialCode,
                "safe_message_ko" to msg,
                "support_ref_act_id" to t3ActId,
            ),
            audience = "END_USER_DESK",
        )
    }

    fun sanitizeCard(cardPayload: Map<String, Any?>, audience: String = "END_USER_DESK"): Map<String, Any?> {
        if (audience !in VALID_AUDIENCES) {
            throw Layer0Error("ERR_UI_LEAK_BLOCKED", "Invalid audience: $audience")
        }
        val cardType = cardPayload["card_type"]?.toString()
            ?: throw Layer0Error("ERR_UI_LEAK_BLOCKED", "Missing card_type")
        if (cardType !in VALID_CARD_TYPES) {
            throw Layer0Error("ERR_UI_LEAK_BLOCKED", "Unsupported card_type: $cardType")
        }
        if (cardType == "HARD_BLOCK_DENIAL") {
            val allowed = setOf("card_type", "denial_code", "safe_message_ko", "support_ref_act_id")
            val extra = cardPayload.keys - allowed
            if (extra.isNotEmpty()) {
                throw Layer0Error("ERR_UI_LEAK_BLOCKED", "HARD_BLOCK_DENIAL forbids extra fields: $extra")
            }
            val dc = cardPayload["denial_code"]?.toString()
            if (dc == null || denialTemplates[dc] != cardPayload["safe_message_ko"]) {
                throw Layer0Error("ERR_UI_LEAK_BLOCKED", "HARD_BLOCK_DENIAL safe_message_ko must exactly match static template")
            }
        }
        if (cardType == "MESSENGER_MIRROR" && audience != "MESSENGER_MIRROR") {
            throw Layer0Error("ERR_UI_LEAK_BLOCKED", "MESSENGER_MIRROR requires audience=MESSENGER_MIRROR")
        }
        scanRecursive(cardPayload, cardType, audience, cardType)
        return cardPayload.mapValues { (_, v) ->
            if (v is String) CanonicalJson.normalizeNfc(v) else v
        }
    }
}
