package kr.ai.os.cpa

import com.fasterxml.jackson.core.JsonParser
import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule
import com.fasterxml.jackson.module.kotlin.registerKotlinModule
import kr.ai.os.core.CanonicalJson
import java.math.BigInteger
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Collections

/**
 * Pure deterministic canonical hashing, strict no-float/no-duplicate-key JSON parsing,
 * residency/model-origin invariants, and zero-eval Layer-2 integer math evaluation.
 */
object Sw01CanonicalHash {
    const val GENESIS_HASH: String = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

    private val UTC_HOUR_BUCKET_FMT: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH").withZone(ZoneOffset.UTC)

    val strictMapper: ObjectMapper = ObjectMapper()
        .registerKotlinModule()
        .registerModule(JavaTimeModule())
        .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)

    val ALLOWED_MODEL_ORIGINS: Set<String> = Collections.unmodifiableSet(
        linkedSetOf(
            "NONE",
            "AWS_BEDROCK_AP_NORTHEAST_2",
            "AWS_BEDROCK_SEOUL",
            "US_ANTHROPIC_BEDROCK_SEOUL",
            "US_AMAZON_BEDROCK_SEOUL",
            "US_GOOGLE_VERTEX_SEOUL",
            "KR_LOCAL",
        ),
    )

    val ALLOWED_NETWORK_STATES: Set<String> = Collections.unmodifiableSet(
        linkedSetOf(
            "ROOM1_ZERO_EGRESS",
        ),
    )

    val ALLOWED_AUTHORITY_BASES: Set<String> = Collections.unmodifiableSet(
        linkedSetOf(
            "DIRECT_COMMIT",
            "PROPOSAL_STAGE",
            "B3A_AUTHORITY_MATRIX",
            "B3A_BLANKET_MANDATE",
            "CFO_5D_SIGNED",
            "BOARD_RESOLUTION_S398",
            "STATUTORY_ERASURE",
            "STATUTORY_GOVERNANCE",
            "SYSTEM_NOTARY",
            "SYS_HANDOVER",
            "SYS_ABOLISH",
            "MAKER_CHECKER_GUARD",
            "CAS_GUARD",
            "WYSIWYS_GUARD",
            "C4_ROLLOUT_GATE",
            "C4_LANE_5B_VELOCITY",
            "BT03_BT05_SHADOW_POLICY",
            "FB13_SPLITTING_POLICY",
            "M4_COA_CLASSIFICATION",
            "BT03_SHADOW_DIFF_REVIEW",
            "SPOT_OVERRIDE_5D",
            "B07_ONETAP_REVERT",
            "PLAN_FIRST_TIER_A_5D",
            "PLAN_FIRST_TIER_B_5C",
            "PLAN_FIRST_COMPENSATION",
            "EXECUTION_PLAN_LIFETIME_QUOTA",
            "OPTIONS_FIRST_DECISION",
            "R2D_STATE_III_HARD_BLOCK",
            "R2D_CASCADE_UNWIND",
            "R2D_POST_CMS_RECOVERY_5D",
            "CARD_5T_DISPOSITION",
            "COMM_ACT_398_REGISTRY",
            "COMM_ACT_398_BOARD",
            "T1_SSO_CONFIG",
            "T1_PASSKEY_SELF_REGISTER",
            "T1_PASSKEY_ADMIN_REGISTER",
            "T1_PASSKEY_RECOVERY_REGISTER",
            "T1_CREDENTIAL_REVOKE",
            "T1_EMERGENCY_FREEZE",
            "T1_RECOVERY_QUORUM",
            "T1_RECOVERY_QUORUM_24H",
            "T1_RECOVERY_QUORUM_VETO",
            "A04_REPLAY_CERTIFICATE",
            "A04_OUTCOME_GATED_GRADUATION",
            "A04_SELF_BRAKING_FALLBACK",
        ),
    )

    // G2-m01 + G2-M01: Unmodifiable policy-epoch authority set & strict (act_kind, authority_basis) pairing
    // (excludes SYSTEM_NOTARY / SYS:STATUTORY_KEY_SMT_SEAL so notary acts cannot silently bump policy_epoch).
    val POLICY_EPOCH_AUTHORITY_BASES: Set<String> = Collections.unmodifiableSet(
        linkedSetOf(
            "BT03_BT05_SHADOW_POLICY",
            "FB13_SPLITTING_POLICY",
            "A04_OUTCOME_GATED_GRADUATION",
            "A04_SELF_BRAKING_FALLBACK",
            "T1_EMERGENCY_FREEZE",
            "T1_RECOVERY_QUORUM_24H",
            "T1_SSO_CONFIG",
            "STATUTORY_GOVERNANCE",
        ),
    )

    val ALLOWED_META_POLICY_EPOCH_ACT_PAIRS: Set<Pair<String, String>> = Collections.unmodifiableSet(
        linkedSetOf(
            "SYS:SHADOW_POLICY_UPDATE" to "BT03_BT05_SHADOW_POLICY",
            "SYS:SPLITTING_CAP_POLICY_UPDATE" to "FB13_SPLITTING_POLICY",
            "SIGN:A04_GRADUATE_ACTION" to "A04_OUTCOME_GATED_GRADUATION",
            "AUTO_FALLBACK_REVERSAL_BREACH" to "A04_SELF_BRAKING_FALLBACK",
            "SYS:APPLICATION_FREEZE" to "T1_EMERGENCY_FREEZE",
            "SIGN:SOVEREIGN_RECOVERY" to "T1_RECOVERY_QUORUM_24H",
            "SYS:SSO_CONFIG_UPDATE" to "T1_SSO_CONFIG",
        ),
    )

    val ALLOWED_EVENT_POLICY_EPOCH_ACT_PAIRS: Set<Pair<String, String>> = Collections.unmodifiableSet(
        linkedSetOf(
            "COMMIT:sys.policy_epoch" to "STATUTORY_GOVERNANCE",
            "SYS:POLICY_EPOCH" to "STATUTORY_GOVERNANCE",
        ),
    )

    val ALLOWED_SEAT_EPOCH_ACT_TRIPLES: Set<Triple<String, String, String>> = Collections.unmodifiableSet(
        linkedSetOf(
            Triple("SYS:ORG_SEAT_HANDOVER", "SYS_HANDOVER", "sys.org_seat_handover"),
            Triple("SYS:ORG_SEAT_ABOLISH", "SYS_ABOLISH", "sys.org_seat_abolish"),
        ),
    )

    // G3-M01: Compact alphanumeric banned-lineage tokens (catches separator obfuscation like "deep_seek", "moon-shot", "up.stage")
    // plus cross-region snapshot endpoints outside Seoul (ap-northeast-2 / asia-northeast3).
    private val BANNED_COMPACT_TOKENS: List<String> = listOf(
        "qwen", "glm", "deepseek", "kimi", "moonshot", "baichuan", "minimax",
        "doubao", "ernie", "joey1", "clef", "swe17", "swe2", "upstage", "zhipu", "alibaba", "bytedance", "baidu", "sensetime",
    )

    private val BANNED_YI_PATTERN = Regex("""(^|[^a-z0-9])yi[-_.]?(1|1\.5|2|6b|9b|34b|large|lightning|vision)([^a-z0-9]|$)""")

    private val NON_SEOUL_REGION_PATTERN = Regex(
        """(^|[/:._@,-])(us|eu|ca|sa|me|af|il|cn)-(east|west|central|south|north|northwest|northeast|southeast)-[0-9]|""" +
            """(^|[/:._@,-])ap-(southeast|south|east)-[0-9]|""" +
            """(^|[/:._@,-])ap-northeast-[13456789]|""" +
            """(^|[/:._@,-])asia-(northeast[12456789]|southeast[0-9]|south[0-9]|east[0-9])|""" +
            """(^|[/:._@,-])(us|europe|northamerica|southamerica|australia|me)-(central|west|east|north|south|southwest|southeast)[0-9]|""" +
            """^(us|eu|apac|global)\.[a-z0-9_-]+\.""",
    )

    private val MANDATORY_META_POLICY_EPOCH_ACT_PAIRS: Set<Pair<String, String>> = Collections.unmodifiableSet(
        linkedSetOf(
            "SYS:SHADOW_POLICY_UPDATE" to "BT03_BT05_SHADOW_POLICY",
            "SYS:SPLITTING_CAP_POLICY_UPDATE" to "FB13_SPLITTING_POLICY",
            "SIGN:A04_GRADUATE_ACTION" to "A04_OUTCOME_GATED_GRADUATION",
            "AUTO_FALLBACK_REVERSAL_BREACH" to "A04_SELF_BRAKING_FALLBACK",
            "SYS:APPLICATION_FREEZE" to "T1_EMERGENCY_FREEZE",
            "SYS:SSO_CONFIG_UPDATE" to "T1_SSO_CONFIG",
        ),
    )

    fun isMandatoryMetaPolicyEpochAct(actKind: String, authBasis: String, actMeta: Map<String, Any?>): Boolean {
        if ((actKind to authBasis) in MANDATORY_META_POLICY_EPOCH_ACT_PAIRS) return true
        if (actKind == "SIGN:SOVEREIGN_RECOVERY" && authBasis == "T1_RECOVERY_QUORUM_24H") {
            val action = actMeta["recovery_action"] as? String
            return action in setOf("CREDENTIAL_RESET", "APPLICATION_FREEZE_LIFT")
        }
        return false
    }

    private val RAW_PII_PATTERN = Regex(
        """\b\d{6}-[1-4]\d{6}\b|\b01[016789]-\d{3,4}-\d{4}\b""",
    )

    private val AI_PREFIX_REGEX = Regex("^(AI_|AGENT_)", RegexOption.IGNORE_CASE)

    val HR_EXCLUDED_COMPARTMENTS: Set<String> = Collections.unmodifiableSet(
        linkedSetOf(
            "HR_CLASS0_PII",
            "CLASS0_HR_PII",
            "HR_CONFIDENTIAL",
            "HR_PAYROLL",
        ),
    )

    val HR_EXCLUDED_FENCE_TAGS: Set<String> = Collections.unmodifiableSet(
        linkedSetOf(
            "CLASS0_HR_PII",
            "HR_CLASS0_PII",
            "PII_RESTRICTED",
        ),
    )

    fun toEpochMicros(ts: Instant): Long = ts.epochSecond * 1_000_000L + (ts.nano / 1_000L)

    fun parseIsoToEpochMicros(iso: String): Long = toEpochMicros(Instant.parse(iso))

    fun formatUtcHourBucket(ts: Instant): String = UTC_HOUR_BUCKET_FMT.format(ts)

    fun isCanonicalIsoEqualToMicros(iso: Any?, epochMicros: Long): Boolean {
        val raw = iso as? String ?: return false
        val parsed = try {
            Instant.parse(raw)
        } catch (_: Exception) {
            return false
        }
        return parsed.nano % 1_000 == 0 && parsed.toString() == raw && toEpochMicros(parsed) == epochMicros
    }

    fun isAiPrefixed(value: String?): Boolean = value != null && AI_PREFIX_REGEX.containsMatchIn(value.trim())

    fun containsRawPii(text: String?): Boolean = text != null && RAW_PII_PATTERN.containsMatchIn(CanonicalJson.normalizeNfc(text))

    fun findRawPiiPath(
        value: Any?,
        path: String,
        skipPathPredicate: (String) -> Boolean = { false },
    ): String? {
        if (skipPathPredicate(path)) return null
        return when (value) {
            null -> null
            is String -> if (containsRawPii(value)) path else null
            is Map<*, *> -> {
                for ((k, v) in value) {
                    val ks = k?.toString() ?: continue
                    if (containsRawPii(ks)) return "$path.<key:$ks>"
                    val childPath = "$path.$ks"
                    if (skipPathPredicate(childPath)) continue
                    val hit = findRawPiiPath(v, childPath, skipPathPredicate)
                    if (hit != null) return hit
                }
                null
            }
            is List<*> -> {
                for (i in value.indices) {
                    val hit = findRawPiiPath(value[i], "$path[$i]", skipPathPredicate)
                    if (hit != null) return hit
                }
                null
            }
            else -> null
        }
    }

    fun isAllowedModelOrigin(modelOrigin: String?): Boolean = modelOrigin != null && modelOrigin in ALLOWED_MODEL_ORIGINS

    fun isBannedModel(modelOrigin: String?, modelSnapshotId: String?): Boolean {
        val orig = CanonicalJson.normalizeNfc(modelOrigin ?: "").lowercase()
        val snap = CanonicalJson.normalizeNfc(modelSnapshotId ?: "").lowercase()
        if (orig == "cn" || orig.startsWith("cn_") || orig.contains("china")) return true
        val compactOrig = orig.replace(Regex("[^a-z0-9]"), "")
        val compactSnap = snap.replace(Regex("[^a-z0-9]"), "")
        if (BANNED_COMPACT_TOKENS.any { tok -> compactOrig.contains(tok) || compactSnap.contains(tok) }) return true
        if (BANNED_YI_PATTERN.containsMatchIn(orig) || BANNED_YI_PATTERN.containsMatchIn(snap)) return true
        if (snap.isNotBlank() && snap != "none" && NON_SEOUL_REGION_PATTERN.containsMatchIn(snap)) return true
        return false
    }

    fun requireIntegralLong(node: JsonNode?, fieldName: String): Long {
        if (node == null || !node.isIntegralNumber || !node.canConvertToLong()) {
            throw CpaVerifierError("ERR_EXPECTED_INTEGER", "Expected JSON int64 for '$fieldName', got ${node?.nodeType}")
        }
        return node.longValue()
    }

    fun requireIntegralInt(node: JsonNode?, fieldName: String): Int {
        val v = requireIntegralLong(node, fieldName)
        if (v < Int.MIN_VALUE || v > Int.MAX_VALUE) {
            throw CpaVerifierError("ERR_EXPECTED_INTEGER", "Int32 overflow for '$fieldName': $v")
        }
        return v.toInt()
    }

    fun requireTextualString(node: JsonNode?, fieldName: String): String {
        if (node == null || !node.isTextual) {
            throw CpaVerifierError("ERR_EXPECTED_STRING", "Expected JSON string for '$fieldName', got ${node?.nodeType}")
        }
        return CanonicalJson.normalizeNfc(node.asText())
    }

    fun parseJsonStrictNoFloats(raw: String, context: String): JsonNode {
        val node = try {
            strictMapper.readTree(raw)
        } catch (e: Exception) {
            throw CpaVerifierError("ERR_MALFORMED_JSON", "Malformed or duplicate-key JSON in $context: ${e.message}")
        } ?: throw CpaVerifierError("ERR_MALFORMED_JSON", "Empty JSON document in $context")
        assertJsonNodeNoFloats(node, context)
        return node
    }

    fun assertJsonNodeNoFloats(node: JsonNode, path: String) {
        if (node.isFloatingPointNumber || node.isFloat || node.isDouble || node.isBigDecimal) {
            throw CpaVerifierError("ERR_FLOAT_FORBIDDEN", "Floating-point number forbidden at $path: ${node.asText()}")
        }
        if (node.isObject) {
            val fields = node.fields()
            while (fields.hasNext()) {
                val (k, v) = fields.next()
                assertJsonNodeNoFloats(v, "$path.$k")
            }
        } else if (node.isArray) {
            for (i in 0 until node.size()) {
                assertJsonNodeNoFloats(node.get(i), "$path[$i]")
            }
        }
    }

    fun jsonNodeToPlainValue(node: JsonNode?): Any? {
        if (node == null || node.isNull || node.isMissingNode) return null
        return when {
            node.isTextual -> CanonicalJson.normalizeNfc(node.asText())
            node.isBoolean -> node.booleanValue()
            node.isIntegralNumber -> {
                if (!node.canConvertToLong()) {
                    throw CpaVerifierError("ERR_INT64_OVERFLOW", "Integer overflows int64: ${node.asText()}")
                }
                node.longValue()
            }
            node.isFloatingPointNumber ->
                throw CpaVerifierError("ERR_FLOAT_FORBIDDEN", "Floating-point number forbidden: ${node.asText()}")
            node.isObject -> {
                val out = linkedMapOf<String, Any?>()
                val fields = node.fields()
                while (fields.hasNext()) {
                    val (k, v) = fields.next()
                    val nk = CanonicalJson.normalizeNfc(k)
                    if (out.containsKey(nk)) {
                        throw CpaVerifierError("ERR_MALFORMED_JSON", "Duplicate JSON key after Unicode NFC normalization: '$nk'")
                    }
                    out[nk] = jsonNodeToPlainValue(v)
                }
                out
            }
            node.isArray -> (0 until node.size()).map { jsonNodeToPlainValue(node.get(it)) }
            else -> CanonicalJson.normalizeNfc(node.asText())
        }
    }

    fun canonicalizeJsonText(raw: String?, context: String = "json"): Any? {
        if (raw == null) return null
        return jsonNodeToPlainValue(parseJsonStrictNoFloats(raw, context))
    }

    /**
     * Hardened T3 entry SHA-256 sealing EVERY immutable column of `t3.sealed_act`
     * (including `act_id`, `signature_scope`, `shipped_external`, `model_origin`,
     * `model_snapshot_id`, `network_state`, `authority_basis`, `actor_ref_json`, `act_metadata_json`).
     */
    fun computeT3EntrySha256(
        actId: String,
        coreSchemaVersion: Int,
        entityId: String,
        chainId: String,
        timelineEpoch: Long,
        t3Seq: Long,
        recordedSeq: Long?,
        actKind: String,
        outcome: String,
        uiLaneLabel: String,
        committedIds: List<String>,
        stagedProposalId: String?,
        signatureScope: String?,
        authorityBasis: String?,
        signerSawSha256: String?,
        highRiskAcks: Any?,
        parentBatchActId: String?,
        actMetadata: Any?,
        actorRef: Any?,
        principalKeyId: String?,
        modelOrigin: String,
        modelSnapshotId: String,
        promptTemplateSha256: String?,
        networkState: String,
        sigAlg: String,
        keyEpoch: Int,
        bundleId: String,
        bundleSha256: String,
        actPayloadSha256: String,
        b1RowHashes: Any?,
        prevEntrySha256: String,
        recordedAtEpochMicros: Long,
        shippedExternal: Boolean,
    ): String {
        val canonicalObj = mapOf(
            "act_id" to actId,
            "core_schema_version" to coreSchemaVersion,
            "entity_id" to entityId,
            "chain_id" to chainId,
            "timeline_epoch" to timelineEpoch,
            "t3_seq" to t3Seq,
            "recorded_seq" to recordedSeq,
            "act_kind" to actKind,
            "outcome" to outcome,
            "ui_lane_label" to uiLaneLabel,
            "committed_ids" to committedIds,
            "staged_proposal_id" to stagedProposalId,
            "signature_scope" to signatureScope,
            "authority_basis" to authorityBasis,
            "signer_saw_sha256" to signerSawSha256,
            "high_risk_acks_json" to highRiskAcks,
            "parent_batch_act_id" to parentBatchActId,
            "act_metadata_json" to actMetadata,
            "actor_ref_json" to actorRef,
            "principal_key_id" to principalKeyId,
            "model_origin" to modelOrigin,
            "model_snapshot_id" to modelSnapshotId,
            "prompt_template_sha256" to promptTemplateSha256,
            "network_state" to networkState,
            "sig_alg" to sigAlg,
            "key_epoch" to keyEpoch,
            "bundle_id" to bundleId,
            "bundle_sha256" to bundleSha256,
            "act_payload_sha256" to actPayloadSha256,
            "b1_row_hashes_json" to b1RowHashes,
            "prev_entry_sha256" to prevEntrySha256,
            "recorded_at_epoch_us" to recordedAtEpochMicros,
            "shipped_external" to shippedExternal,
        )
        return CanonicalJson.sha256Tagged(CanonicalJson.serialize(canonicalObj))
    }

    fun computeEventContentSha256(
        coreSchemaVersion: Int,
        recordType: String,
        recordId: String,
        versionNo: Int,
        status: String,
        payload: Any?,
        textEnvelopes: Map<String, Map<String, Any?>>,
    ): String {
        val descriptors = linkedMapOf<String, Map<String, Any?>>()
        for ((slot, env) in textEnvelopes.toSortedMap()) {
            descriptors[slot] = mapOf(
                "key_token_id" to env["key_token_id"],
                "ciphertext_sha256" to env["ciphertext_sha256"],
                "aad_ctx" to env["aad_ctx"],
            )
        }
        return CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "core_schema_version" to coreSchemaVersion,
                    "record_type" to recordType,
                    "record_id" to recordId,
                    "version_no" to versionNo,
                    "status" to status,
                    "payload_json" to payload,
                    "envelope_descriptors" to descriptors,
                ),
            ),
        )
    }

    /**
     * Full-column canonical row hash for `event` (closes B-03: actor_ref, taint_envelope,
     * violation_flags, matched_mandate_ids, compartment_id, intervention_tag, context_provenance_json,
     * text_envelopes_json, etc.).
     */
    fun computeEventRowHash(ev: Map<String, Any?>): String {
        val sealed = mapOf(
            "core_schema_version" to ev["core_schema_version"],
            "event_id" to ev["event_id"],
            "entity_id" to ev["entity_id"],
            "chain_id" to ev["chain_id"],
            "recorded_seq" to ev["recorded_seq"],
            "recorded_at_epoch_us" to ev["recorded_at_epoch_us"],
            "occurred_on" to ev["occurred_on"],
            "governing_contract_signed_on" to ev["governing_contract_signed_on"],
            "attributed_period" to ev["attributed_period"],
            "book_id" to ev["book_id"],
            "pack_id" to ev["pack_id"],
            "pack_semver" to ev["pack_semver"],
            "payload_schema_version" to ev["payload_schema_version"],
            "record_type" to ev["record_type"],
            "record_id" to ev["record_id"],
            "version_no" to ev["version_no"],
            "status" to ev["status"],
            "authority_mode" to ev["authority_mode"],
            "compartment_id" to ev["compartment_id"],
            "derived_wall_set" to ev["derived_wall_set"],
            "security_fence_tags" to ev["security_fence_tags"],
            "parent_event_id" to ev["parent_event_id"],
            "causal_root_event_id" to ev["causal_root_event_id"],
            "causal_hop_depth" to ev["causal_hop_depth"],
            "target_ref" to ev["target_ref"],
            "violation_flags" to ev["violation_flags"],
            "declined_options_json" to ev["declined_options_json"],
            "outcome_watch_json" to ev["outcome_watch_json"],
            "intervention_tag" to ev["intervention_tag"],
            "context_provenance_json" to ev["context_provenance_json"],
            "evidence_anchors_json" to ev["evidence_anchors_json"],
            "payload_json" to ev["payload_json"],
            "text_envelopes_json" to ev["text_envelopes_json"],
            "content_sha256" to ev["content_sha256"],
            "zk_leaf_sha256_hex" to ev["zk_leaf_sha256_hex"],
            "actor_ref" to ev["actor_ref"],
            "taint_envelope" to ev["taint_envelope"],
            "evidence_refs" to ev["evidence_refs"],
            "prior_authority_act_ids" to ev["prior_authority_act_ids"],
            "matched_mandate_ids" to ev["matched_mandate_ids"],
            "extracted_facts_json" to ev["extracted_facts_json"],
            "authority_act_id" to ev["authority_act_id"],
        )
        return CanonicalJson.sha256Tagged(CanonicalJson.serialize(sealed))
    }

    /**
     * Full-column canonical row hash for `ledger_leg` (closes B-03: order_or_project_id, compartment_id, etc.).
     */
    fun computeLedgerLegRowHash(leg: Map<String, Any?>): String {
        val sealed = mapOf(
            "core_schema_version" to leg["core_schema_version"],
            "leg_id" to leg["leg_id"],
            "entity_id" to leg["entity_id"],
            "recorded_seq" to leg["recorded_seq"],
            "occurred_on" to leg["occurred_on"],
            "attributed_period" to leg["attributed_period"],
            "book_id" to leg["book_id"],
            "event_id" to leg["event_id"],
            "compartment_id" to leg["compartment_id"],
            "resource_class" to leg["resource_class"],
            "item_id" to leg["item_id"],
            "lot_id" to leg["lot_id"],
            "account_or_bin_id" to leg["account_or_bin_id"],
            "stock_status" to leg["stock_status"],
            "unit_code" to leg["unit_code"],
            "unit_scale" to leg["unit_scale"],
            "functional_currency" to leg["functional_currency"],
            "txn_amount" to leg["txn_amount"],
            "functional_amount" to leg["functional_amount"],
            "party_id" to leg["party_id"],
            "order_or_project_id" to leg["order_or_project_id"],
            "org_unit_id" to leg["org_unit_id"],
            "cost_center_id" to leg["cost_center_id"],
            "cross_entity_corr_id" to leg["cross_entity_corr_id"],
            "counterparty_entity_id" to leg["counterparty_entity_id"],
            "allow_negative_bin" to leg["allow_negative_bin"],
            "is_external_custody" to leg["is_external_custody"],
            "is_cash_leg" to leg["is_cash_leg"],
            "anchor_ref_idx" to leg["anchor_ref_idx"],
            "zk_leaf_sha256_hex" to leg["zk_leaf_sha256_hex"],
            "authority_act_id" to leg["authority_act_id"],
        )
        return CanonicalJson.sha256Tagged(CanonicalJson.serialize(sealed))
    }

    fun computeLotGenealogyRowHash(edge: Map<String, Any?>): String {
        val sealed = mapOf(
            "core_schema_version" to edge["core_schema_version"],
            "edge_id" to edge["edge_id"],
            "entity_id" to edge["entity_id"],
            "recorded_seq" to edge["recorded_seq"],
            "occurred_on" to edge["occurred_on"],
            "attributed_period" to edge["attributed_period"],
            "event_id" to edge["event_id"],
            "source_entity_id" to edge["source_entity_id"],
            "source_event_id" to edge["source_event_id"],
            "consumed_item_id" to edge["consumed_item_id"],
            "consumed_lot_id" to edge["consumed_lot_id"],
            "consumed_unit_code" to edge["consumed_unit_code"],
            "consumed_unit_scale" to edge["consumed_unit_scale"],
            "produced_item_id" to edge["produced_item_id"],
            "produced_lot_id" to edge["produced_lot_id"],
            "produced_unit_code" to edge["produced_unit_code"],
            "produced_unit_scale" to edge["produced_unit_scale"],
            "consumed_qty" to edge["consumed_qty"],
            "produced_qty" to edge["produced_qty"],
            "qty_ratio" to edge["qty_ratio"],
            "is_reversal" to edge["is_reversal"],
            "reversal_of_edge_id" to edge["reversal_of_edge_id"],
            "anchor_ref_idx" to edge["anchor_ref_idx"],
            "spec_or_recipe_event_id" to edge["spec_or_recipe_event_id"],
            "import_declaration_ref" to edge["import_declaration_ref"],
            "export_declaration_ref" to edge["export_declaration_ref"],
        )
        return CanonicalJson.sha256Tagged(CanonicalJson.serialize(sealed))
    }

    fun computeSettlementAllocRowHash(alloc: Map<String, Any?>): String {
        val sealed = mapOf(
            "alloc_id" to alloc["alloc_id"],
            "entity_id" to alloc["entity_id"],
            "recorded_seq" to alloc["recorded_seq"],
            "occurred_on" to alloc["occurred_on"],
            "attributed_period" to alloc["attributed_period"],
            "event_id" to alloc["event_id"],
            "settling_leg_period" to alloc["settling_leg_period"],
            "settling_leg_id" to alloc["settling_leg_id"],
            "settled_leg_period" to alloc["settled_leg_period"],
            "settled_leg_id" to alloc["settled_leg_id"],
            "unit_code" to alloc["unit_code"],
            "unit_scale" to alloc["unit_scale"],
            "functional_currency" to alloc["functional_currency"],
            "allocated_txn_amount" to alloc["allocated_txn_amount"],
            "allocated_functional_amount" to alloc["allocated_functional_amount"],
            "realized_fx_gain_loss_minor" to alloc["realized_fx_gain_loss_minor"],
            "is_cash_settlement" to alloc["is_cash_settlement"],
            "is_reversal" to alloc["is_reversal"],
            "authority_act_id" to alloc["authority_act_id"],
        )
        return CanonicalJson.sha256Tagged(CanonicalJson.serialize(sealed))
    }

    fun computeRecordLinkRowHash(link: Map<String, Any?>): String {
        val sealed = mapOf(
            "link_id" to link["link_id"],
            "entity_id" to link["entity_id"],
            "recorded_seq" to link["recorded_seq"],
            "occurred_on" to link["occurred_on"],
            "attributed_period" to link["attributed_period"],
            "event_id" to link["event_id"],
            "from_record_type" to link["from_record_type"],
            "from_record_id" to link["from_record_id"],
            "to_record_type" to link["to_record_type"],
            "to_record_id" to link["to_record_id"],
            "link_kind" to link["link_kind"],
            "allocated_qty_minor" to link["allocated_qty_minor"],
            "unit_code" to link["unit_code"],
            "unit_scale" to link["unit_scale"],
            "is_reversal" to link["is_reversal"],
            "reversal_of_link_id" to link["reversal_of_link_id"],
            "compartment_id" to link["compartment_id"],
            "authority_act_id" to link["authority_act_id"],
        )
        return CanonicalJson.sha256Tagged(CanonicalJson.serialize(sealed))
    }

    fun computeEvidenceObjectRowHash(eobj: Map<String, Any?>): String {
        val sealed = mapOf(
            "core_schema_version" to eobj["core_schema_version"],
            "evidence_id" to eobj["evidence_id"],
            "entity_id" to eobj["entity_id"],
            "recorded_seq" to eobj["recorded_seq"],
            "compartment_id" to eobj["compartment_id"],
            "linked_event_id" to eobj["linked_event_id"],
            "source_channel" to eobj["source_channel"],
            "plaintext_sha256" to eobj["plaintext_sha256"],
            "ciphertext_sha256" to eobj["ciphertext_sha256"],
            "storage_uri" to eobj["storage_uri"],
            "object_handle_ref" to eobj["object_handle_ref"],
            "origin_taint" to eobj["origin_taint"],
            "security_fence_tags" to eobj["security_fence_tags"],
            "paper_original_retained" to eobj["paper_original_retained"],
            "retention_class" to eobj["retention_class"],
            "encryption_key_token_id" to eobj["encryption_key_token_id"],
            "redacted_derivative_of_evidence_id" to eobj["redacted_derivative_of_evidence_id"],
            "bank_settled_at_utc" to eobj["bank_settled_at_utc"],
            "attestation_json" to eobj["attestation_json"],
            "authority_act_id" to eobj["authority_act_id"],
            "document_link_uri" to eobj["document_link_uri"],
            "retention_until_on" to eobj["retention_until_on"],
        )
        return CanonicalJson.sha256Tagged(CanonicalJson.serialize(sealed))
    }

    /**
     * Canonical digest for each entry in `pii_governance/wrapped_field_keys.json` so SparseMerkleTree256
     * binds ALL 11 metadata fields (including `created_at_utc`).
     */
    fun computeWrappedKeyEntryDigest(entry: Map<String, Any?>): String {
        val sealed = mapOf(
            "key_token_id" to entry["key_token_id"],
            "entity_id" to entry["entity_id"],
            "key_kind" to entry["key_kind"],
            "target_id" to entry["target_id"],
            "slot_name" to entry["slot_name"],
            "kek_id" to entry["kek_id"],
            "wrap_alg" to entry["wrap_alg"],
            "backup_wrap_epoch_id" to entry["backup_wrap_epoch_id"],
            "wrapped_dek_digest_sha256" to entry["wrapped_dek_digest_sha256"],
            "vault_state" to entry["vault_state"],
            "created_at_utc" to entry["created_at_utc"],
        )
        return CanonicalJson.sha256Tagged(CanonicalJson.serialize(sealed))
    }

    /**
     * Canonical digest binding ALL 6 exported columns of `pii_governance/read_access_merkle_leaves.jsonl`
     * into `SYS:READ_ACCESS_MERKLE_SEAL.act_metadata_json.exported_leaves_merkle_root_sha256`.
     */
    fun computeReadAccessExportLeafDigest(
        logId: String,
        entityId: String,
        sealedHourBucket: String,
        accessedAtUtc: String,
        accessedAtEpochMicros: Long,
        entrySha256: String,
    ): String = CanonicalJson.sha256Tagged(
        CanonicalJson.serialize(
            mapOf(
                "log_id" to logId,
                "entity_id" to entityId,
                "sealed_hour_bucket" to sealedHourBucket,
                "accessed_at_utc" to accessedAtUtc,
                "accessed_at_epoch_us" to accessedAtEpochMicros,
                "entry_sha256" to entrySha256,
            ),
        ),
    )

    /**
     * Canonical Layer-2 pack manifest digest sealing `calc_id`, `formula_sha256` (binding `formula_source`),
     * `formula_spec`, and `calc_source_plain_ko` against T3 `sys.pack_pin`.
     */
    fun computeLayer2ManifestSha256(
        calcId: String,
        formulaSha256: String,
        formulaSpec: Any?,
        calcSourcePlainKo: String?,
    ): String = CanonicalJson.sha256Tagged(
        CanonicalJson.serialize(
            mapOf(
                "calc_id" to calcId,
                "formula_sha256" to formulaSha256,
                "formula_spec" to formulaSpec,
                "calc_source_plain_ko" to calcSourcePlainKo,
            ),
        ),
    )

    /**
     * Pure deterministic zero-eval integer evaluator for white-box Layer-2 custom rules (`cust.<entity_id>.*`).
     * Uses exact BigInteger intermediate math with zero IEEE-754 floats.
     */
    fun evaluateLayer2Formula(formulaSpec: Map<String, Any?>, inputs: Map<String, Any?>): Long {
        val formulaType = formulaSpec["formula_type"]?.toString()
            ?: throw CpaVerifierError("ERR_L2_INVALID_FORMULA", "Missing formula_type")
        return when (formulaType) {
            "TIERED_BPS_REBATE" -> {
                val baseSales = requireLong(inputs["base_sales_minor"], "base_sales_minor")
                @Suppress("UNCHECKED_CAST")
                val tiers = (formulaSpec["tiers"] as? List<Map<String, Any?>>)
                    ?: throw CpaVerifierError("ERR_L2_INVALID_FORMULA", "Missing tiers array")
                var selectedBps = 0L
                for (tier in tiers.sortedBy { requireLong(it["min_inclusive_minor"], "min_inclusive_minor") }) {
                    val minInc = requireLong(tier["min_inclusive_minor"], "min_inclusive_minor")
                    if (baseSales >= minInc) {
                        selectedBps = requireLong(tier["rate_bps"], "rate_bps")
                    }
                }
                BigInteger.valueOf(baseSales)
                    .multiply(BigInteger.valueOf(selectedBps))
                    .divide(BigInteger.valueOf(10_000L))
                    .longValueExact()
            }
            "VOLUME_BONUS_FIXED_PER_UNIT" -> {
                val qty = requireLong(inputs["qty_minor"], "qty_minor")
                val threshold = requireLong(formulaSpec["threshold_qty"], "threshold_qty")
                val bonusPerUnit = requireLong(formulaSpec["bonus_per_unit_minor"], "bonus_per_unit_minor")
                if (qty >= threshold) Math.multiplyExact(qty, bonusPerUnit) else 0L
            }
            "RETRO_UNIT_PRICE_ADJUST" -> {
                val qty = requireLong(inputs["qty_minor"], "qty_minor")
                val unitDelta = requireLong(
                    inputs["unit_delta_minor"] ?: formulaSpec["unit_delta_minor"],
                    "unit_delta_minor",
                )
                Math.multiplyExact(qty, unitDelta)
            }
            else -> throw CpaVerifierError("ERR_L2_UNKNOWN_FORMULA_TYPE", "Unsupported formula_type '$formulaType'")
        }
    }

    fun requireLong(value: Any?, name: String): Long = when (value) {
        is Int -> value.toLong()
        is Long -> value
        is Short -> value.toLong()
        is Byte -> value.toLong()
        else -> throw CpaVerifierError("ERR_EXPECTED_INTEGER", "Expected integer for '$name', got $value")
    }
}
