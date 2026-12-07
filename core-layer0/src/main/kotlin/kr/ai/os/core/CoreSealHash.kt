package kr.ai.os.core

import com.fasterxml.jackson.databind.JsonNode
import java.time.Instant
import java.time.temporal.ChronoUnit

/**
 * Pure domain-agnostic canonical hashing primitives for hardened V2 T3 seals,
 * full-column B1 multiset row hashes, wrapped-key digests, and read-access export digests.
 */
object CoreSealHash {
    const val HARDENED_SIG_ALG: String = "SHA256_CHAIN_V2_HARDENED"
    const val LEGACY_SIG_ALG: String = "SHA256_CHAIN"
    const val GENESIS_HASH: String = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

    fun truncateToMicros(ts: Instant): Instant = ts.truncatedTo(ChronoUnit.MICROS)

    fun toEpochMicros(ts: Instant): Long = ts.epochSecond * 1_000_000L + (ts.nano / 1_000L)

    fun jsonNodeToPlainValue(node: JsonNode?): Any? {
        if (node == null || node.isNull || node.isMissingNode) return null
        return when {
            node.isTextual -> CanonicalJson.normalizeNfc(node.asText())
            node.isBoolean -> node.booleanValue()
            node.isIntegralNumber -> node.longValue()
            node.isFloatingPointNumber ->
                throw Layer0Error("ERR_FLOAT_FORBIDDEN", "Floating-point number forbidden in canonical JSON: ${node.asText()}")
            node.isObject -> {
                val out = linkedMapOf<String, Any?>()
                val fields = node.fields()
                while (fields.hasNext()) {
                    val (k, v) = fields.next()
                    out[CanonicalJson.normalizeNfc(k)] = jsonNodeToPlainValue(v)
                }
                out
            }
            node.isArray -> (0 until node.size()).map { jsonNodeToPlainValue(node.get(it)) }
            else -> CanonicalJson.normalizeNfc(node.asText())
        }
    }

    fun canonicalizeJsonText(raw: String?): Any? {
        if (raw == null) return null
        return jsonNodeToPlainValue(CanonicalJson.mapper.readTree(raw))
    }

    fun computeT3EntrySha256V2(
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

    fun computeLegacyT3EntrySha256(
        coreSchemaVersion: Int,
        entityId: String,
        chainId: String,
        timelineEpoch: Long,
        t3Seq: Long,
        recordedSeq: Long?,
        actKind: String,
        outcome: String,
        bundleId: String,
        bundleSha256: String,
        actPayloadSha256: String,
        b1RowHashesJson: String,
        signerSawSha256: String?,
        prevEntrySha256: String,
        recordedAtUtcIso: String,
    ): String = CanonicalJson.sha256Tagged(
        CanonicalJson.serialize(
            mapOf(
                "core_schema_version" to coreSchemaVersion,
                "entity_id" to entityId,
                "chain_id" to chainId,
                "timeline_epoch" to timelineEpoch,
                "t3_seq" to t3Seq,
                "recorded_seq" to recordedSeq,
                "act_kind" to actKind,
                "outcome" to outcome,
                "bundle_id" to bundleId,
                "bundle_sha256" to bundleSha256,
                "act_payload_sha256" to actPayloadSha256,
                "b1_row_hashes_json" to b1RowHashesJson,
                "signer_saw_sha256" to signerSawSha256,
                "prev_entry_sha256" to prevEntrySha256,
                "recorded_at_utc" to recordedAtUtcIso,
            ),
        ),
    )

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
}
