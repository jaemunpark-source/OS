package kr.ai.os.cpa

import com.fasterxml.jackson.databind.JsonNode
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DeletionProofV1
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.PiiVault
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.SparseMerkleTree256
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.time.Instant
import java.time.LocalDate
import java.util.Base64
import java.util.UUID

data class VerificationDefect(
    val checkId: String,
    val errorCode: String,
    val message: String,
    val context: String = "",
) {
    fun toCanonicalMap(): Map<String, Any> = linkedMapOf(
        "check_id" to checkId,
        "error_code" to errorCode,
        "message" to message,
        "context" to context,
    )
}

data class CheckResult(
    val checkId: String,
    val name: String,
    val passed: Boolean,
    val defectCount: Int,
) {
    fun toCanonicalMap(): Map<String, Any> = linkedMapOf(
        "check_id" to checkId,
        "name" to name,
        "passed" to passed,
        "defect_count" to defectCount,
    )
}

data class Sw01VerificationReport(
    val verdict: String,
    val bundleDir: String,
    val entityId: String,
    val manifestSha256: String,
    val checksPassed: Int,
    val checksTotal: Int,
    val checks: List<CheckResult>,
    val defects: List<VerificationDefect>,
) {
    fun isPass(): Boolean = verdict == "PASS" && defects.isEmpty() && checksPassed == checksTotal

    fun toCanonicalMap(): Map<String, Any> = linkedMapOf(
        "verdict" to verdict,
        "bundle_dir" to bundleDir,
        "entity_id" to entityId,
        "manifest_sha256" to manifestSha256,
        "checks_passed" to checksPassed,
        "checks_total" to checksTotal,
        "checks" to checks.map { it.toCanonicalMap() },
        "defects" to defects.map { it.toCanonicalMap() },
    )
}

/**
 * Hardened zero-bypass offline SW01 audit bundle verifier (zero DB, zero network, zero floats, zero eval).
 * Closes 100% of Round-2 blockers B-01 through B-06 and verifies T3 hash chains, SparseMerkleTree256,
 * hourly read-access Merkle seals, deletion_certificate / legal_hold / wrapped_field_keys integrity,
 * RP06A opening bridge, Layer-2 white-box math, and K-GAAS 240 / 상법 §398 statutory governance.
 */
object Sw01OfflineVerifier {
    private val REQUIRED_FILES: Set<String> = setOf(
        "b1_events.jsonl",
        "b1_ledger_legs.jsonl",
        "b1_lot_genealogy.jsonl",
        "b1_settlement_allocs.jsonl",
        "b1_record_links.jsonl",
        "b1_evidence_objects.jsonl",
        "t3_sealed_acts.jsonl",
        "t1_masters_and_periods.json",
        "rp06a_opening_balance_bridge.json",
        "layer2_custom_rules_snapshot.json",
        "statutory_approver_crosswalk.json",
        "pii_governance/wrapped_field_keys.json",
        "pii_governance/deletion_certificates.json",
        "pii_governance/legal_holds.json",
        "pii_governance/read_access_merkle_leaves.jsonl",
        "raw_voucher_blobs/blob_archive_manifest.jsonl",
    )

    private val ALLOWED_SUBDIRS: Set<String> = setOf(
        "pii_governance",
        "raw_voucher_blobs",
    )

    private val FACTORY_LEAK_TOKENS: List<String> = listOf(
        "r16a", "r16c", "r19", "blind_trap", "factory_source", "vendor_factory",
    )

    private val ERASURE_ACT_KINDS: Set<String> = setOf(
        "SYS:FIELD_REDACTION",
        "SYS:BLOB_KEY_SHRED",
        "SYS:PERSON_PII_ERASURE",
        "SIGN:FIELD_REDACTION",
        "SIGN:BLOB_KEY_SHRED",
        "SIGN:PERSON_PII_ERASURE",
    )

    private val SHA256_TAGGED_REGEX = Regex("^sha256:[0-9a-f]{64}$")

    private val ALLOWED_B1_TABLES: Set<String> = setOf(
        "event", "ledger_leg", "lot_genealogy", "leg_settlement_alloc", "record_link", "evidence_object",
    )

    // Closed-schema exact key sets across all 17 SW01 files (zero unvalidated extra/missing keys)
    private val KEYS_MANIFEST = setOf(
        "export_schema_version", "sig_alg", "entity_id", "fiscal_year", "statutory_counts", "statutory_totals", "files",
    )
    private val KEYS_MANIFEST_FILE = setOf("sha256", "bytes")
    private val KEYS_MANIFEST_TOTALS = setOf(
        "statutory_debit_total_minor", "statutory_credit_total_minor", "net_drift_minor",
    )
    private val KEYS_EVENT = setOf(
        "event_id", "core_schema_version", "entity_id", "chain_id", "recorded_seq", "recorded_at",
        "recorded_at_epoch_us", "occurred_on", "governing_contract_signed_on", "attributed_period", "book_id",
        "pack_id", "pack_semver", "payload_schema_version", "record_type", "record_id", "version_no", "status",
        "authority_mode", "compartment_id", "derived_wall_set", "security_fence_tags", "parent_event_id",
        "causal_root_event_id", "causal_hop_depth", "target_ref", "violation_flags", "declined_options_json",
        "outcome_watch_json", "intervention_tag", "context_provenance_json", "evidence_anchors_json", "payload_json",
        "text_envelopes_json", "content_sha256", "zk_leaf_sha256_hex", "actor_ref", "taint_envelope",
        "evidence_refs", "prior_authority_act_ids", "matched_mandate_ids", "extracted_facts_json", "authority_act_id",
    )
    private val KEYS_LEG = setOf(
        "leg_id", "core_schema_version", "entity_id", "recorded_seq", "occurred_on", "attributed_period", "book_id",
        "event_id", "compartment_id", "resource_class", "item_id", "lot_id", "account_or_bin_id", "stock_status",
        "unit_code", "unit_scale", "functional_currency", "txn_amount", "functional_amount", "party_id",
        "order_or_project_id", "org_unit_id", "cost_center_id", "cross_entity_corr_id", "counterparty_entity_id",
        "allow_negative_bin", "is_external_custody", "is_cash_leg", "anchor_ref_idx", "zk_leaf_sha256_hex",
        "authority_act_id",
    )
    private val KEYS_LOT = setOf(
        "edge_id", "core_schema_version", "entity_id", "recorded_seq", "occurred_on", "attributed_period", "event_id",
        "source_entity_id", "source_event_id", "consumed_item_id", "consumed_lot_id", "consumed_unit_code",
        "consumed_unit_scale", "produced_item_id", "produced_lot_id", "produced_unit_code", "produced_unit_scale",
        "consumed_qty", "produced_qty", "qty_ratio", "is_reversal", "reversal_of_edge_id", "anchor_ref_idx",
        "spec_or_recipe_event_id", "import_declaration_ref", "export_declaration_ref",
    )
    private val KEYS_ALLOC = setOf(
        "alloc_id", "entity_id", "recorded_seq", "occurred_on", "attributed_period", "event_id",
        "settling_leg_period", "settling_leg_id", "settled_leg_period", "settled_leg_id", "unit_code",
        "unit_scale", "functional_currency", "allocated_txn_amount", "allocated_functional_amount",
        "realized_fx_gain_loss_minor", "is_cash_settlement", "is_reversal", "authority_act_id",
    )
    private val KEYS_LINK = setOf(
        "link_id", "entity_id", "recorded_seq", "occurred_on", "attributed_period", "event_id", "from_record_type",
        "from_record_id", "to_record_type", "to_record_id", "link_kind", "allocated_qty_minor", "unit_code",
        "unit_scale", "is_reversal", "reversal_of_link_id", "compartment_id", "authority_act_id",
    )
    private val KEYS_EOBJ = setOf(
        "evidence_id", "core_schema_version", "entity_id", "recorded_seq", "compartment_id", "linked_event_id",
        "source_channel", "plaintext_sha256", "ciphertext_sha256", "storage_uri", "object_handle_ref",
        "origin_taint", "security_fence_tags", "paper_original_retained", "retention_class",
        "encryption_key_token_id", "redacted_derivative_of_evidence_id", "bank_settled_at_utc",
        "attestation_json", "authority_act_id", "document_link_uri", "retention_until_on",
    )
    private val KEYS_T3_ACT = setOf(
        "act_id", "core_schema_version", "entity_id", "chain_id", "bundle_id", "bundle_sha256", "timeline_epoch",
        "t3_seq", "recorded_seq", "act_kind", "outcome", "ui_lane_label", "committed_ids", "staged_proposal_id",
        "signature_scope", "authority_basis", "signer_saw_text", "signer_saw_sha256", "high_risk_acks_json",
        "parent_batch_act_id", "act_metadata_json", "actor_ref_json", "principal_key_id", "model_origin",
        "model_snapshot_id", "prompt_template_sha256", "network_state", "sig_alg", "key_epoch",
        "act_payload_sha256", "b1_row_hashes_json", "prev_entry_sha256", "entry_sha256", "recorded_at_utc",
        "recorded_at_epoch_us", "shipped_external",
    )
    private val KEYS_T1_ROOT = setOf(
        "entity_id", "t3_entity_chain_head", "t1_legal_entity", "t1_counterparty", "t1_item",
        "periods", "t1_org_seats", "t1_seat_holdings", "t1_entity_pack_pins",
    )
    private val KEYS_CHAIN_HEAD = setOf(
        "entity_id", "chain_id", "timeline_epoch", "policy_epoch", "last_recorded_seq", "last_t3_seq",
        "last_recorded_at", "last_entry_sha256", "key_state_smt_root_sha256", "fork_halted",
    )
    private val KEYS_T1_LE = setOf(
        "row_id", "entity_id", "jurisdiction_code", "functional_currency", "functional_minor_unit_scale",
        "external_reg_ids_json", "iana_timezone", "fiscal_year_end_mmdd", "required_packs", "attributes_json",
        "valid_from_seq", "valid_to_seq",
    )
    private val KEYS_T1_CP = setOf(
        "row_id", "party_id", "entity_id", "external_reg_ids_json", "canonical_name", "alias_names",
        "party_roles", "bank_master_ref", "attributes_json", "valid_from_seq", "valid_to_seq",
    )
    private val KEYS_T1_ITEM = setOf(
        "row_id", "item_id", "entity_id", "sku_code", "unit_of_measure", "unit_scale",
        "attributes_json", "valid_from_seq", "valid_to_seq",
    )
    private val KEYS_PERIOD = setOf(
        "row_id", "entity_id", "book_id", "period_id", "start_on", "end_on", "state",
        "closed_at_seq", "valid_from_seq", "valid_to_seq",
    )
    private val KEYS_T1_SEAT = setOf(
        "row_id", "seat_id", "entity_id", "seat_code", "seat_kind", "compartment_ids",
        "role_tags", "status", "valid_from_seq", "valid_to_seq",
    )
    private val KEYS_T1_HOLDING = setOf(
        "row_id", "holding_id", "entity_id", "seat_id", "person_token_id", "principal_key_id",
        "holding_type", "effective_from_utc", "valid_to_utc", "valid_from_seq", "valid_to_seq",
    )
    private val KEYS_T1_PACK_PIN = setOf(
        "row_id", "entity_id", "pack_id", "pack_semver", "manifest_sha256", "ir_ast_json",
        "status", "valid_from_seq", "valid_to_seq",
    )
    private val KEYS_L2_IR_AST = setOf(
        "calc_id", "effective_from_on", "effective_to_on", "formula_spec", "formula_source",
        "formula_sha256", "calc_source_plain_ko", "cfo_5d_approval_act_id", "replay_12m_drift_krw",
    )
    private val KEYS_RP06A = setOf(
        "schema_version", "entity_id", "fiscal_year", "opening_event_id", "physical_opening_event_id",
        "currency_opening_balances", "physical_opening_units",
    )
    private val KEYS_L2_ROOT = setOf("schema_version", "entity_id", "fiscal_year", "rules")
    private val KEYS_L2_RULE = setOf(
        "row_id", "calc_id", "pack_id", "pack_semver", "pin_status", "manifest_sha256", "effective_from_on",
        "effective_to_on", "formula_spec", "formula_source", "formula_sha256", "calc_source_plain_ko",
        "cfo_5d_approval_act_id", "valid_from_seq", "valid_to_seq", "fy_invocation_count",
        "fy_total_output_minor", "replay_12m_drift_krw",
    )
    private val KEYS_CROSSWALK_ROOT = setOf("schema_version", "entity_id", "entries")
    private val KEYS_CROSSWALK_ENTRY = setOf(
        "holding_id", "seat_id", "seat_code", "seat_status", "person_token_id", "principal_key_id",
        "holding_type", "valid_from_seq", "valid_to_seq",
    )
    private val KEYS_WRAPPED_KEYS_ROOT = setOf("schema_version", "entity_id", "keys")
    private val KEYS_WRAPPED_KEY = setOf(
        "key_token_id", "entity_id", "key_kind", "target_id", "slot_name", "kek_id", "wrap_alg",
        "backup_wrap_epoch_id", "wrapped_dek_digest_sha256", "vault_state", "created_at_utc",
    )
    private val KEYS_DEL_CERTS_ROOT = setOf("schema_version", "entity_id", "certificates")
    private val KEYS_DEL_CERT = setOf(
        "cert_id", "entity_id", "target_kind", "token_id", "deleted_at_utc", "legal_basis",
        "deleted_by_actor", "smt_proof_json", "authority_act_id",
    )
    private val KEYS_SMT_PROOF = setOf("schema_version", "token_id", "smt_root_sha256", "non_default_siblings")
    private val KEYS_LEGAL_HOLDS_ROOT = setOf("schema_version", "entity_id", "holds")
    private val KEYS_LEGAL_HOLD = setOf(
        "hold_id", "entity_id", "target_kind", "target_id", "reason_code", "active", "created_at_utc",
    )
    private val KEYS_READ_LEAF = setOf(
        "log_id", "entity_id", "sealed_hour_bucket", "accessed_at_utc", "accessed_at_epoch_us", "entry_sha256",
    )
    private val KEYS_BLOB_MANIFEST = setOf(
        "evidence_id", "entity_id", "recorded_seq", "compartment_id", "linked_event_id", "source_channel",
        "origin_taint", "plaintext_sha256", "ciphertext_sha256", "storage_uri", "object_handle_ref",
        "paper_original_retained", "retention_class", "encryption_key_token_id", "authority_act_id",
        "document_link_uri", "retention_until_on",
    )
    private val KEYS_B1_ROW_HASH = setOf("table", "id", "sha256")

    fun verifyBundle(bundleDir: Path): Sw01VerificationReport {
        val defects = mutableListOf<VerificationDefect>()
        val checkResults = mutableListOf<CheckResult>()

        fun recordCheck(checkId: String, name: String, block: (MutableList<VerificationDefect>) -> Unit) {
            val local = mutableListOf<VerificationDefect>()
            try {
                block(local)
            } catch (e: CpaVerifierError) {
                local.add(VerificationDefect(checkId, e.code, e.message))
            } catch (e: Exception) {
                local.add(VerificationDefect(checkId, "ERR_UNEXPECTED_CHECK_FAILURE", e.message ?: e.javaClass.simpleName))
            }
            defects.addAll(local)
            checkResults.add(CheckResult(checkId, name, local.isEmpty(), local.size))
        }

        if (Files.isSymbolicLink(bundleDir) || !Files.exists(bundleDir, LinkOption.NOFOLLOW_LINKS) ||
            !Files.isDirectory(bundleDir, LinkOption.NOFOLLOW_LINKS)
        ) {
            val code = if (Files.isSymbolicLink(bundleDir)) "ERR_PATH_TRAVERSAL_OR_SYMLINK" else "ERR_BUNDLE_DIR_NOT_FOUND"
            val d = VerificationDefect("CHK-01", code, "Bundle directory missing or symlink: $bundleDir")
            return Sw01VerificationReport(
                verdict = "FAIL",
                bundleDir = bundleDir.toString(),
                entityId = "",
                manifestSha256 = "",
                checksPassed = 0,
                checksTotal = 9,
                checks = listOf(CheckResult("CHK-01", "Manifest & Structure", false, 1)),
                defects = listOf(d),
            )
        }

        val bundleRoot = bundleDir.toRealPath()
        val manifestPath = bundleRoot.resolve("exit_manifest_v1.json")
        if (Files.isSymbolicLink(manifestPath) || !Files.isRegularFile(manifestPath, LinkOption.NOFOLLOW_LINKS)) {
            val d = VerificationDefect("CHK-01", "ERR_MANIFEST_MISSING", "exit_manifest_v1.json missing or symlink")
            return Sw01VerificationReport(
                verdict = "FAIL",
                bundleDir = bundleRoot.toString(),
                entityId = "",
                manifestSha256 = "",
                checksPassed = 0,
                checksTotal = 9,
                checks = listOf(CheckResult("CHK-01", "Manifest & Structure", false, 1)),
                defects = listOf(d),
            )
        }

        val manifestBytes = Files.readAllBytes(manifestPath)
        val manifestSha = CanonicalJson.sha256Tagged(manifestBytes)
        val manifestNode = try {
            Sw01CanonicalHash.parseJsonStrictNoFloats(String(manifestBytes, StandardCharsets.UTF_8), "exit_manifest_v1.json")
        } catch (e: CpaVerifierError) {
            val d = VerificationDefect("CHK-01", e.code, e.message, "exit_manifest_v1.json")
            return Sw01VerificationReport("FAIL", bundleRoot.toString(), "", manifestSha, 0, 9, listOf(CheckResult("CHK-01", "Manifest & Structure", false, 1)), listOf(d))
        }
        if (!manifestNode.isObject) {
            val d = VerificationDefect("CHK-01", "ERR_MALFORMED_JSON", "exit_manifest_v1.json must be a JSON object", "exit_manifest_v1.json")
            return Sw01VerificationReport("FAIL", bundleRoot.toString(), "", manifestSha, 0, 9, listOf(CheckResult("CHK-01", "Manifest & Structure", false, 1)), listOf(d))
        }
        val entityId = if (manifestNode.get("entity_id")?.isTextual == true) manifestNode.get("entity_id").asText() else ""
        var manifestFiscalYear = -1

        // Parsed bundle tables populated in CHK-01 and shared cleanly across CHK-02..CHK-09.
        var events: List<Map<String, Any?>> = emptyList()
        var legs: List<Map<String, Any?>> = emptyList()
        var lots: List<Map<String, Any?>> = emptyList()
        var allocs: List<Map<String, Any?>> = emptyList()
        var links: List<Map<String, Any?>> = emptyList()
        var eobjs: List<Map<String, Any?>> = emptyList()
        var acts: List<Map<String, Any?>> = emptyList()
        var t1Masters: Map<String, Any?> = emptyMap()
        var rp06a: Map<String, Any?> = emptyMap()
        var l2Snapshot: Map<String, Any?> = emptyMap()
        var approverCrosswalk: Map<String, Any?> = emptyMap()
        var wrappedKeysObj: Map<String, Any?> = emptyMap()
        var delCertsObj: Map<String, Any?> = emptyMap()
        var legalHoldsObj: Map<String, Any?> = emptyMap()
        var readLeaves: List<Map<String, Any?>> = emptyList()
        var blobManifest: List<Map<String, Any?>> = emptyList()

        // CHK-01: Manifest, Closed Schemas, Symlink/Dir Guard, Zero Stray/Factory Paths, Strict PK Uniqueness, Counts/Totals, Raw PII Scan
        recordCheck("CHK-01", "Manifest, File Integrity, PK Uniqueness & Counts") { errs ->
            checkExactJsonNodeKeys(manifestNode, KEYS_MANIFEST, "exit_manifest_v1.json", errs)
            val expSchema = manifestNode.get("export_schema_version")
            if (expSchema == null || !expSchema.isTextual || expSchema.asText() != CpaVerifierModule.SW01_EXPORT_SCHEMA_VERSION) {
                errs.add(VerificationDefect("CHK-01", "ERR_SCHEMA_VERSION_MISMATCH", "Expected ${CpaVerifierModule.SW01_EXPORT_SCHEMA_VERSION}"))
            }
            val sigAlgNode = manifestNode.get("sig_alg")
            if (sigAlgNode == null || !sigAlgNode.isTextual || sigAlgNode.asText() != CpaVerifierModule.HARDENED_SIG_ALG) {
                errs.add(VerificationDefect("CHK-01", "ERR_SIG_ALG_DOWNGRADE", "Expected ${CpaVerifierModule.HARDENED_SIG_ALG}"))
            }
            if (entityId.isBlank()) {
                errs.add(VerificationDefect("CHK-01", "ERR_ENTITY_ID_MISSING", "Blank or non-string entity_id in manifest"))
            }
            val fyNode = manifestNode.get("fiscal_year")
            if (fyNode == null || !fyNode.isIntegralNumber || !fyNode.canConvertToInt()) {
                errs.add(VerificationDefect("CHK-01", "ERR_FISCAL_YEAR_MISMATCH", "fiscal_year in manifest must be a JSON integer"))
            } else {
                manifestFiscalYear = fyNode.intValue()
                if (manifestFiscalYear !in 2000..2100) {
                    errs.add(VerificationDefect("CHK-01", "ERR_FISCAL_YEAR_MISMATCH", "Out-of-range fiscal_year=$manifestFiscalYear"))
                }
            }

            val filesNode = manifestNode.get("files")
            if (filesNode == null || !filesNode.isObject) {
                errs.add(VerificationDefect("CHK-01", "ERR_MANIFEST_FILES_MISSING", "Missing files map in manifest"))
                return@recordCheck
            }
            val manifestFilePaths = linkedSetOf<String>()
            val it = filesNode.fields()
            while (it.hasNext()) {
                val (relPath, meta) = it.next()
                manifestFilePaths.add(relPath)
                if (FACTORY_LEAK_TOKENS.any { relPath.lowercase().contains(it) }) {
                    errs.add(VerificationDefect("CHK-01", "ERR_FACTORY_LEAK_IN_EXIT_BLOCKED", "Forbidden factory path in bundle: $relPath", relPath))
                }
                if (relPath.startsWith("/") || relPath.contains("..") || relPath.contains('\\')) {
                    errs.add(VerificationDefect("CHK-01", "ERR_PATH_TRAVERSAL_OR_SYMLINK", "Illegal path in manifest: $relPath", relPath))
                    continue
                }
                if (!meta.isObject) {
                    errs.add(VerificationDefect("CHK-01", "ERR_MALFORMED_JSON", "Manifest file descriptor must be object: $relPath", relPath))
                    continue
                }
                checkExactJsonNodeKeys(meta, KEYS_MANIFEST_FILE, "exit_manifest_v1.files.$relPath", errs)
                val resolved = bundleRoot.resolve(relPath).normalize()
                if (!resolved.startsWith(bundleRoot) || hasSymlinkSegment(bundleRoot, resolved) ||
                    !Files.isRegularFile(resolved, LinkOption.NOFOLLOW_LINKS)
                ) {
                    errs.add(VerificationDefect("CHK-01", "ERR_PATH_TRAVERSAL_OR_SYMLINK", "Missing, escaped, or symlink file: $relPath", relPath))
                    continue
                }
                val realResolved = resolved.toRealPath()
                if (!realResolved.startsWith(bundleRoot)) {
                    errs.add(VerificationDefect("CHK-01", "ERR_PATH_TRAVERSAL_OR_SYMLINK", "Canonical path escapes bundle root: $relPath", relPath))
                    continue
                }
                val bytes = Files.readAllBytes(realResolved)
                val actualSha = CanonicalJson.sha256Tagged(bytes)
                val shaNode = meta.get("sha256")
                val bytesNode = meta.get("bytes")
                val expectedSha = if (shaNode != null && shaNode.isTextual) shaNode.asText() else null
                val expectedBytes = if (bytesNode != null && bytesNode.isIntegralNumber && bytesNode.canConvertToLong()) bytesNode.longValue() else -1L
                if (expectedSha == null || !SHA256_TAGGED_REGEX.matches(expectedSha) || actualSha != expectedSha) {
                    errs.add(VerificationDefect("CHK-01", "ERR_FILE_SHA256_MISMATCH", "SHA-256 mismatch on $relPath (expected=$expectedSha actual=$actualSha)", relPath))
                }
                if (bytesNode == null || !bytesNode.isIntegralNumber || bytes.size.toLong() != expectedBytes) {
                    errs.add(VerificationDefect("CHK-01", "ERR_FILE_SIZE_MISMATCH", "Byte size mismatch or non-integer bytes on $relPath", relPath))
                }
            }

            for (req in REQUIRED_FILES) {
                if (req !in manifestFilePaths) {
                    errs.add(VerificationDefect("CHK-01", "ERR_REQUIRED_FILE_MISSING", "Required SW01 file missing from manifest: $req", req))
                }
            }
            for (extra in manifestFilePaths - REQUIRED_FILES) {
                errs.add(VerificationDefect("CHK-01", "ERR_UNEXPECTED_MANIFEST_FILE", "Unexpected non-canonical file in manifest: $extra", extra))
            }

            // Fail-closed filesystem walk: check symlinks & factory tokens BEFORE directory check, and reject unlisted subdirectories (B-02)
            Files.walk(bundleRoot).use { stream ->
                stream.forEach { p ->
                    if (p == bundleRoot) return@forEach
                    val rel = bundleRoot.relativize(p).toString().replace('\\', '/')
                    if (FACTORY_LEAK_TOKENS.any { rel.lowercase().contains(it) }) {
                        errs.add(VerificationDefect("CHK-01", "ERR_FACTORY_LEAK_IN_EXIT_BLOCKED", "Forbidden factory path on disk: $rel", rel))
                    }
                    if (Files.isSymbolicLink(p)) {
                        errs.add(VerificationDefect("CHK-01", "ERR_PATH_TRAVERSAL_OR_SYMLINK", "Symlink forbidden inside bundle: $rel", rel))
                        return@forEach
                    }
                    if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
                        if (rel !in ALLOWED_SUBDIRS) {
                            errs.add(VerificationDefect("CHK-01", "ERR_UNLISTED_BUNDLE_DIR", "Unlisted directory inside bundle: $rel", rel))
                        }
                        return@forEach
                    }
                    if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                        errs.add(VerificationDefect("CHK-01", "ERR_UNLISTED_BUNDLE_FILE", "Non-regular file inside bundle: $rel", rel))
                    } else if (rel != "exit_manifest_v1.json" && rel !in manifestFilePaths) {
                        errs.add(VerificationDefect("CHK-01", "ERR_UNLISTED_BUNDLE_FILE", "Unlisted stray file inside bundle: $rel", rel))
                    }
                }
            }
            if (errs.isNotEmpty()) return@recordCheck

            events = readJsonlStrict(bundleRoot.resolve("b1_events.jsonl"), "b1_events.jsonl")
            legs = readJsonlStrict(bundleRoot.resolve("b1_ledger_legs.jsonl"), "b1_ledger_legs.jsonl")
            lots = readJsonlStrict(bundleRoot.resolve("b1_lot_genealogy.jsonl"), "b1_lot_genealogy.jsonl")
            allocs = readJsonlStrict(bundleRoot.resolve("b1_settlement_allocs.jsonl"), "b1_settlement_allocs.jsonl")
            links = readJsonlStrict(bundleRoot.resolve("b1_record_links.jsonl"), "b1_record_links.jsonl")
            eobjs = readJsonlStrict(bundleRoot.resolve("b1_evidence_objects.jsonl"), "b1_evidence_objects.jsonl")
            acts = readJsonlStrict(bundleRoot.resolve("t3_sealed_acts.jsonl"), "t3_sealed_acts.jsonl")
            t1Masters = readJsonObjectStrict(bundleRoot.resolve("t1_masters_and_periods.json"), "t1_masters_and_periods.json")
            rp06a = readJsonObjectStrict(bundleRoot.resolve("rp06a_opening_balance_bridge.json"), "rp06a_opening_balance_bridge.json")
            l2Snapshot = readJsonObjectStrict(bundleRoot.resolve("layer2_custom_rules_snapshot.json"), "layer2_custom_rules_snapshot.json")
            approverCrosswalk = readJsonObjectStrict(bundleRoot.resolve("statutory_approver_crosswalk.json"), "statutory_approver_crosswalk.json")
            wrappedKeysObj = readJsonObjectStrict(bundleRoot.resolve("pii_governance/wrapped_field_keys.json"), "pii_governance/wrapped_field_keys.json")
            delCertsObj = readJsonObjectStrict(bundleRoot.resolve("pii_governance/deletion_certificates.json"), "pii_governance/deletion_certificates.json")
            legalHoldsObj = readJsonObjectStrict(bundleRoot.resolve("pii_governance/legal_holds.json"), "pii_governance/legal_holds.json")
            readLeaves = readJsonlStrict(bundleRoot.resolve("pii_governance/read_access_merkle_leaves.jsonl"), "pii_governance/read_access_merkle_leaves.jsonl")
            blobManifest = readJsonlStrict(bundleRoot.resolve("raw_voucher_blobs/blob_archive_manifest.jsonl"), "raw_voucher_blobs/blob_archive_manifest.jsonl")

            // Closed-schema exact key-set checks + cross-file entity_id / fiscal_year / schema_version parity (B-07)
            events.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_EVENT, "b1_events.jsonl[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "b1_events.jsonl[$idx]", errs)
            }
            legs.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_LEG, "b1_ledger_legs.jsonl[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "b1_ledger_legs.jsonl[$idx]", errs)
            }
            lots.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_LOT, "b1_lot_genealogy.jsonl[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "b1_lot_genealogy.jsonl[$idx]", errs)
            }
            allocs.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_ALLOC, "b1_settlement_allocs.jsonl[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "b1_settlement_allocs.jsonl[$idx]", errs)
            }
            links.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_LINK, "b1_record_links.jsonl[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "b1_record_links.jsonl[$idx]", errs)
            }
            eobjs.forEachIndexed { idx, row ->
                if (row.containsKey("pii_vault_refs")) {
                    errs.add(VerificationDefect("CHK-01", "ERR_PII_REF_LEAK", "pii_vault_refs leaked into SW01 evidence: ${row["evidence_id"]}"))
                }
                checkExactKeys(row, KEYS_EOBJ, "b1_evidence_objects.jsonl[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "b1_evidence_objects.jsonl[$idx]", errs)
            }
            acts.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_T3_ACT, "t3_sealed_acts.jsonl[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "t3_sealed_acts.jsonl[$idx]", errs)
            }
            checkExactKeys(t1Masters, KEYS_T1_ROOT, "t1_masters_and_periods.json", errs)
            checkEntityId(t1Masters["entity_id"], entityId, "t1_masters_and_periods.json", errs)
            requireMapList(t1Masters["t3_entity_chain_head"], "t1_masters.t3_entity_chain_head").forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_CHAIN_HEAD, "t1_masters.t3_entity_chain_head[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "t1_masters.t3_entity_chain_head[$idx]", errs)
            }
            val t1LeRows = requireMapList(t1Masters["t1_legal_entity"], "t1_masters.t1_legal_entity")
            t1LeRows.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_T1_LE, "t1_masters.t1_legal_entity[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "t1_masters.t1_legal_entity[$idx]", errs)
            }
            val t1CpRows = requireMapList(t1Masters["t1_counterparty"], "t1_masters.t1_counterparty")
            t1CpRows.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_T1_CP, "t1_masters.t1_counterparty[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "t1_masters.t1_counterparty[$idx]", errs)
            }
            val t1ItemRows = requireMapList(t1Masters["t1_item"], "t1_masters.t1_item")
            t1ItemRows.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_T1_ITEM, "t1_masters.t1_item[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "t1_masters.t1_item[$idx]", errs)
            }
            val t1PeriodRows = requireMapList(t1Masters["periods"], "t1_masters.periods")
            t1PeriodRows.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_PERIOD, "t1_masters.periods[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "t1_masters.periods[$idx]", errs)
            }
            val t1SeatRows = requireMapList(t1Masters["t1_org_seats"], "t1_masters.t1_org_seats")
            t1SeatRows.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_T1_SEAT, "t1_masters.t1_org_seats[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "t1_masters.t1_org_seats[$idx]", errs)
            }
            val t1HoldRows = requireMapList(t1Masters["t1_seat_holdings"], "t1_masters.t1_seat_holdings")
            t1HoldRows.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_T1_HOLDING, "t1_masters.t1_seat_holdings[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "t1_masters.t1_seat_holdings[$idx]", errs)
            }
            val t1PinRows = requireMapList(t1Masters["t1_entity_pack_pins"], "t1_masters.t1_entity_pack_pins")
            t1PinRows.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_T1_PACK_PIN, "t1_masters.t1_entity_pack_pins[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "t1_masters.t1_entity_pack_pins[$idx]", errs)
            }

            checkExactKeys(rp06a, KEYS_RP06A, "rp06a_opening_balance_bridge.json", errs)
            if (rp06a["schema_version"] != "Rp06aOpeningBalanceBridgeV1") {
                errs.add(VerificationDefect("CHK-01", "ERR_SCHEMA_VERSION_MISMATCH", "Unexpected rp06a schema_version=${rp06a["schema_version"]}"))
            }
            checkEntityId(rp06a["entity_id"], entityId, "rp06a_opening_balance_bridge.json", errs)
            if (rp06a["fiscal_year"] != manifestFiscalYear.toLong()) {
                errs.add(VerificationDefect("CHK-01", "ERR_FISCAL_YEAR_MISMATCH", "rp06a fiscal_year=${rp06a["fiscal_year"]} != $manifestFiscalYear"))
            }

            checkExactKeys(l2Snapshot, KEYS_L2_ROOT, "layer2_custom_rules_snapshot.json", errs)
            if (l2Snapshot["schema_version"] != "Layer2CustomRulesSnapshotV1") {
                errs.add(VerificationDefect("CHK-01", "ERR_SCHEMA_VERSION_MISMATCH", "Unexpected layer2 schema_version=${l2Snapshot["schema_version"]}"))
            }
            checkEntityId(l2Snapshot["entity_id"], entityId, "layer2_custom_rules_snapshot.json", errs)
            if (l2Snapshot["fiscal_year"] != manifestFiscalYear.toLong()) {
                errs.add(VerificationDefect("CHK-01", "ERR_FISCAL_YEAR_MISMATCH", "layer2 fiscal_year=${l2Snapshot["fiscal_year"]} != $manifestFiscalYear"))
            }
            val l2RulesRows = requireMapList(l2Snapshot["rules"], "layer2_custom_rules_snapshot.rules")
            l2RulesRows.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_L2_RULE, "layer2_custom_rules_snapshot.rules[$idx]", errs)
            }

            checkExactKeys(approverCrosswalk, KEYS_CROSSWALK_ROOT, "statutory_approver_crosswalk.json", errs)
            if (approverCrosswalk["schema_version"] != "StatutoryApproverCrosswalkV1") {
                errs.add(VerificationDefect("CHK-01", "ERR_SCHEMA_VERSION_MISMATCH", "Unexpected crosswalk schema_version=${approverCrosswalk["schema_version"]}"))
            }
            checkEntityId(approverCrosswalk["entity_id"], entityId, "statutory_approver_crosswalk.json", errs)
            val crosswalkRows = requireMapList(approverCrosswalk["entries"], "statutory_approver_crosswalk.entries")
            crosswalkRows.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_CROSSWALK_ENTRY, "statutory_approver_crosswalk.entries[$idx]", errs)
            }

            checkExactKeys(wrappedKeysObj, KEYS_WRAPPED_KEYS_ROOT, "pii_governance/wrapped_field_keys.json", errs)
            if (wrappedKeysObj["schema_version"] != "WrappedFieldKeysV1") {
                errs.add(VerificationDefect("CHK-01", "ERR_SCHEMA_VERSION_MISMATCH", "Unexpected wrapped_field_keys schema_version=${wrappedKeysObj["schema_version"]}"))
            }
            checkEntityId(wrappedKeysObj["entity_id"], entityId, "pii_governance/wrapped_field_keys.json", errs)
            val wrappedKeyRows = requireMapList(wrappedKeysObj["keys"], "pii_governance/wrapped_field_keys.keys")
            wrappedKeyRows.forEachIndexed { idx, row ->
                if (row.containsKey("key_material_b64")) {
                    errs.add(VerificationDefect("CHK-01", "ERR_RAW_DEK_LEAK_FORBIDDEN", "Raw key_material_b64 exposed in wrapped_field_keys.json[$idx]"))
                }
                checkExactKeys(row, KEYS_WRAPPED_KEY, "pii_governance/wrapped_field_keys.keys[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "pii_governance/wrapped_field_keys.keys[$idx]", errs)
            }

            checkExactKeys(delCertsObj, KEYS_DEL_CERTS_ROOT, "pii_governance/deletion_certificates.json", errs)
            if (delCertsObj["schema_version"] != "DeletionCertificatesV1") {
                errs.add(VerificationDefect("CHK-01", "ERR_SCHEMA_VERSION_MISMATCH", "Unexpected deletion_certificates schema_version=${delCertsObj["schema_version"]}"))
            }
            checkEntityId(delCertsObj["entity_id"], entityId, "pii_governance/deletion_certificates.json", errs)
            val delCertRows = requireMapList(delCertsObj["certificates"], "pii_governance/deletion_certificates.certificates")
            delCertRows.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_DEL_CERT, "pii_governance/deletion_certificates.certificates[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "pii_governance/deletion_certificates.certificates[$idx]", errs)
            }

            checkExactKeys(legalHoldsObj, KEYS_LEGAL_HOLDS_ROOT, "pii_governance/legal_holds.json", errs)
            if (legalHoldsObj["schema_version"] != "LegalHoldsV1") {
                errs.add(VerificationDefect("CHK-01", "ERR_SCHEMA_VERSION_MISMATCH", "Unexpected legal_holds schema_version=${legalHoldsObj["schema_version"]}"))
            }
            checkEntityId(legalHoldsObj["entity_id"], entityId, "pii_governance/legal_holds.json", errs)
            val legalHoldRows = requireMapList(legalHoldsObj["holds"], "pii_governance/legal_holds.holds")
            legalHoldRows.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_LEGAL_HOLD, "pii_governance/legal_holds.holds[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "pii_governance/legal_holds.holds[$idx]", errs)
            }

            readLeaves.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_READ_LEAF, "pii_governance/read_access_merkle_leaves.jsonl[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "pii_governance/read_access_merkle_leaves.jsonl[$idx]", errs)
            }
            blobManifest.forEachIndexed { idx, row ->
                checkExactKeys(row, KEYS_BLOB_MANIFEST, "raw_voucher_blobs/blob_archive_manifest.jsonl[$idx]", errs)
                checkEntityId(row["entity_id"], entityId, "raw_voucher_blobs/blob_archive_manifest.jsonl[$idx]", errs)
            }

            // Recursive raw-PII scan across ALL 16 exported bundle files:
            // ONLY b1_events.jsonl[*].text_envelopes_json.<slot>.ciphertext_b64 is exempted (and verified as valid AES-GCM Base64 in CHK-04).
            val allowedCiphertextPathRegex = Regex("""^b1_events\.jsonl\[\d+\]\.text_envelopes_json\.[^.]+\.ciphertext_b64$""")
            val allBundleDocs = listOf(
                "b1_events.jsonl" to events,
                "b1_ledger_legs.jsonl" to legs,
                "b1_lot_genealogy.jsonl" to lots,
                "b1_settlement_allocs.jsonl" to allocs,
                "b1_record_links.jsonl" to links,
                "b1_evidence_objects.jsonl" to eobjs,
                "t3_sealed_acts.jsonl" to acts,
                "t1_masters_and_periods.json" to t1Masters,
                "rp06a_opening_balance_bridge.json" to rp06a,
                "layer2_custom_rules_snapshot.json" to l2Snapshot,
                "statutory_approver_crosswalk.json" to approverCrosswalk,
                "pii_governance/wrapped_field_keys.json" to wrappedKeysObj,
                "pii_governance/deletion_certificates.json" to delCertsObj,
                "pii_governance/legal_holds.json" to legalHoldsObj,
                "pii_governance/read_access_merkle_leaves.jsonl" to readLeaves,
                "raw_voucher_blobs/blob_archive_manifest.jsonl" to blobManifest,
            )
            for ((docName, docVal) in allBundleDocs) {
                val piiHit = Sw01CanonicalHash.findRawPiiPath(
                    value = docVal,
                    path = docName,
                    skipPathPredicate = if (docName == "b1_events.jsonl") {
                        { p -> allowedCiphertextPathRegex.matches(p) }
                    } else {
                        { false }
                    },
                )
                if (piiHit != null) {
                    errs.add(VerificationDefect("CHK-01", "ERR_RAW_PII_LEAK_FORBIDDEN", "Raw PII pattern detected at $piiHit", piiHit))
                }
            }

            // B-01 & B-04: Strict Duplicate Primary & Natural Key Rejection across ALL tables (incl. all T1 arrays & crosswalk)
            checkUniqueKey(events, "b1_events.jsonl", "event_id", errs) { it["event_id"]?.toString() }
            checkUniqueKey(events, "b1_events.jsonl", "(entity,period,type,record_id,ver)", errs) {
                "${it["entity_id"]}|${it["attributed_period"]}|${it["record_type"]}|${it["record_id"]}|${it["version_no"]}"
            }
            checkUniqueKey(legs, "b1_ledger_legs.jsonl", "leg_id", errs) { it["leg_id"]?.toString() }
            checkUniqueKey(lots, "b1_lot_genealogy.jsonl", "edge_id", errs) { it["edge_id"]?.toString() }
            checkUniqueKey(allocs, "b1_settlement_allocs.jsonl", "alloc_id", errs) { it["alloc_id"]?.toString() }
            checkUniqueKey(links, "b1_record_links.jsonl", "link_id", errs) { it["link_id"]?.toString() }
            checkUniqueKey(eobjs, "b1_evidence_objects.jsonl", "evidence_id", errs) { it["evidence_id"]?.toString() }
            checkUniqueKey(acts, "t3_sealed_acts.jsonl", "act_id", errs) { it["act_id"]?.toString() }
            checkUniqueKey(acts, "t3_sealed_acts.jsonl", "(chain_id,t3_seq)", errs) { "${it["chain_id"]}|${it["t3_seq"]}" }
            checkUniqueKey(acts, "t3_sealed_acts.jsonl", "bundle_id", errs) { it["bundle_id"]?.toString() }
            checkUniqueKey(blobManifest, "blob_archive_manifest.jsonl", "evidence_id", errs) { it["evidence_id"]?.toString() }
            checkUniqueKey(readLeaves, "read_access_merkle_leaves.jsonl", "log_id", errs) { it["log_id"]?.toString() }
            checkUniqueKey(wrappedKeyRows, "wrapped_field_keys.json", "key_token_id", errs) { it["key_token_id"]?.toString() }
            checkUniqueKey(delCertRows, "deletion_certificates.json", "cert_id", errs) { it["cert_id"]?.toString() }
            checkUniqueKey(legalHoldRows, "legal_holds.json", "hold_id", errs) { it["hold_id"]?.toString() }
            checkUniqueKey(requireMapList(t1Masters["t3_entity_chain_head"], "t1_masters.t3_entity_chain_head"), "t1_masters.t3_entity_chain_head", "(entity_id,chain_id)", errs) {
                "${it["entity_id"]}|${it["chain_id"]}"
            }
            checkUniqueKey(t1LeRows, "t1_masters.t1_legal_entity", "row_id", errs) { it["row_id"]?.toString() }
            checkUniqueKey(t1LeRows.filter { optLong(it["valid_to_seq"]) == null }, "t1_masters.t1_legal_entity(active)", "entity_id", errs) { it["entity_id"]?.toString() }

            checkUniqueKey(t1CpRows, "t1_masters.t1_counterparty", "row_id", errs) { it["row_id"]?.toString() }
            checkUniqueKey(t1CpRows.filter { optLong(it["valid_to_seq"]) == null }, "t1_masters.t1_counterparty(active)", "party_id", errs) { it["party_id"]?.toString() }

            checkUniqueKey(t1ItemRows, "t1_masters.t1_item", "row_id", errs) { it["row_id"]?.toString() }
            checkUniqueKey(t1ItemRows.filter { optLong(it["valid_to_seq"]) == null }, "t1_masters.t1_item(active)", "item_id", errs) { it["item_id"]?.toString() }

            checkUniqueKey(t1PeriodRows, "t1_masters.periods", "row_id", errs) { it["row_id"]?.toString() }
            checkUniqueKey(t1PeriodRows.filter { optLong(it["valid_to_seq"]) == null }, "t1_masters.periods(active)", "(book_id,period_id)", errs) {
                "${it["book_id"]}|${it["period_id"]}"
            }

            checkUniqueKey(t1SeatRows, "t1_masters.t1_org_seats", "row_id", errs) { it["row_id"]?.toString() }
            checkUniqueKey(t1SeatRows.filter { optLong(it["valid_to_seq"]) == null }, "t1_masters.t1_org_seats(active)", "seat_id", errs) { it["seat_id"]?.toString() }

            checkUniqueKey(t1HoldRows, "t1_masters.t1_seat_holdings", "row_id", errs) { it["row_id"]?.toString() }
            checkUniqueKey(t1HoldRows, "t1_masters.t1_seat_holdings", "holding_id", errs) { it["holding_id"]?.toString() }

            checkUniqueKey(t1PinRows, "t1_masters.t1_entity_pack_pins", "row_id", errs) { it["row_id"]?.toString() }
            checkUniqueKey(t1PinRows, "t1_masters.t1_entity_pack_pins", "(pack_id,pack_semver)", errs) {
                "${it["pack_id"]}|${it["pack_semver"]}"
            }

            checkUniqueKey(crosswalkRows, "statutory_approver_crosswalk.json", "holding_id", errs) {
                it["holding_id"]?.toString()
            }
            checkUniqueKey(l2RulesRows, "layer2_custom_rules_snapshot.json", "row_id", errs) { it["row_id"]?.toString() }
            checkUniqueKey(l2RulesRows, "layer2_custom_rules_snapshot.json", "calc_id", errs) { it["calc_id"]?.toString() }
            checkUniqueKey(l2RulesRows, "layer2_custom_rules_snapshot.json", "(pack_id,pack_semver)", errs) {
                "${it["pack_id"]}|${it["pack_semver"]}"
            }

            // B-01 / B-05 / B-07: Strict JSON-integral exit_manifest_v1.json statutory_counts & statutory_totals reconciliation
            val countsNode = manifestNode.get("statutory_counts")
            val statCurrencyLegs = legs.filter { it["book_id"] == "STATUTORY" && it["resource_class"] == "CURRENCY" }
            val physInvLegs = legs.filter { it["book_id"] == "PHYSICAL" && it["resource_class"] == "INVENTORY_LOT" }
            val actualCounts = mapOf(
                "events" to events.size,
                "ledger_legs" to legs.size,
                "statutory_currency_legs" to statCurrencyLegs.size,
                "physical_inventory_legs" to physInvLegs.size,
                "lot_genealogy" to lots.size,
                "settlement_allocs" to allocs.size,
                "record_links" to links.size,
                "evidence_objects" to eobjs.size,
                "t3_sealed_acts" to acts.size,
                "blob_archive_manifest" to blobManifest.size,
                "wrapped_field_keys" to wrappedKeyRows.size,
                "deletion_certificates" to delCertRows.size,
                "legal_holds" to legalHoldRows.size,
                "read_access_merkle_leaves" to readLeaves.size,
                "layer2_rules" to l2RulesRows.size,
            )
            if (countsNode == null || !countsNode.isObject) {
                errs.add(VerificationDefect("CHK-01", "ERR_MANIFEST_COUNT_MISMATCH", "Missing statutory_counts in exit_manifest_v1.json"))
            } else {
                checkExactJsonNodeKeys(countsNode, actualCounts.keys, "exit_manifest_v1.statutory_counts", errs)
                for ((k, actual) in actualCounts) {
                    val vNode = countsNode.get(k)
                    if (vNode == null || !vNode.isIntegralNumber || !vNode.canConvertToInt() || vNode.intValue() != actual) {
                        errs.add(VerificationDefect("CHK-01", "ERR_MANIFEST_COUNT_MISMATCH", "statutory_counts.$k claimed=${vNode?.toString()} actual=$actual", k))
                    }
                }
            }
            val totalsNode = manifestNode.get("statutory_totals")
            var actualDebitBig = BigInteger.ZERO
            var actualCreditBig = BigInteger.ZERO
            for (sl in statCurrencyLegs) {
                val amt = BigInteger.valueOf(toLong(sl["functional_amount"]))
                if (amt > BigInteger.ZERO) actualDebitBig = actualDebitBig.add(amt)
                else if (amt < BigInteger.ZERO) actualCreditBig = actualCreditBig.add(amt.negate())
            }
            if (totalsNode == null || !totalsNode.isObject) {
                errs.add(VerificationDefect("CHK-01", "ERR_MANIFEST_TOTAL_MISMATCH", "Missing statutory_totals in exit_manifest_v1.json"))
            } else {
                checkExactJsonNodeKeys(totalsNode, KEYS_MANIFEST_TOTALS, "exit_manifest_v1.statutory_totals", errs)
                val drNode = totalsNode.get("statutory_debit_total_minor")
                val crNode = totalsNode.get("statutory_credit_total_minor")
                val driftNode = totalsNode.get("net_drift_minor")
                if (drNode == null || !drNode.isIntegralNumber || !drNode.canConvertToLong() ||
                    crNode == null || !crNode.isIntegralNumber || !crNode.canConvertToLong() ||
                    driftNode == null || !driftNode.isIntegralNumber || !driftNode.canConvertToLong() ||
                    BigInteger.valueOf(drNode.longValue()) != actualDebitBig ||
                    BigInteger.valueOf(crNode.longValue()) != actualCreditBig ||
                    driftNode.longValue() != 0L
                ) {
                    errs.add(
                        VerificationDefect(
                            "CHK-01",
                            "ERR_MANIFEST_TOTAL_MISMATCH",
                            "statutory_totals mismatch or non-integer field (claimed dr=$drNode cr=$crNode drift=$driftNode vs actual dr=$actualDebitBig cr=$actualCreditBig)",
                        ),
                    )
                }
            }

            // HR Compartment leak check across exported records (incl. derived_wall_set per Spec 4A v5.2 §1(2))
            for (ev in events) {
                val evId = ev["event_id"].toString()
                val comp = ev["compartment_id"]?.toString().orEmpty()
                val tags = requireStringList(ev["security_fence_tags"], "b1_events($evId).security_fence_tags")
                val wallSet = requireStringList(ev["derived_wall_set"], "b1_events($evId).derived_wall_set")
                if (comp in Sw01CanonicalHash.HR_EXCLUDED_COMPARTMENTS ||
                    tags.any { it in Sw01CanonicalHash.HR_EXCLUDED_FENCE_TAGS } ||
                    wallSet.any { it in Sw01CanonicalHash.HR_EXCLUDED_COMPARTMENTS || it in Sw01CanonicalHash.HR_EXCLUDED_FENCE_TAGS }
                ) {
                    errs.add(VerificationDefect("CHK-01", "ERR_HR_COMPARTMENT_LEAK", "HR restricted event leaked into SW01: $evId", evId))
                }
            }
            for (l in legs) {
                if (l["compartment_id"]?.toString().orEmpty() in Sw01CanonicalHash.HR_EXCLUDED_COMPARTMENTS) {
                    errs.add(VerificationDefect("CHK-01", "ERR_HR_COMPARTMENT_LEAK", "HR restricted leg leaked into SW01: ${l["leg_id"]}"))
                }
            }
            for (eo in eobjs) {
                val eoid = eo["evidence_id"].toString()
                val comp = eo["compartment_id"]?.toString().orEmpty()
                val tags = requireStringList(eo["security_fence_tags"], "b1_evidence_objects($eoid).security_fence_tags")
                if (comp in Sw01CanonicalHash.HR_EXCLUDED_COMPARTMENTS || tags.any { it in Sw01CanonicalHash.HR_EXCLUDED_FENCE_TAGS }) {
                    errs.add(VerificationDefect("CHK-01", "ERR_HR_COMPARTMENT_LEAK", "HR restricted evidence leaked into SW01: $eoid", eoid))
                }
            }
        }

        // Abort downstream checks cleanly if manifest/parsing failed structurally
        if (events.isEmpty() && acts.isEmpty() && defects.isNotEmpty()) {
            val remaining = listOf(
                "CHK-02" to "Double-Entry & Settlement Conservation",
                "CHK-03" to "T3 Hash Chain, Heads & Residency",
                "CHK-04" to "B1-to-T3 Multiset Sealing & Ciphertext",
                "CHK-05" to "Zero-AI Approver & Unconditional WYSIWYS",
                "CHK-06" to "Symmetric RP06A Opening Bridge",
                "CHK-07" to "White-Box Layer-2 Custom Math",
                "CHK-08" to "PIPA §21, SMT, Hourly Merkle & Blobs",
                "CHK-09" to "Period Locks, Crosswalk, K-GAAS 240 & §398",
            )
            for ((cid, cname) in remaining) {
                checkResults.add(CheckResult(cid, cname, false, 0))
            }
            return Sw01VerificationReport("FAIL", bundleRoot.toString(), entityId, manifestSha, 0, 9, checkResults, defects)
        }

        val eventsById = events.associateBy { it["event_id"].toString() }
        val legsById = legs.associateBy { it["leg_id"].toString() }
        val actsById = acts.associateBy { it["act_id"].toString() }

        // CHK-02: Double-Entry Conservation (BigInteger exact, zero Long overflow), Physical Book Fence & Settlement Conservation (M-03)
        recordCheck("CHK-02", "Double-Entry & Settlement Conservation") { errs ->
            if (legs.isEmpty()) {
                errs.add(VerificationDefect("CHK-02", "ERR_EMPTY_LEDGER", "Zero ledger_leg rows in SW01 bundle"))
                return@recordCheck
            }
            val legsByEvent = legs.groupBy { it["event_id"].toString() }
            var globalStatSum = BigInteger.ZERO
            for ((evId, evLegs) in legsByEvent) {
                val txnSums = linkedMapOf<String, BigInteger>()
                val funcSums = linkedMapOf<String, BigInteger>()
                for (l in evLegs) {
                    val rc = l["resource_class"].toString()
                    val bk = l["book_id"].toString()
                    if (rc == "INVENTORY_LOT" && bk != "PHYSICAL") {
                        errs.add(VerificationDefect("CHK-02", "ERR_INVENTORY_MUST_USE_PHYSICAL_BOOK", "INVENTORY_LOT leg ${l["leg_id"]} in book '$bk'", l["leg_id"].toString()))
                    }
                    val txnKey = "$bk|$rc|${l["item_id"]}|${l["lot_id"]}|${l["unit_code"]}|${l["unit_scale"]}"
                    val txnAmt = BigInteger.valueOf(toLong(l["txn_amount"]))
                    val funcAmt = BigInteger.valueOf(toLong(l["functional_amount"]))
                    txnSums[txnKey] = (txnSums[txnKey] ?: BigInteger.ZERO).add(txnAmt)
                    if (rc == "CURRENCY") {
                        val fKey = "$bk|CURRENCY|${l["functional_currency"]}"
                        funcSums[fKey] = (funcSums[fKey] ?: BigInteger.ZERO).add(funcAmt)
                        if (bk == "STATUTORY") globalStatSum = globalStatSum.add(funcAmt)
                    }
                }
                for ((k, sum) in txnSums) {
                    if (sum != BigInteger.ZERO) {
                        errs.add(VerificationDefect("CHK-02", "ERR_NON_ZERO_SUM_UNIT_LEGS", "Event $evId txn sum=$sum on $k", evId))
                    }
                }
                for ((k, sum) in funcSums) {
                    if (sum != BigInteger.ZERO) {
                        errs.add(VerificationDefect("CHK-02", "ERR_TRIAL_BALANCE_DRIFT", "Event $evId functional sum=$sum on $k", evId))
                    }
                }
            }
            if (globalStatSum != BigInteger.ZERO) {
                errs.add(VerificationDefect("CHK-02", "ERR_TRIAL_BALANCE_DRIFT", "Global statutory Trial Balance drift=$globalStatSum"))
            }

            // Settlement allocations: BigInteger conservation on BOTH settled & settling legs + account/book/opposite-sign/reversal checks (M-03)
            val settledTxnSum = linkedMapOf<String, BigInteger>()
            val settlingTxnSum = linkedMapOf<String, BigInteger>()
            val settledFuncSum = linkedMapOf<String, BigInteger>()
            val settlingFuncSum = linkedMapOf<String, BigInteger>()
            for (a in allocs) {
                val aid = a["alloc_id"].toString()
                val settledId = a["settled_leg_id"].toString()
                val settlingId = a["settling_leg_id"].toString()
                if (settledId == settlingId) {
                    errs.add(VerificationDefect("CHK-02", "ERR_SETTLEMENT_SELF_LINK", "Alloc $aid settles leg against itself ($settledId)", aid))
                    continue
                }
                val settledLeg = legsById[settledId]
                val settlingLeg = legsById[settlingId]
                if (settledLeg == null || settlingLeg == null) {
                    errs.add(VerificationDefect("CHK-02", "ERR_SETTLEMENT_MISSING_LEG", "Alloc $aid references missing leg", aid))
                    continue
                }
                if (a["settled_leg_period"] != settledLeg["attributed_period"] ||
                    a["settling_leg_period"] != settlingLeg["attributed_period"]
                ) {
                    errs.add(VerificationDefect("CHK-02", "ERR_SETTLEMENT_PERIOD_MISMATCH", "Alloc $aid period mismatch", aid))
                }
                if (settledLeg["book_id"] != settlingLeg["book_id"] ||
                    settledLeg["account_or_bin_id"] != settlingLeg["account_or_bin_id"]
                ) {
                    errs.add(
                        VerificationDefect(
                            "CHK-02",
                            "ERR_SETTLEMENT_ACCOUNT_MISMATCH",
                            "Alloc $aid settled (${settledLeg["book_id"]}/${settledLeg["account_or_bin_id"]}) != settling (${settlingLeg["book_id"]}/${settlingLeg["account_or_bin_id"]})",
                            aid,
                        ),
                    )
                }
                if (a["unit_code"] != settledLeg["unit_code"] || a["unit_scale"] != settledLeg["unit_scale"] ||
                    a["unit_code"] != settlingLeg["unit_code"] || a["unit_scale"] != settlingLeg["unit_scale"] ||
                    a["functional_currency"] != settledLeg["functional_currency"] ||
                    a["functional_currency"] != settlingLeg["functional_currency"]
                ) {
                    errs.add(VerificationDefect("CHK-02", "ERR_SETTLEMENT_UNIT_MISMATCH", "Alloc $aid unit/scale/currency mismatch", aid))
                }
                if (settledLeg["party_id"] == null || settledLeg["party_id"] != settlingLeg["party_id"]) {
                    errs.add(VerificationDefect("CHK-02", "ERR_SETTLEMENT_COUNTERPARTY_MISMATCH", "Alloc $aid party mismatch (${settledLeg["party_id"]} vs ${settlingLeg["party_id"]})", aid))
                }
                val settledTxnSign = BigInteger.valueOf(toLong(settledLeg["txn_amount"])).signum()
                val settlingTxnSign = BigInteger.valueOf(toLong(settlingLeg["txn_amount"])).signum()
                val settledFuncSign = BigInteger.valueOf(toLong(settledLeg["functional_amount"])).signum()
                val settlingFuncSign = BigInteger.valueOf(toLong(settlingLeg["functional_amount"])).signum()
                if (settledTxnSign * settlingTxnSign >= 0 || settledFuncSign * settlingFuncSign >= 0) {
                    errs.add(VerificationDefect("CHK-02", "ERR_SETTLEMENT_SAME_SIGN_LEGS", "Alloc $aid settled and settling legs must have opposite signs", aid))
                }
                val isRev = a["is_reversal"] as? Boolean
                val allocTxn = BigInteger.valueOf(toLong(a["allocated_txn_amount"]))
                val allocFunc = BigInteger.valueOf(toLong(a["allocated_functional_amount"]))
                if (isRev == null ||
                    (!isRev && (allocTxn <= BigInteger.ZERO || allocFunc <= BigInteger.ZERO)) ||
                    (isRev && (allocTxn >= BigInteger.ZERO || allocFunc >= BigInteger.ZERO))
                ) {
                    errs.add(VerificationDefect("CHK-02", "ERR_SETTLEMENT_SIGN_INVALID", "Alloc $aid is_reversal=$isRev inconsistent with amounts ($allocTxn/$allocFunc)", aid))
                }
                settledTxnSum[settledId] = (settledTxnSum[settledId] ?: BigInteger.ZERO).add(allocTxn)
                settlingTxnSum[settlingId] = (settlingTxnSum[settlingId] ?: BigInteger.ZERO).add(allocTxn)
                settledFuncSum[settledId] = (settledFuncSum[settledId] ?: BigInteger.ZERO).add(allocFunc)
                settlingFuncSum[settlingId] = (settlingFuncSum[settlingId] ?: BigInteger.ZERO).add(allocFunc)
            }
            for ((legId, sumTxn) in settledTxnSum) {
                val maxTxn = BigInteger.valueOf(toLong(legsById.getValue(legId)["txn_amount"])).abs()
                val sumFunc = settledFuncSum.getValue(legId)
                val maxFunc = BigInteger.valueOf(toLong(legsById.getValue(legId)["functional_amount"])).abs()
                if (sumTxn < BigInteger.ZERO || sumTxn > maxTxn || sumFunc < BigInteger.ZERO || sumFunc > maxFunc) {
                    errs.add(VerificationDefect("CHK-02", "ERR_SETTLEMENT_OVER_ALLOCATED", "Settled leg $legId over-allocated ($sumTxn/$maxTxn)", legId))
                }
            }
            for ((legId, sumTxn) in settlingTxnSum) {
                val maxTxn = BigInteger.valueOf(toLong(legsById.getValue(legId)["txn_amount"])).abs()
                val sumFunc = settlingFuncSum.getValue(legId)
                val maxFunc = BigInteger.valueOf(toLong(legsById.getValue(legId)["functional_amount"])).abs()
                if (sumTxn < BigInteger.ZERO || sumTxn > maxTxn || sumFunc < BigInteger.ZERO || sumFunc > maxFunc) {
                    errs.add(VerificationDefect("CHK-02", "ERR_SETTLING_LEG_OVER_ALLOCATED", "Settling leg $legId over-allocated ($sumTxn/$maxTxn)", legId))
                }
            }
        }

        // CHK-03: T3 Hash Chain (all 36 fields bound), Bidirectional Full-Field Head Parity, ISO<->Micros Parity & Residency
        recordCheck("CHK-03", "T3 Hash Chain, Heads & Residency") { errs ->
            // G3-m01: Require nonblank JSON textual string for chain_id everywhere (never coerce null/int via .toString()).
            fun strictChainId(value: Any?, context: String): String {
                val s = value as? String
                if (s == null || s.isBlank()) {
                    errs.add(VerificationDefect("CHK-03", "ERR_INVALID_CHAIN_ID", "Missing or non-textual/blank chain_id on $context", context))
                    return "__INVALID_CHAIN_ID__:$context"
                }
                return s
            }

            val heads = requireMapList(t1Masters["t3_entity_chain_head"], "t1_masters.t3_entity_chain_head")
            val headsByChain = linkedMapOf<String, Map<String, Any?>>()
            for ((idx, h) in heads.withIndex()) {
                val cid = strictChainId(h["chain_id"], "t3_entity_chain_head[$idx]")
                if (headsByChain.put(cid, h) != null) {
                    errs.add(VerificationDefect("CHK-03", "ERR_DUPLICATE_CHAIN_HEAD", "Duplicate t3_entity_chain_head for chain_id '$cid'", cid))
                }
            }
            val actsByChain = acts.groupBy { a -> strictChainId(a["chain_id"], "t3_act(${a["act_id"]})") }

            if (actsByChain.isEmpty() || headsByChain.isEmpty()) {
                errs.add(VerificationDefect("CHK-03", "ERR_EMPTY_T3_CHAIN", "No T3 acts or chain heads present"))
                return@recordCheck
            }
            for (cid in actsByChain.keys) {
                if (cid.lowercase().startsWith("hr_") || cid.lowercase().startsWith("class0_hr")) {
                    errs.add(VerificationDefect("CHK-03", "ERR_HR_COMPARTMENT_LEAK", "HR chain leaked into T3 export: $cid", cid))
                }
                if (cid !in headsByChain) {
                    errs.add(VerificationDefect("CHK-03", "ERR_ROGUE_T3_CHAIN", "Rogue T3 chain '$cid' absent from t3_entity_chain_head", cid))
                }
            }
            for ((cid, head) in headsByChain) {
                if (toLong(head["last_t3_seq"]) > 0L && cid !in actsByChain) {
                    errs.add(VerificationDefect("CHK-03", "ERR_MISSING_T3_CHAIN_ACTS", "Chain head '$cid' has no exported T3 acts", cid))
                }
            }

            // G2-M01 + G3-m01: Partition policy_epoch and core seat events by textual (chain_id, authority_act_id).
            val policyEpochEventsByChainAndActId = events
                .filter { it["record_type"] == "sys.policy_epoch" }
                .groupBy { ev ->
                    val evCid = (ev["chain_id"] as? String)?.takeIf { it.isNotBlank() } ?: "__INVALID_EV_CHAIN__:${ev["event_id"]}"
                    evCid to (ev["authority_act_id"] as? String).orEmpty()
                }
            val coreSeatEpochEventsByChainAndActId = events
                .filter { it["record_type"] in setOf("sys.org_seat_handover", "sys.org_seat_abolish") }
                .groupBy { ev ->
                    val evCid = (ev["chain_id"] as? String)?.takeIf { it.isNotBlank() } ?: "__INVALID_EV_CHAIN__:${ev["event_id"]}"
                    evCid to (ev["authority_act_id"] as? String).orEmpty()
                }

            for ((cid, chainActsRaw) in actsByChain) {
                val head = headsByChain[cid] ?: continue
                if (requireBool(head["fork_halted"], "t3_entity_chain_head($cid).fork_halted")) {
                    errs.add(VerificationDefect("CHK-03", "ERR_CHAIN_FORK_HALTED", "Chain '$cid' is fork-halted", cid))
                }
                val sorted = chainActsRaw.sortedBy { toLong(it["t3_seq"]) }
                var expectedPrev = Sw01CanonicalHash.GENESIS_HASH
                var expectedSeq = 1L
                var prevTs = Long.MIN_VALUE
                var maxRecSeq = 0L
                var expectedKeyStateSmtRoot = Sw01CanonicalHash.GENESIS_HASH
                var expectedPolicyEpoch = 1L
                var sawGenesisPolicyEpoch = false

                for (a in sorted) {
                    val aid = a["act_id"].toString()
                    val t3Seq = toLong(a["t3_seq"])
                    if (t3Seq != expectedSeq) {
                        errs.add(VerificationDefect("CHK-03", "ERR_T3_SEQ_GAP", "Chain '$cid' expected t3_seq=$expectedSeq got $t3Seq", aid))
                    }
                    expectedSeq = t3Seq + 1L

                    val recSeq = optLong(a["recorded_seq"])
                    if (recSeq != null && recSeq > maxRecSeq) maxRecSeq = recSeq

                    val prevSha = a["prev_entry_sha256"]?.toString().orEmpty()
                    if (prevSha != expectedPrev) {
                        errs.add(VerificationDefect("CHK-03", "ERR_T3_CHAIN_LINK_BROKEN", "Chain '$cid' seq=$t3Seq prev_entry_sha256 mismatch", aid))
                    }

                    val sigAlg = a["sig_alg"]?.toString().orEmpty()
                    if (sigAlg != CpaVerifierModule.HARDENED_SIG_ALG) {
                        errs.add(VerificationDefect("CHK-03", "ERR_T3_SIG_ALG_DOWNGRADE", "Act $aid sig_alg='$sigAlg' != ${CpaVerifierModule.HARDENED_SIG_ALG}", aid))
                    }

                    val modelOrigin = a["model_origin"]?.toString().orEmpty()
                    val modelSnap = a["model_snapshot_id"]?.toString().orEmpty()
                    val netState = a["network_state"]?.toString().orEmpty()
                    val authBasis = a["authority_basis"]?.toString().orEmpty()
                    if (Sw01CanonicalHash.isBannedModel(modelOrigin, modelSnap)) {
                        errs.add(VerificationDefect("CHK-03", "ERR_CN_MODEL_BANNED", "Banned model on act $aid: $modelOrigin / $modelSnap", aid))
                    }
                    if (!Sw01CanonicalHash.isAllowedModelOrigin(modelOrigin)) {
                        errs.add(VerificationDefect("CHK-03", "ERR_MODEL_RESIDENCY_VIOLATION", "Non-Seoul model_origin '$modelOrigin' on act $aid", aid))
                    }
                    if (netState !in Sw01CanonicalHash.ALLOWED_NETWORK_STATES) {
                        errs.add(VerificationDefect("CHK-03", "ERR_NETWORK_EGRESS_VIOLATION", "Disallowed network_state '$netState' on act $aid", aid))
                    }
                    if (authBasis !in Sw01CanonicalHash.ALLOWED_AUTHORITY_BASES) {
                        errs.add(VerificationDefect("CHK-03", "ERR_INVALID_AUTHORITY_BASIS", "Disallowed authority_basis '$authBasis' on act $aid", aid))
                    }

                    val tsMicros = toLong(a["recorded_at_epoch_us"])
                    if (!Sw01CanonicalHash.isCanonicalIsoEqualToMicros(a["recorded_at_utc"], tsMicros)) {
                        errs.add(VerificationDefect("CHK-03", "ERR_TIMESTAMP_MISMATCH", "Act $aid recorded_at_utc=${a["recorded_at_utc"]} != epoch_us=$tsMicros", aid))
                    }
                    if (tsMicros < prevTs) {
                        errs.add(VerificationDefect("CHK-03", "ERR_T3_NON_MONOTONIC_CLOCK", "Non-monotonic recorded_at_utc on act $aid", aid))
                    }
                    prevTs = tsMicros

                    val shippedExt = requireBool(a["shipped_external"], "t3($aid).shipped_external")
                    val committedIds = requireStringList(a["committed_ids"], "t3($aid).committed_ids")
                    val highRiskAcks = requireMap(a["high_risk_acks_json"], "t3($aid).high_risk_acks_json")
                    val actMeta = requireMap(a["act_metadata_json"], "t3($aid).act_metadata_json")
                    val actorRef = requireMap(a["actor_ref_json"], "t3($aid).actor_ref_json")
                    val b1RowHashes = requireMapList(a["b1_row_hashes_json"], "t3($aid).b1_row_hashes_json")

                    val metaKeySmt = actMeta["key_state_smt_root_sha256"]?.toString()
                        ?: actMeta["all_entity_dek_smt_root_sha256"]?.toString()
                    if (!metaKeySmt.isNullOrBlank()) {
                        expectedKeyStateSmtRoot = metaKeySmt
                    }

                    val actKind = a["act_kind"]?.toString().orEmpty()
                    val actOutcome = a["outcome"]?.toString().orEmpty()
                    val actPolicyEvs = policyEpochEventsByChainAndActId[cid to aid].orEmpty().sortedBy { toLong(it["recorded_seq"]) }
                    val actCoreSeatEvs = coreSeatEpochEventsByChainAndActId[cid to aid].orEmpty()
                    val hasMetaEpochBump = actMeta.containsKey("policy_epoch_bumped") ||
                        actMeta.containsKey("policy_epoch") ||
                        actMeta.containsKey("policy_epoch_before")
                    val hasCoreSeatEpochEvidence = actCoreSeatEvs.isNotEmpty() || authBasis in setOf("SYS_HANDOVER", "SYS_ABOLISH")

                    // G3-M01: Validate core-seat evidence independently — NEVER allow mixed policy_epoch + core-seat evidence on one act!
                    if (hasCoreSeatEpochEvidence && (actPolicyEvs.isNotEmpty() || hasMetaEpochBump)) {
                        errs.add(
                            VerificationDefect(
                                "CHK-03",
                                "ERR_POLICY_EPOCH_MIXED_EVIDENCE",
                                "Act $aid mixes core seat epoch evidence (seatEvents=${actCoreSeatEvs.size}, authBasis=$authBasis) with policy_epoch event/metadata evidence",
                                aid,
                            ),
                        )
                    } else if (actPolicyEvs.isNotEmpty()) {
                        // PR30-B01 + G2-M01 + G3-M01: Enforce exact 1:1 sys.policy_epoch event per act, COMMITTED outcome,
                        // exact recorded_seq parity, strict (act_kind, authority_basis) pairing, single genesis=1, strict +1, non-contradictory metadata.
                        if (authBasis !in Sw01CanonicalHash.POLICY_EPOCH_AUTHORITY_BASES ||
                            (actKind to authBasis) !in Sw01CanonicalHash.ALLOWED_EVENT_POLICY_EPOCH_ACT_PAIRS
                        ) {
                            errs.add(
                                VerificationDefect(
                                    "CHK-03",
                                    "ERR_POLICY_EPOCH_UNAUTHORIZED",
                                    "Act $aid sys.policy_epoch pair ($actKind, $authBasis) is not authorized to bump policy_epoch",
                                    aid,
                                ),
                            )
                        }
                        if (actPolicyEvs.size != 1 || actOutcome != "COMMITTED") {
                            errs.add(
                                VerificationDefect(
                                    "CHK-03",
                                    "ERR_POLICY_EPOCH_TRANSITION_INVALID",
                                    "Act $aid sys.policy_epoch requires exactly 1 event with outcome='COMMITTED' (got count=${actPolicyEvs.size}, outcome='$actOutcome')",
                                    aid,
                                ),
                            )
                        }
                        val epochBeforeAct = expectedPolicyEpoch
                        for (pev in actPolicyEvs) {
                            val pevSeq = optLong(pev["recorded_seq"])
                            if (recSeq == null || pevSeq != recSeq) {
                                errs.add(
                                    VerificationDefect(
                                        "CHK-03",
                                        "ERR_POLICY_EPOCH_TRANSITION_INVALID",
                                        "Act $aid sys.policy_epoch recorded_seq mismatch (act=$recSeq, event=$pevSeq)",
                                        aid,
                                    ),
                                )
                            }
                            val evEpoch = optLong(requireMap(pev["payload_json"], "sys.policy_epoch.payload_json")["policy_epoch"])
                            val isInitialGenesis = (!sawGenesisPolicyEpoch && t3Seq == 1L && expectedPolicyEpoch == 1L && evEpoch == 1L)
                            val nextEpoch = if (expectedPolicyEpoch == Long.MAX_VALUE) null else expectedPolicyEpoch + 1L
                            if (evEpoch == null || (!isInitialGenesis && (nextEpoch == null || evEpoch != nextEpoch))) {
                                errs.add(
                                    VerificationDefect(
                                        "CHK-03",
                                        "ERR_POLICY_EPOCH_TRANSITION_INVALID",
                                        "Act $aid sys.policy_epoch invalid transition $expectedPolicyEpoch -> $evEpoch (strict +1 required without overflow; at most one genesis=1)",
                                        aid,
                                    ),
                                )
                            } else {
                                if (isInitialGenesis) sawGenesisPolicyEpoch = true
                                expectedPolicyEpoch = evEpoch
                            }
                        }
                        if (hasMetaEpochBump) {
                            val bumpedFlag = actMeta["policy_epoch_bumped"] as? Boolean
                            val metaBefore = optLong(actMeta["policy_epoch_before"])
                            val metaEpoch = optLong(actMeta["policy_epoch"])
                            val expectedBumped = expectedPolicyEpoch > epochBeforeAct
                            val metaContradicts = metaEpoch == null ||
                                metaEpoch != expectedPolicyEpoch ||
                                (actMeta.containsKey("policy_epoch_bumped") && bumpedFlag != expectedBumped) ||
                                (actMeta.containsKey("policy_epoch_before") && metaBefore != epochBeforeAct)
                            if (metaContradicts) {
                                errs.add(
                                    VerificationDefect(
                                        "CHK-03",
                                        "ERR_POLICY_EPOCH_TRANSITION_INVALID",
                                        "Act $aid act_metadata_json contradicts sys.policy_epoch (flag=$bumpedFlag, before=$metaBefore/$epochBeforeAct, after=$metaEpoch/$expectedPolicyEpoch)",
                                        aid,
                                    ),
                                )
                            }
                        }
                    } else if (hasMetaEpochBump) {
                        if (authBasis !in Sw01CanonicalHash.POLICY_EPOCH_AUTHORITY_BASES ||
                            (actKind to authBasis) !in Sw01CanonicalHash.ALLOWED_META_POLICY_EPOCH_ACT_PAIRS
                        ) {
                            errs.add(
                                VerificationDefect(
                                    "CHK-03",
                                    "ERR_POLICY_EPOCH_UNAUTHORIZED",
                                    "Act $aid pair ($actKind, $authBasis) is not authorized for metadata policy_epoch bump",
                                    aid,
                                ),
                            )
                        } else {
                            val bumpedFlag = actMeta["policy_epoch_bumped"] as? Boolean
                            val beforeEpoch = optLong(actMeta["policy_epoch_before"])
                            val afterEpoch = optLong(actMeta["policy_epoch"])
                            val nextEpoch = if (expectedPolicyEpoch == Long.MAX_VALUE) null else expectedPolicyEpoch + 1L
                            if (bumpedFlag != true || beforeEpoch != expectedPolicyEpoch || nextEpoch == null || afterEpoch != nextEpoch) {
                                errs.add(
                                    VerificationDefect(
                                        "CHK-03",
                                        "ERR_POLICY_EPOCH_TRANSITION_INVALID",
                                        "Act $aid invalid sealed policy_epoch transition (flag=$bumpedFlag, before=$beforeEpoch, after=$afterEpoch, expected=$expectedPolicyEpoch->$nextEpoch)",
                                        aid,
                                    ),
                                )
                            } else {
                                expectedPolicyEpoch = afterEpoch
                            }
                        }
                    } else if (hasCoreSeatEpochEvidence) {
                        // G2-M01 + G3-M01: Exact 1:1 pairing for core seat handover/abolish epoch bumps (size == 1, matching act_kind/authority_basis/record_type/recorded_seq).
                        val seatRecType = if (actCoreSeatEvs.size == 1) actCoreSeatEvs[0]["record_type"]?.toString().orEmpty() else ""
                        val seatSeqOk = actCoreSeatEvs.size == 1 && recSeq != null && optLong(actCoreSeatEvs[0]["recorded_seq"]) == recSeq
                        if (actCoreSeatEvs.size != 1 || !seatSeqOk || Triple(actKind, authBasis, seatRecType) !in Sw01CanonicalHash.ALLOWED_SEAT_EPOCH_ACT_TRIPLES) {
                            errs.add(
                                VerificationDefect(
                                    "CHK-03",
                                    "ERR_POLICY_EPOCH_TRANSITION_INVALID",
                                    "Act $aid invalid core seat epoch pairing (actKind=$actKind, authBasis=$authBasis, seatEvents=${actCoreSeatEvs.size}, recType=$seatRecType, seqOk=$seatSeqOk)",
                                    aid,
                                ),
                            )
                        } else if (expectedPolicyEpoch == Long.MAX_VALUE) {
                            errs.add(
                                VerificationDefect(
                                    "CHK-03",
                                    "ERR_POLICY_EPOCH_TRANSITION_INVALID",
                                    "Act $aid policy_epoch overflow on $authBasis from $expectedPolicyEpoch",
                                    aid,
                                ),
                            )
                        } else {
                            expectedPolicyEpoch += 1L
                        }
                    } else if (actOutcome in setOf("SEALED", "COMMITTED") &&
                        Sw01CanonicalHash.isMandatoryMetaPolicyEpochAct(actKind, authBasis, actMeta)
                    ) {
                        // G3-M01: Mandatory post-upgrade policy-epoch bump pairs MUST carry explicit sealed policy_epoch transition metadata.
                        errs.add(
                            VerificationDefect(
                                "CHK-03",
                                "ERR_POLICY_EPOCH_METADATA_MISSING",
                                "Act $aid ($actKind, $authBasis) is a mandatory policy-epoch transition act missing sealed policy_epoch metadata",
                                aid,
                            ),
                        )
                    }

                    val recomputed = Sw01CanonicalHash.computeT3EntrySha256(
                        actId = aid,
                        coreSchemaVersion = toInt(a["core_schema_version"]),
                        entityId = a["entity_id"].toString(),
                        chainId = cid,
                        timelineEpoch = toLong(a["timeline_epoch"]),
                        t3Seq = t3Seq,
                        recordedSeq = recSeq,
                        actKind = a["act_kind"].toString(),
                        outcome = a["outcome"].toString(),
                        uiLaneLabel = a["ui_lane_label"].toString(),
                        committedIds = committedIds,
                        stagedProposalId = a["staged_proposal_id"]?.toString(),
                        signatureScope = a["signature_scope"]?.toString(),
                        authorityBasis = a["authority_basis"]?.toString(),
                        signerSawSha256 = a["signer_saw_sha256"]?.toString(),
                        highRiskAcks = highRiskAcks,
                        parentBatchActId = a["parent_batch_act_id"]?.toString(),
                        actMetadata = actMeta,
                        actorRef = actorRef,
                        principalKeyId = a["principal_key_id"]?.toString(),
                        modelOrigin = modelOrigin,
                        modelSnapshotId = modelSnap,
                        promptTemplateSha256 = a["prompt_template_sha256"]?.toString(),
                        networkState = netState,
                        sigAlg = sigAlg,
                        keyEpoch = toInt(a["key_epoch"]),
                        bundleId = a["bundle_id"].toString(),
                        bundleSha256 = a["bundle_sha256"].toString(),
                        actPayloadSha256 = a["act_payload_sha256"].toString(),
                        b1RowHashes = b1RowHashes,
                        prevEntrySha256 = prevSha,
                        recordedAtEpochMicros = tsMicros,
                        shippedExternal = shippedExt,
                    )
                    val storedSha = a["entry_sha256"]?.toString().orEmpty()
                    if (recomputed != storedSha) {
                        errs.add(VerificationDefect("CHK-03", "ERR_T3_ENTRY_HASH_MISMATCH", "Act $aid (seq=$t3Seq) entry_sha256 mismatch", aid))
                    }
                    expectedPrev = storedSha
                }

                val lastAct = sorted.last()
                if (toLong(lastAct["t3_seq"]) != toLong(head["last_t3_seq"]) ||
                    lastAct["entry_sha256"] != head["last_entry_sha256"] ||
                    maxRecSeq != toLong(head["last_recorded_seq"]) ||
                    lastAct["recorded_at_utc"] != head["last_recorded_at"] ||
                    toLong(lastAct["timeline_epoch"]) != toLong(head["timeline_epoch"]) ||
                    toLong(head["policy_epoch"]) != expectedPolicyEpoch ||
                    head["key_state_smt_root_sha256"] != expectedKeyStateSmtRoot
                ) {
                    errs.add(
                        VerificationDefect(
                            "CHK-03",
                            "ERR_T3_HEAD_MISMATCH",
                            "Chain '$cid' head diverges from T3 tail/state (seq=${lastAct["t3_seq"]}/${head["last_t3_seq"]}, recSeq=$maxRecSeq/${head["last_recorded_seq"]}, policyEpoch=$expectedPolicyEpoch/${head["policy_epoch"]}, ts=${lastAct["recorded_at_utc"]}/${head["last_recorded_at"]}, smt=${expectedKeyStateSmtRoot}/${head["key_state_smt_root_sha256"]})",
                            cid,
                        ),
                    )
                }
            }
        }

        // CHK-04: 100% Multiset B1 <-> T3 Sealing (all 6 tables), Event ISO<->Micros, Ciphertext Integrity, Content Hash & ZK Leaf Parity
        recordCheck("CHK-04", "B1-to-T3 Multiset Sealing & Ciphertext") { errs ->
            data class SealTuple(val actId: String, val table: String, val id: String, val sha256: String, val chainId: String? = null)

            val expectedMultiset = linkedMapOf<SealTuple, Int>()
            val seenTableIds = linkedSetOf<Pair<String, String>>()
            for (a in acts) {
                val aid = a["act_id"].toString()
                val aChainId = (a["chain_id"] as? String)?.takeIf { it.isNotBlank() }
                if (aChainId == null) {
                    errs.add(VerificationDefect("CHK-04", "ERR_INVALID_CHAIN_ID", "Act $aid has missing/non-textual/blank chain_id", aid))
                }
                for (entry in requireMapList(a["b1_row_hashes_json"], "t3($aid).b1_row_hashes_json")) {
                    checkExactKeys(entry, KEYS_B1_ROW_HASH, "t3($aid).b1_row_hashes_json", errs, "CHK-04")
                    val tbl = entry["table"]?.toString().orEmpty()
                    val rowId = entry["id"]?.toString().orEmpty()
                    val sha = entry["sha256"]?.toString().orEmpty()
                    if (tbl !in ALLOWED_B1_TABLES) {
                        errs.add(VerificationDefect("CHK-04", "ERR_INVALID_B1_TABLE_IN_SEAL", "Unexpected table '$tbl' in b1_row_hashes_json of act $aid", aid))
                    }
                    if (!seenTableIds.add(tbl to rowId)) {
                        errs.add(VerificationDefect("CHK-04", "ERR_DUPLICATE_B1_SEAL_ENTRY", "Duplicate b1_row_hashes_json entry for $tbl:$rowId", rowId))
                    }
                    val key = SealTuple(aid, tbl, rowId, sha, if (tbl == "event") aChainId else null)
                    expectedMultiset[key] = (expectedMultiset[key] ?: 0) + 1
                }
            }

            val actualMultiset = linkedMapOf<SealTuple, Int>()
            fun addActual(actId: String, table: String, id: String, sha: String, chainId: String? = null) {
                val key = SealTuple(actId, table, id, sha, chainId)
                actualMultiset[key] = (actualMultiset[key] ?: 0) + 1
            }

            for (ev in events) {
                val evId = ev["event_id"].toString()
                val actId = ev["authority_act_id"].toString()
                val evChainId = (ev["chain_id"] as? String)?.takeIf { it.isNotBlank() }
                if (evChainId == null) {
                    errs.add(VerificationDefect("CHK-04", "ERR_INVALID_CHAIN_ID", "Event $evId has missing/non-textual/blank chain_id", evId))
                }
                val evAct = actsById[actId]
                val actChainId = (evAct?.get("chain_id") as? String)?.takeIf { it.isNotBlank() }
                if (evAct == null) {
                    errs.add(VerificationDefect("CHK-04", "ERR_ORPHAN_B1_AUTHORITY_ACT", "Event $evId references missing act $actId", evId))
                } else if (evChainId == null || actChainId == null || evChainId != actChainId) {
                    errs.add(
                        VerificationDefect(
                            "CHK-04",
                            "ERR_B1_CHAIN_ID_MISMATCH",
                            "Event $evId chain_id='$evChainId' != authority act $actId chain_id='$actChainId'",
                            evId,
                        ),
                    )
                }
                val evMicros = toLong(ev["recorded_at_epoch_us"])
                if (!Sw01CanonicalHash.isCanonicalIsoEqualToMicros(ev["recorded_at"], evMicros)) {
                    errs.add(VerificationDefect("CHK-04", "ERR_TIMESTAMP_MISMATCH", "Event $evId recorded_at=${ev["recorded_at"]} != epoch_us=$evMicros", evId))
                }
                val payloadObj = requireMap(ev["payload_json"], "event($evId).payload_json")
                // Check payload structured-only (no >64-char prose, no raw PII)
                try {
                    CanonicalJson.assertStructuredPayloadOnly(payloadObj, "event($evId).payload_json")
                } catch (e: Exception) {
                    errs.add(VerificationDefect("CHK-04", "ERR_PAYLOAD_POLICY_VIOLATION", e.message ?: "Invalid payload", evId))
                }

                // Verify text_envelopes_json ciphertext_b64 == ciphertext_sha256 (B-03 U12) & AAD
                val rawEnvMap = requireMap(ev["text_envelopes_json"], "event($evId).text_envelopes_json")
                val envMap = linkedMapOf<String, Map<String, Any?>>()
                for ((slot, rawEnv) in rawEnvMap) {
                    val env = requireMap(rawEnv, "event($evId).text_envelopes_json.$slot")
                    envMap[slot] = env
                    val ctB64 = env["ciphertext_b64"] as? String
                    val claimedCtSha = env["ciphertext_sha256"] as? String
                    val aadCtx = env["aad_ctx"] as? String
                    val alg = env["alg"] as? String
                    if (ctB64.isNullOrBlank() || claimedCtSha.isNullOrBlank()) {
                        errs.add(VerificationDefect("CHK-04", "ERR_CIPHERTEXT_TAMPERED", "Missing ciphertext on $evId:$slot", evId))
                        continue
                    }
                    val ctBytes = try {
                        Base64.getDecoder().decode(ctB64)
                    } catch (_: IllegalArgumentException) {
                        errs.add(VerificationDefect("CHK-04", "ERR_CIPHERTEXT_TAMPERED", "Invalid base64 ciphertext on $evId:$slot", evId))
                        continue
                    }
                    if (ctBytes.size < 28) {
                        errs.add(VerificationDefect("CHK-04", "ERR_CIPHERTEXT_TAMPERED", "Truncated AES-GCM ciphertext on $evId:$slot", evId))
                    }
                    val recomputedCtSha = CanonicalJson.sha256Tagged(ctBytes)
                    if (recomputedCtSha != claimedCtSha) {
                        errs.add(VerificationDefect("CHK-04", "ERR_CIPHERTEXT_TAMPERED", "ciphertext_b64 digest mismatch on $evId:$slot", evId))
                    }
                    if (aadCtx != "${ev["entity_id"]}:$evId:$slot") {
                        errs.add(VerificationDefect("CHK-04", "ERR_ENVELOPE_AAD_MISMATCH", "AAD mismatch on $evId:$slot: '$aadCtx'", evId))
                    }
                    if (alg != "AES-256-GCM") {
                        errs.add(VerificationDefect("CHK-04", "ERR_ENVELOPE_ALG_INVALID", "Invalid envelope alg '$alg' on $evId:$slot", evId))
                    }
                }

                // Verify content_sha256
                val recomputedContentSha = Sw01CanonicalHash.computeEventContentSha256(
                    coreSchemaVersion = toInt(ev["core_schema_version"]),
                    recordType = ev["record_type"].toString(),
                    recordId = ev["record_id"].toString(),
                    versionNo = toInt(ev["version_no"]),
                    status = ev["status"].toString(),
                    payload = payloadObj,
                    textEnvelopes = envMap,
                )
                if (recomputedContentSha != ev["content_sha256"]) {
                    errs.add(VerificationDefect("CHK-04", "ERR_CONTENT_SHA256_MISMATCH", "Event $evId content_sha256 mismatch", evId))
                }

                // Verify event ZK leaf SHA-256
                val expZkHex = CanonicalJson.computeEventZkLeaf(
                    entityId = ev["entity_id"].toString(),
                    eventId = UUID.fromString(evId),
                    recordedSeq = toLong(ev["recorded_seq"]),
                    occurredOn = LocalDate.parse(ev["occurred_on"].toString()),
                    governingContractSignedOn = ev["governing_contract_signed_on"]?.toString()?.let { LocalDate.parse(it) },
                    attributedPeriod = ev["attributed_period"].toString(),
                    bookId = ev["book_id"].toString(),
                    recordType = ev["record_type"].toString(),
                    contentSha256 = ev["content_sha256"].toString(),
                ).joinToString("") { String.format("%02x", it) }
                if (expZkHex != ev["zk_leaf_sha256_hex"]) {
                    errs.add(VerificationDefect("CHK-04", "ERR_ZK_LEAF_MISMATCH", "Event $evId zk_leaf_sha256 mismatch", evId))
                }

                // Validate taint_envelope origin & 5A untrusted guard
                val taint = requireMap(ev["taint_envelope"], "event($evId).taint_envelope")
                val taintOrigin = taint["origin"] as? String
                if (taintOrigin == null || runCatching { OriginTaint.valueOf(taintOrigin) }.isFailure) {
                    errs.add(VerificationDefect("CHK-04", "ERR_INVALID_TAINT_ENVELOPE", "Invalid taint_envelope on event $evId", evId))
                } else if (taintOrigin == OriginTaint.EXTERNAL_UNTRUSTED.name) {
                    val act = actsById[actId]
                    if (act != null && act["ui_lane_label"] == "5A") {
                        errs.add(VerificationDefect("CHK-04", "ERR_UNTRUSTED_TAINT_5A_FORBIDDEN", "Untrusted event $evId committed on 5A auto-lane", evId))
                    }
                }

                addActual(actId, "event", evId, Sw01CanonicalHash.computeEventRowHash(ev), ev["chain_id"]?.toString())
            }

            for (leg in legs) {
                val lid = leg["leg_id"].toString()
                val evId = leg["event_id"].toString()
                val actId = leg["authority_act_id"].toString()
                if (evId !in eventsById) {
                    errs.add(VerificationDefect("CHK-04", "ERR_ORPHAN_LEDGER_LEG", "Leg $lid references missing event $evId", lid))
                }
                val anc = optShort(leg["anchor_ref_idx"], "ledger_leg($lid).anchor_ref_idx")
                val expZkHex = CanonicalJson.computeLegZkLeaf(
                    entityId = leg["entity_id"].toString(),
                    legId = UUID.fromString(lid),
                    eventId = UUID.fromString(evId),
                    recordedSeq = toLong(leg["recorded_seq"]),
                    occurredOn = LocalDate.parse(leg["occurred_on"].toString()),
                    attributedPeriod = leg["attributed_period"].toString(),
                    bookId = leg["book_id"].toString(),
                    accountOrBinId = leg["account_or_bin_id"].toString(),
                    unitCode = leg["unit_code"].toString(),
                    unitScale = toShort(leg["unit_scale"], "ledger_leg($lid).unit_scale"),
                    txnAmount = toLong(leg["txn_amount"]),
                    functionalAmount = toLong(leg["functional_amount"]),
                    anchorRefIdx = anc,
                ).joinToString("") { String.format("%02x", it) }
                if (expZkHex != leg["zk_leaf_sha256_hex"]) {
                    errs.add(VerificationDefect("CHK-04", "ERR_ZK_LEAF_MISMATCH", "Leg $lid zk_leaf_sha256 mismatch", lid))
                }
                addActual(actId, "ledger_leg", lid, Sw01CanonicalHash.computeLedgerLegRowHash(leg))
            }

            for (edge in lots) {
                val edgeId = edge["edge_id"].toString()
                val evId = edge["event_id"].toString()
                val ev = eventsById[evId]
                if (ev == null) {
                    errs.add(VerificationDefect("CHK-04", "ERR_ORPHAN_LOT_GENEALOGY", "Lot edge $edgeId references missing event $evId", edgeId))
                    continue
                }
                addActual(ev["authority_act_id"].toString(), "lot_genealogy", edgeId, Sw01CanonicalHash.computeLotGenealogyRowHash(edge))
            }

            for (alloc in allocs) {
                val aid = alloc["alloc_id"].toString()
                if (alloc["event_id"].toString() !in eventsById) {
                    errs.add(VerificationDefect("CHK-04", "ERR_ORPHAN_SETTLEMENT_ALLOC", "Alloc $aid references missing event", aid))
                }
                addActual(alloc["authority_act_id"].toString(), "leg_settlement_alloc", aid, Sw01CanonicalHash.computeSettlementAllocRowHash(alloc))
            }

            for (link in links) {
                val lid = link["link_id"].toString()
                if (link["event_id"].toString() !in eventsById) {
                    errs.add(VerificationDefect("CHK-04", "ERR_ORPHAN_RECORD_LINK", "Link $lid references missing event", lid))
                }
                addActual(link["authority_act_id"].toString(), "record_link", lid, Sw01CanonicalHash.computeRecordLinkRowHash(link))
            }

            for (eo in eobjs) {
                val eoid = eo["evidence_id"].toString()
                val ch = eo["source_channel"]?.toString().orEmpty()
                val taintStr = eo["origin_taint"]?.toString().orEmpty()
                try {
                    SourceChannel.parseStrict(ch, OriginTaint.valueOf(taintStr))
                } catch (e: Exception) {
                    errs.add(VerificationDefect("CHK-04", "ERR_EVIDENCE_CHANNEL_TAINT_INVALID", "Evidence $eoid invalid channel/taint ($ch/$taintStr)", eoid))
                }
                addActual(eo["authority_act_id"].toString(), "evidence_object", eoid, Sw01CanonicalHash.computeEvidenceObjectRowHash(eo))
            }

            if (expectedMultiset != actualMultiset) {
                val missingFromB1 = expectedMultiset.keys - actualMultiset.keys
                val unsealedInB1 = actualMultiset.keys - expectedMultiset.keys
                val countDiffs = (expectedMultiset.keys intersect actualMultiset.keys).filter { expectedMultiset[it] != actualMultiset[it] }
                errs.add(
                    VerificationDefect(
                        "CHK-04",
                        "ERR_B1_T3_MULTISET_MISMATCH",
                        "B1<->T3 multiset mismatch (missingFromB1=${missingFromB1.size}, unsealedOrModifiedInB1=${unsealedInB1.size}, countDiffs=${countDiffs.size})",
                        (unsealedInB1.firstOrNull() ?: missingFromB1.firstOrNull() ?: countDiffs.firstOrNull())?.let { "${it.table}:${it.id}" } ?: "",
                    ),
                )
            }
        }

        // CHK-05: Zero-AI Approver (전결), Unconditional WYSIWYS on ALL SIGN:* acts, Null WYSIWYS on Non-SIGN & Batch Children, Agent Sponsor Check
        recordCheck("CHK-05", "Zero-AI Approver & Unconditional WYSIWYS") { errs ->
            val activeHumanSeatIds = linkedSetOf<String>()
            for (seat in requireMapList(t1Masters["t1_org_seats"], "t1_masters.t1_org_seats")) {
                val sid = seat["seat_id"]?.toString()
                val scode = seat["seat_code"]?.toString()
                if (Sw01CanonicalHash.isAiPrefixed(sid) || Sw01CanonicalHash.isAiPrefixed(scode)) {
                    errs.add(VerificationDefect("CHK-05", "ERR_AGENT_NO_JEONGYEOL", "AI-prefixed org seat: $sid"))
                } else if (sid != null && seat["status"] == "ACTIVE" && optLong(seat["valid_to_seq"]) == null) {
                    activeHumanSeatIds.add(sid)
                }
            }
            for (h in requireMapList(t1Masters["t1_seat_holdings"], "t1_masters.t1_seat_holdings")) {
                if (Sw01CanonicalHash.isAiPrefixed(h["person_token_id"]?.toString()) ||
                    Sw01CanonicalHash.isAiPrefixed(h["principal_key_id"]?.toString()) ||
                    Sw01CanonicalHash.isAiPrefixed(h["seat_id"]?.toString())
                ) {
                    errs.add(VerificationDefect("CHK-05", "ERR_AGENT_NO_JEONGYEOL", "AI-prefixed seat holding: ${h["holding_id"]}"))
                }
            }
            for (cw in requireMapList(approverCrosswalk["entries"], "statutory_approver_crosswalk.entries")) {
                if (Sw01CanonicalHash.isAiPrefixed(cw["seat_id"]?.toString()) ||
                    Sw01CanonicalHash.isAiPrefixed(cw["seat_code"]?.toString()) ||
                    Sw01CanonicalHash.isAiPrefixed(cw["person_token_id"]?.toString()) ||
                    Sw01CanonicalHash.isAiPrefixed(cw["principal_key_id"]?.toString())
                ) {
                    errs.add(VerificationDefect("CHK-05", "ERR_AGENT_NO_JEONGYEOL", "AI-prefixed entry in statutory_approver_crosswalk: ${cw["holding_id"]}"))
                }
            }

            for (a in acts) {
                val aid = a["act_id"].toString()
                val kind = a["act_kind"].toString()
                val scope = a["signature_scope"]?.toString()
                val sawText = a["signer_saw_text"]?.toString()
                val sawSha = a["signer_saw_sha256"]?.toString()
                val actor = requireMap(a["actor_ref_json"], "t3($aid).actor_ref_json")
                val actorKind = actor["actor_kind"]?.toString().orEmpty()

                if (!kind.startsWith("SIGN:") && scope == null) {
                    // B-01 (QA-U12): Non-SIGN acts MUST NOT carry arbitrary forged signer_saw_text or signer_saw_sha256
                    if (sawText != null || sawSha != null) {
                        errs.add(VerificationDefect("CHK-05", "ERR_WYSIWYS_SPURIOUS_ON_NON_SIGN", "Non-SIGN act $aid must have null signer_saw_text and signer_saw_sha256", aid))
                    }
                    // m-04 (AGENTS.md §3 FB-1.3): Any AGENT non-SIGN act must bind agent_id to an active sponsoring human seat
                    if (actorKind == "AGENT") {
                        val agentId = actor["agent_id"]?.toString()
                        val sponsorSeat = actor["sponsor_seat_id"]?.toString()
                        if (agentId.isNullOrBlank() || sponsorSeat.isNullOrBlank() || sponsorSeat !in activeHumanSeatIds) {
                            errs.add(VerificationDefect("CHK-05", "ERR_AGENT_MISSING_HUMAN_SPONSOR", "AGENT act $aid missing active human sponsor_seat_id ($sponsorSeat)", aid))
                        }
                    }
                    continue
                }

                if (!kind.startsWith("SIGN:")) {
                    errs.add(VerificationDefect("CHK-05", "ERR_WYSIWYS_SIGNATURE_SCOPE_INVALID", "Non-SIGN act $aid carries non-null signature_scope='$scope'", aid))
                }

                val actorId = actor["actor_id"]?.toString()
                val seatId = actor["seat_id"]?.toString()
                val orgSeatId = actor["org_seat_id"]?.toString()
                val personTok = actor["person_token_id"]?.toString()
                val principalKey = a["principal_key_id"]?.toString() ?: actor["principal_key_id"]?.toString()

                if (actorKind != "HUMAN" || seatId.isNullOrBlank() || personTok.isNullOrBlank() || principalKey.isNullOrBlank() ||
                    Sw01CanonicalHash.isAiPrefixed(actorId) || Sw01CanonicalHash.isAiPrefixed(seatId) ||
                    Sw01CanonicalHash.isAiPrefixed(orgSeatId) || Sw01CanonicalHash.isAiPrefixed(personTok) ||
                    Sw01CanonicalHash.isAiPrefixed(principalKey)
                ) {
                    errs.add(VerificationDefect("CHK-05", "ERR_AGENT_NO_JEONGYEOL", "Non-human or AI-prefixed signer on act $aid", aid))
                }

                // Unconditional WYSIWYS check (B-02): signature_scope may NEVER be null on SIGN:* acts
                if (scope == null || scope !in setOf("SINGLE_ITEM", "BOUNDED_BATCH", "STANDING_RULE")) {
                    errs.add(VerificationDefect("CHK-05", "ERR_WYSIWYS_SIGNATURE_SCOPE_MISSING", "Missing/invalid signature_scope '$scope' on SIGN act $aid", aid))
                }

                val parentBatchId = a["parent_batch_act_id"]?.toString()
                when {
                    kind == "SIGN:BATCH_ROOT" -> {
                        if (scope != "BOUNDED_BATCH" || sawText.isNullOrBlank() || sawSha.isNullOrBlank() ||
                            CanonicalJson.sha256Tagged(CanonicalJson.normalizeNfc(sawText)) != sawSha
                        ) {
                            errs.add(VerificationDefect("CHK-05", "ERR_WYSIWYS_VIOLATION", "SIGN:BATCH_ROOT WYSIWYS invalid on act $aid", aid))
                        }
                    }
                    scope == "BOUNDED_BATCH" -> {
                        val parent = parentBatchId?.let { actsById[it] }
                        // B-01 (QA-U12): Batch child act MUST NOT carry forged unhashed signer_saw_text
                        if (sawText != null) {
                            errs.add(VerificationDefect("CHK-05", "ERR_WYSIWYS_VIOLATION", "BOUNDED_BATCH child act $aid must have null signer_saw_text", aid))
                        }
                        if (parent == null || parent["act_kind"] != "SIGN:BATCH_ROOT" ||
                            sawSha.isNullOrBlank() || sawSha != parent["signer_saw_sha256"]
                        ) {
                            errs.add(VerificationDefect("CHK-05", "ERR_WYSIWYS_VIOLATION", "Batch child act $aid missing valid parent SIGN:BATCH_ROOT WYSIWYS", aid))
                        }
                    }
                    else -> {
                        // Unconditional WYSIWYS on ALL single-item / standing-rule / CFO / board SIGN:* acts
                        if (sawText.isNullOrBlank() || sawSha.isNullOrBlank() ||
                            CanonicalJson.sha256Tagged(CanonicalJson.normalizeNfc(sawText)) != sawSha
                        ) {
                            errs.add(VerificationDefect("CHK-05", "ERR_WYSIWYS_VIOLATION", "SIGN act $aid failed unconditional WYSIWYS hash check", aid))
                        }
                    }
                }

                val meta = requireMap(a["act_metadata_json"], "t3($aid).act_metadata_json")
                val propPerson = meta["proposer_person_token_id"]?.toString()
                val propPrincipal = meta["proposer_principal_key_id"]?.toString()
                if ((propPerson != null && propPerson == personTok) || (propPrincipal != null && propPrincipal == principalKey)) {
                    errs.add(VerificationDefect("CHK-05", "ERR_MAKER_CHECKER_VIOLATION", "Signer equals proposer on act $aid", aid))
                }
            }
        }

        // CHK-06: Symmetric Key-Union RP06A Opening-Balance Bridge (B-04 U07, m-01)
        recordCheck("CHK-06", "Symmetric RP06A Opening Bridge") { errs ->
            val finObEvId = rp06a["opening_event_id"]?.toString()
            val finObEv = finObEvId?.let { eventsById[it] }
            if (finObEv == null || finObEv["record_type"] != "gl.opening_balance_rp06a") {
                errs.add(VerificationDefect("CHK-06", "ERR_RP06A_MISSING_OPENING_EVENT", "Missing gl.opening_balance_rp06a event '$finObEvId'"))
            } else {
                val obDateStr = finObEv["occurred_on"]?.toString().orEmpty()
                if (!obDateStr.startsWith("$manifestFiscalYear-")) {
                    errs.add(VerificationDefect("CHK-06", "ERR_FISCAL_YEAR_MISMATCH", "Opening balance event occurred_on='$obDateStr' does not match fiscal_year=$manifestFiscalYear"))
                }
                val bridgeCurrency = requireMap(rp06a["currency_opening_balances"], "rp06a.currency_opening_balances")
                    .mapValues { BigInteger.valueOf(toLong(it.value)) }
                val actualCurrency = linkedMapOf<String, BigInteger>()
                var currencySum = BigInteger.ZERO
                for (l in legs) {
                    if (l["event_id"] == finObEvId && l["book_id"] == "STATUTORY" && l["resource_class"] == "CURRENCY") {
                        val acct = l["account_or_bin_id"].toString()
                        val amt = BigInteger.valueOf(toLong(l["functional_amount"]))
                        actualCurrency[acct] = (actualCurrency[acct] ?: BigInteger.ZERO).add(amt)
                        currencySum = currencySum.add(amt)
                    }
                }
                if (actualCurrency.isEmpty() || currencySum != BigInteger.ZERO) {
                    errs.add(VerificationDefect("CHK-06", "ERR_RP06A_MONETARY_MISMATCH", "Opening monetary legs empty or unbalanced"))
                }
                val unionAccts = bridgeCurrency.keys union actualCurrency.keys
                for (acct in unionAccts) {
                    if (bridgeCurrency[acct] != actualCurrency[acct]) {
                        errs.add(VerificationDefect("CHK-06", "ERR_RP06A_MONETARY_MISMATCH", "Account $acct bridge=${bridgeCurrency[acct]} actual=${actualCurrency[acct]}", acct))
                    }
                }
            }

            val hasPhysicalInventory = legs.any { it["book_id"] == "PHYSICAL" && it["resource_class"] == "INVENTORY_LOT" }
            if (hasPhysicalInventory) {
                val physObEvId = rp06a["physical_opening_event_id"]?.toString()
                val physObEv = physObEvId?.let { eventsById[it] }
                if (physObEv == null || physObEv["record_type"] != "inv.opening_balance_rp06a") {
                    errs.add(VerificationDefect("CHK-06", "ERR_RP06A_MISSING_PHYSICAL_OPENING_EVENT", "Missing inv.opening_balance_rp06a event '$physObEvId'"))
                } else {
                    val bridgePhys = requireMap(rp06a["physical_opening_units"], "rp06a.physical_opening_units")
                        .mapValues { BigInteger.valueOf(toLong(it.value)) }
                    val actualPhys = linkedMapOf<String, BigInteger>()
                    for (l in legs) {
                        if (l["event_id"] == physObEvId && l["book_id"] == "PHYSICAL" && l["resource_class"] == "INVENTORY_LOT") {
                            val bin = l["account_or_bin_id"].toString()
                            val amt = BigInteger.valueOf(toLong(l["txn_amount"]))
                            if (bin.startsWith("WH_") && amt > BigInteger.ZERO) {
                                val key = "${l["item_id"]}|${l["unit_code"]}|${l["unit_scale"]}"
                                actualPhys[key] = (actualPhys[key] ?: BigInteger.ZERO).add(amt)
                            }
                        }
                    }
                    if (actualPhys.isEmpty()) {
                        errs.add(VerificationDefect("CHK-06", "ERR_RP06A_PHYSICAL_UNIT_MISMATCH", "No positive physical opening warehouse legs found"))
                    }
                    // Symmetric KEY UNION: catches emptied `{}` bridgePhys (U07) AND injected extra SKUs
                    val unionSkus = bridgePhys.keys union actualPhys.keys
                    for (skuKey in unionSkus) {
                        if (bridgePhys[skuKey] != actualPhys[skuKey]) {
                            errs.add(
                                VerificationDefect(
                                    "CHK-06",
                                    "ERR_RP06A_PHYSICAL_UNIT_MISMATCH",
                                    "Physical opening mismatch for '$skuKey': bridge=${bridgePhys[skuKey]} actual=${actualPhys[skuKey]}",
                                    skuKey,
                                ),
                            )
                        }
                    }
                }
            } else {
                // m-01: When no physical inventory exists, opening bridge MUST have null event & empty physical_opening_units
                val physEv = rp06a["physical_opening_event_id"]
                val physMap = requireMap(rp06a["physical_opening_units"], "rp06a.physical_opening_units")
                if (physEv != null || physMap.isNotEmpty()) {
                    errs.add(VerificationDefect("CHK-06", "ERR_RP06A_PHYSICAL_UNIT_MISMATCH", "Spurious physical opening entries when bundle has zero PHYSICAL inventory legs"))
                }
            }
        }

        // CHK-07: White-Box Layer-2 Custom Math, 100% t1_entity_pack_pins Reconciliation, Recomputed manifest_sha256 & T3 Pin Approval Binding (B-03)
        recordCheck("CHK-07", "White-Box Layer-2 Custom Math") { errs ->
            data class ExpectedPin(val payload: Map<String, Any?>, val approvalActId: String, val isCustomLayer2: Boolean)

            val expectedAllPinsByRowId = linkedMapOf<String, ExpectedPin>()
            val expectedAllPinsByKey = linkedMapOf<String, ExpectedPin>()
            for (ev in events.sortedBy { toLong(it["recorded_seq"]) }) {
                if (ev["record_type"] != "sys.pack_pin") continue
                val pl = requireMap(ev["payload_json"], "sys.pack_pin.payload_json")
                val packId = pl["pack_id"]?.toString().orEmpty()
                val pinActId = ev["authority_act_id"].toString()
                val key = "$packId|${pl["pack_semver"]}"
                val rowId = pl["row_id"]?.toString().orEmpty()
                val ep = ExpectedPin(pl, pinActId, isCustomLayer2 = packId.startsWith("cust.$entityId."))
                expectedAllPinsByKey[key] = ep
                if (rowId.isNotBlank()) expectedAllPinsByRowId[rowId] = ep
            }

            // Reconcile 100% of ALL exported t1_entity_pack_pins rows (both cust.<entityId>.* AND any statutory pins) against T3 sys.pack_pin (QA-R2-B01)
            val allExportedPins = requireMapList(t1Masters["t1_entity_pack_pins"], "t1_masters.t1_entity_pack_pins")
            val allExportedPinsByKey = allExportedPins.associateBy { "${it["pack_id"]}|${it["pack_semver"]}" }
            val allExportedPinsByRowId = allExportedPins.associateBy { it["row_id"].toString() }
            if (expectedAllPinsByKey.keys != allExportedPinsByKey.keys ||
                (expectedAllPinsByRowId.isNotEmpty() && expectedAllPinsByRowId.keys != allExportedPinsByRowId.keys)
            ) {
                errs.add(VerificationDefect("CHK-07", "ERR_L2_PIN_MISMATCH", "t1_entity_pack_pins rows diverge from T3 sys.pack_pin events"))
            }

            val exportedCustomPinsByKey = linkedMapOf<String, Map<String, Any?>>()
            for ((k, ep) in expectedAllPinsByKey) {
                val expPl = ep.payload
                val pin = allExportedPinsByKey[k] ?: continue
                val expManifestSha = expPl["manifest_sha256"]?.toString()
                    ?: expPl["manifest_sha256_hex"]?.toString()?.let { "sha256:$it" }
                if (pin["row_id"] != expPl["row_id"] ||
                    pin["status"] != expPl["status"] ||
                    pin["manifest_sha256"] != expManifestSha ||
                    toLong(pin["valid_from_seq"]) != toLong(expPl["valid_from_seq"]) ||
                    optLong(pin["valid_to_seq"]) != optLong(expPl["valid_to_seq"])
                ) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_PIN_MISMATCH", "Pack pin $k row_id/status/manifest/seq diverges from T3 sys.pack_pin", k))
                }
                if (!ep.isCustomLayer2) continue
                exportedCustomPinsByKey[k] = pin
                val expFormulaSha = expPl["formula_sha256"]?.toString()
                    ?: expPl["formula_sha256_hex"]?.toString()?.let { "sha256:$it" }
                val ir = requireMap(pin["ir_ast_json"], "t1_entity_pack_pins($k).ir_ast_json")
                checkExactKeys(ir, KEYS_L2_IR_AST, "t1_entity_pack_pins($k).ir_ast_json", errs, "CHK-07")
                val irCalcId = ir["calc_id"]?.toString().orEmpty()
                val irFormulaSrc = ir["formula_source"]?.toString().orEmpty()
                val irFormulaSha = ir["formula_sha256"]?.toString().orEmpty()
                val recomputedFormulaSha = CanonicalJson.sha256Tagged(CanonicalJson.normalizeNfc(irFormulaSrc))
                val recomputedManifestSha = Sw01CanonicalHash.computeLayer2ManifestSha256(
                    calcId = irCalcId,
                    formulaSha256 = irFormulaSha,
                    formulaSpec = ir["formula_spec"],
                    calcSourcePlainKo = ir["calc_source_plain_ko"]?.toString(),
                )
                if (irFormulaSha != recomputedFormulaSha || irFormulaSha != expFormulaSha) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_FORMULA_HASH_MISMATCH", "Pack pin $k ir_ast_json formula_sha256 mismatch", k))
                }
                if (recomputedManifestSha != pin["manifest_sha256"]) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_MANIFEST_HASH_MISMATCH", "Pack pin $k recomputed manifest_sha256 != T3-pinned manifest_sha256", k))
                }
                if (ir["effective_from_on"] != expPl["effective_from_on"] ||
                    ir["effective_to_on"] != expPl["effective_to_on"] ||
                    ir["cfo_5d_approval_act_id"] != ep.approvalActId ||
                    toLong(ir["replay_12m_drift_krw"]) != toLong(expPl["replay_12m_drift_krw"])
                ) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_PIN_MISMATCH", "Pack pin $k ir_ast_json dates/approval_act/drift diverge from T3 sys.pack_pin", k))
                }
            }

            val rules = requireMapList(l2Snapshot["rules"], "layer2_custom_rules_snapshot.rules")
            val rulesByKey = rules.associateBy { "${it["pack_id"]}|${it["pack_semver"]}" }
            val rulesByCalcId = rules.associateBy { it["calc_id"].toString() }
            if (rulesByKey.keys != exportedCustomPinsByKey.keys) {
                errs.add(VerificationDefect("CHK-07", "ERR_L2_PIN_MISMATCH", "layer2_custom_rules_snapshot.json rule keys != t1_entity_pack_pins"))
            }

            for (r in rules) {
                val calcId = r["calc_id"].toString()
                val key = "${r["pack_id"]}|${r["pack_semver"]}"
                val pin = exportedCustomPinsByKey[key]
                val ep = expectedAllPinsByKey[key]
                if (pin == null || ep == null) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_PIN_MISMATCH", "Snapshot rule $calcId missing from t1_entity_pack_pins / T3 sys.pack_pin", calcId))
                    continue
                }
                val ir = requireMap(pin["ir_ast_json"], "t1_entity_pack_pins($key).ir_ast_json")
                val formulaSource = r["formula_source"]?.toString().orEmpty()
                val expectedFormulaSha = CanonicalJson.sha256Tagged(CanonicalJson.normalizeNfc(formulaSource))
                if (r["formula_sha256"] != expectedFormulaSha || r["formula_sha256"] != ir["formula_sha256"] ||
                    r["formula_source"] != ir["formula_source"]
                ) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_FORMULA_HASH_MISMATCH", "Formula source/SHA-256 mismatch on $calcId", calcId))
                }
                val recomputedManifestSha = Sw01CanonicalHash.computeLayer2ManifestSha256(
                    calcId = calcId,
                    formulaSha256 = r["formula_sha256"]?.toString().orEmpty(),
                    formulaSpec = r["formula_spec"],
                    calcSourcePlainKo = r["calc_source_plain_ko"]?.toString(),
                )
                if (recomputedManifestSha != r["manifest_sha256"] || r["manifest_sha256"] != pin["manifest_sha256"]) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_MANIFEST_HASH_MISMATCH", "Rule $calcId manifest_sha256 mismatch against recomputed spec+plain_ko", calcId))
                }
                if (r["row_id"] != pin["row_id"] ||
                    r["calc_id"] != ir["calc_id"] ||
                    r["pin_status"] != pin["status"] ||
                    r["effective_from_on"] != ir["effective_from_on"] ||
                    r["effective_to_on"] != ir["effective_to_on"] ||
                    r["formula_spec"] != ir["formula_spec"] ||
                    r["calc_source_plain_ko"] != ir["calc_source_plain_ko"] ||
                    toLong(r["valid_from_seq"]) != toLong(pin["valid_from_seq"]) ||
                    optLong(r["valid_to_seq"]) != optLong(pin["valid_to_seq"])
                ) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_METADATA_MISMATCH", "Rule $calcId metadata/spec/plain_ko diverges from T3-bound pin", calcId))
                }
                if (toLong(r["replay_12m_drift_krw"]) != 0L) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_REPLAY_DRIFT_NONZERO", "Rule $calcId has non-zero replay_12m_drift_krw=${r["replay_12m_drift_krw"]}", calcId))
                }
                if (Sw01CanonicalHash.containsRawPii(formulaSource) || Sw01CanonicalHash.containsRawPii(r["calc_source_plain_ko"]?.toString())) {
                    errs.add(VerificationDefect("CHK-07", "ERR_RAW_PII_IN_L2_SOURCE", "Raw PII found in Layer-2 source of $calcId", calcId))
                }
                val cfoActId = r["cfo_5d_approval_act_id"]?.toString()
                val cfoAct = cfoActId?.let { actsById[it] }
                if (cfoAct == null || !cfoAct["act_kind"].toString().startsWith("SIGN:") ||
                    cfoActId != ep.approvalActId || cfoActId != ir["cfo_5d_approval_act_id"]
                ) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_CFO_APPROVAL_MISMATCH", "Rule $calcId cfo_5d_approval_act_id=$cfoActId != exact T3 sys.pack_pin SIGN act ${ep.approvalActId}", calcId))
                }
            }

            // Re-execute EVERY Layer-2 invocation event & cross-check effective dates, FY counts, and FY won totals
            val fyPrefix = "$manifestFiscalYear-"
            val actualInvocations = linkedMapOf<String, Int>()
            val actualOutputs = linkedMapOf<String, BigInteger>()
            val legsByEvent = legs.groupBy { it["event_id"].toString() }

            for (ev in events) {
                val evId = ev["event_id"].toString()
                val packId = ev["pack_id"].toString()
                val recType = ev["record_type"].toString()
                val prov = optMap(ev["context_provenance_json"], "event($evId).context_provenance_json")
                val requiresL2Prov = packId.startsWith("cust.") || recType.contains("rebate") || recType.contains("custom_calc")
                if (requiresL2Prov && prov == null) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_MISSING_PROVENANCE", "Event $evId ($packId/$recType) missing context_provenance_json", evId))
                    continue
                }
                if (prov == null || prov["calc_id"] == null) continue

                val calcId = prov["calc_id"].toString()
                val rule = rulesByCalcId[calcId]
                if (rule == null) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_UNKNOWN_CALC", "Event $evId references unknown Layer-2 rule $calcId", evId))
                    continue
                }
                if (prov["calc_sha256"] != rule["formula_sha256"]) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_FORMULA_HASH_MISMATCH", "Event $evId calc_sha256 != rule formula_sha256", evId))
                }
                val occOn = LocalDate.parse(ev["occurred_on"].toString())
                val effFrom = LocalDate.parse(rule["effective_from_on"].toString())
                val effTo = LocalDate.parse(rule["effective_to_on"].toString())
                if (occOn.isBefore(effFrom) || occOn.isAfter(effTo)) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_EFFECTIVE_DATE_VIOLATION", "Event $evId occurred_on=$occOn outside [$effFrom, $effTo] for $calcId", evId))
                }

                val formulaSpec = requireMap(rule["formula_spec"], "layer2($calcId).formula_spec")
                val inputs = requireMap(prov["inputs"], "event($evId).context_provenance_json.inputs")
                val recomputed = Sw01CanonicalHash.evaluateLayer2Formula(formulaSpec, inputs)
                val claimedOut = toLong(prov["output_minor"])
                var evDebitSum = BigInteger.ZERO
                for (l in legsByEvent[evId] ?: emptyList()) {
                    if (l["book_id"] == "STATUTORY" && l["resource_class"] == "CURRENCY") {
                        val amt = BigInteger.valueOf(toLong(l["functional_amount"]))
                        if (amt > BigInteger.ZERO) evDebitSum = evDebitSum.add(amt)
                    }
                }
                if (recomputed != claimedOut || BigInteger.valueOf(recomputed) != evDebitSum) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_RECALC_MISMATCH", "Event $evId $calcId recomputed=$recomputed claimed=$claimedOut ledgerDebit=$evDebitSum", evId))
                }
                if (ev["attributed_period"].toString().startsWith(fyPrefix)) {
                    actualInvocations[calcId] = (actualInvocations[calcId] ?: 0) + 1
                    actualOutputs[calcId] = (actualOutputs[calcId] ?: BigInteger.ZERO).add(BigInteger.valueOf(recomputed))
                }
            }

            for (r in rules) {
                val calcId = r["calc_id"].toString()
                val claimedCount = toInt(r["fy_invocation_count"])
                val claimedTotal = BigInteger.valueOf(toLong(r["fy_total_output_minor"]))
                val actCount = actualInvocations[calcId] ?: 0
                val actTotal = actualOutputs[calcId] ?: BigInteger.ZERO
                if (claimedCount != actCount) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_INVOCATION_COUNT_MISMATCH", "Rule $calcId fy_invocation_count claimed=$claimedCount actual=$actCount", calcId))
                }
                if (claimedTotal != actTotal) {
                    errs.add(VerificationDefect("CHK-07", "ERR_L2_TOTAL_OUTPUT_MISMATCH", "Rule $calcId fy_total_output_minor claimed=$claimedTotal actual=$actTotal", calcId))
                }
            }
        }

        // CHK-08: PIPA §21, Legal Holds (incl. created_at_utc & BLOB_KEY evidence_id), Deletion Certs (incl. deleted_at_utc & PERSON_PII null proof),
        // Wrapped Keys SMT (all 11 fields incl. created_at_utc), Hourly Read-Access Merkle + Export-Leaf Merkle + SMT Seals, and Blob Archive Manifest
        recordCheck("CHK-08", "PIPA §21, SMT, Hourly Merkle & Blobs") { errs ->
            // 1. Replay T3-sealed legal_hold events & enforce exact 1:1 equality including created_at_utc (B-06)
            data class HoldState(
                val holdId: String,
                val targetKind: String,
                val targetId: String,
                val reasonCode: String,
                val active: Boolean,
                val createdAtUtc: String,
                val seq: Long,
            )

            val expectedHolds = linkedMapOf<String, HoldState>()
            val holdEventsTimeline = mutableListOf<HoldState>()
            for (ev in events.sortedBy { toLong(it["recorded_seq"]) }) {
                val rt = ev["record_type"].toString()
                if (rt != "sys.legal_hold_set" && rt != "sys.legal_hold_release") continue
                val pl = requireMap(ev["payload_json"], "$rt.payload_json")
                val hid = pl["hold_id"].toString()
                val prevCreatedAt = expectedHolds[hid]?.createdAtUtc
                val createdAtUtc = pl["created_at_utc"]?.toString() ?: prevCreatedAt.orEmpty()
                val activeFlag = if (pl.containsKey("active") && pl["active"] != null) {
                    requireBool(pl["active"], "$rt($hid).active")
                } else {
                    rt == "sys.legal_hold_set"
                }
                val hs = HoldState(
                    holdId = hid,
                    targetKind = pl["target_kind"].toString(),
                    targetId = pl["target_id"].toString(),
                    reasonCode = pl["reason_code"].toString(),
                    active = activeFlag,
                    createdAtUtc = createdAtUtc,
                    seq = toLong(ev["recorded_seq"]),
                )
                expectedHolds[hid] = hs
                holdEventsTimeline.add(hs)
            }

            val exportedHolds = requireMapList(legalHoldsObj["holds"], "pii_governance/legal_holds.holds")
            val exportedHoldsById = exportedHolds.associateBy { it["hold_id"].toString() }
            if (expectedHolds.keys != exportedHoldsById.keys) {
                errs.add(VerificationDefect("CHK-08", "ERR_LEGAL_HOLD_MISMATCH", "legal_holds.json keys diverge from T3 sys.legal_hold_* events"))
            }
            for ((hid, exp) in expectedHolds) {
                val got = exportedHoldsById[hid] ?: continue
                if (got["target_kind"] != exp.targetKind ||
                    got["target_id"] != exp.targetId ||
                    got["reason_code"] != exp.reasonCode ||
                    requireBool(got["active"], "legal_holds($hid).active") != exp.active ||
                    got["created_at_utc"] != exp.createdAtUtc
                ) {
                    errs.add(VerificationDefect("CHK-08", "ERR_LEGAL_HOLD_MISMATCH", "Legal hold $hid field/timestamp mismatch (expected active=${exp.active}/created=${exp.createdAtUtc}, got ${got["active"]}/${got["created_at_utc"]})", hid))
                }
            }

            // Build BLOB_KEY -> linked evidence_ids index so BLOB_KEY erasure checks legal holds on evidence_id too (B-06)
            val evidenceIdsByBlobKey = linkedMapOf<String, MutableSet<String>>()
            for (eo in eobjs) {
                val bk = eo["encryption_key_token_id"]?.toString() ?: continue
                evidenceIdsByBlobKey.getOrPut(bk) { linkedSetOf() }.add(eo["evidence_id"].toString())
            }

            // 2. Verify deletion_certificates (FIELD_KEY, BLOB_KEY, AND PERSON_PII) against T3 & SparseMerkleTree256 (B-06)
            val delCerts = requireMapList(delCertsObj["certificates"], "pii_governance/deletion_certificates.certificates")
            val delCertsById = delCerts.associateBy { it["cert_id"].toString() }
            val erasureActs = acts.filter { it["act_kind"].toString() in ERASURE_ACT_KINDS }
            val expectedCertIdsFromT3 = linkedSetOf<String>()
            for (ea in erasureActs) {
                val meta = requireMap(ea["act_metadata_json"], "t3(${ea["act_id"]}).act_metadata_json")
                val cid = meta["cert_id"]?.toString()
                if (cid.isNullOrBlank()) {
                    errs.add(VerificationDefect("CHK-08", "ERR_DELETION_CERT_UNATTESTED_OR_MISMATCH", "Erasure act ${ea["act_id"]} missing cert_id in act_metadata_json", ea["act_id"].toString()))
                } else {
                    expectedCertIdsFromT3.add(cid)
                }
            }
            if (expectedCertIdsFromT3 != delCertsById.keys) {
                errs.add(VerificationDefect("CHK-08", "ERR_DELETION_CERT_UNATTESTED_OR_MISMATCH", "deletion_certificates.json cert_ids != T3 erasure acts"))
            }

            val deletedKeyTokens = linkedSetOf<String>()
            val deletedByKind = linkedMapOf<String, MutableSet<String>>()
            for (cert in delCerts) {
                val certId = cert["cert_id"].toString()
                val kind = cert["target_kind"].toString()
                val tokenId = cert["token_id"].toString()
                val authActId = cert["authority_act_id"]?.toString()
                val t3Act = authActId?.let { actsById[it] }
                if (t3Act == null || t3Act["act_kind"].toString() !in ERASURE_ACT_KINDS) {
                    errs.add(VerificationDefect("CHK-08", "ERR_DELETION_CERT_UNATTESTED_OR_MISMATCH", "Cert $certId missing valid T3 erasure act '$authActId'", certId))
                    continue
                }
                val meta = requireMap(t3Act["act_metadata_json"], "t3($authActId).act_metadata_json")
                val expectedDeletedAt = meta["deleted_at_utc"]?.toString()
                if (meta["cert_id"] != certId ||
                    meta["target_kind"] != kind ||
                    meta["token_id"] != tokenId ||
                    meta["legal_basis"] != cert["legal_basis"] ||
                    meta["deleted_by_actor"] != cert["deleted_by_actor"] ||
                    expectedDeletedAt.isNullOrBlank() ||
                    cert["deleted_at_utc"] != expectedDeletedAt
                ) {
                    val errCode = if (kind == "PERSON_PII") "ERR_PERSON_PII_CERT_MISMATCH" else "ERR_DELETION_CERT_UNATTESTED_OR_MISMATCH"
                    errs.add(VerificationDefect("CHK-08", errCode, "Cert $certId ($kind/$tokenId) diverges from T3 act_metadata_json (incl. deleted_at_utc)", certId))
                }

                // Verify deletion did NOT occur while an active legal_hold covered target at act's recorded_seq
                val erasureSeq = optLong(t3Act["recorded_seq"]) ?: Long.MAX_VALUE
                val activeAtSeq = linkedMapOf<String, HoldState>()
                for (he in holdEventsTimeline) {
                    if (he.seq <= erasureSeq) activeAtSeq[he.holdId] = he
                }
                val holdTargetKind = when (kind) {
                    "FIELD_KEY" -> "EVENT"
                    "BLOB_KEY" -> "EVIDENCE"
                    else -> "PERSON_PII"
                }
                val holdTargetIds: Set<String> = when (kind) {
                    "FIELD_KEY" -> setOfNotNull(meta["target_event_id"]?.toString(), tokenId)
                    "BLOB_KEY" -> buildSet {
                        add(tokenId)
                        meta["target_evidence_id"]?.toString()?.let { add(it) }
                        evidenceIdsByBlobKey[tokenId]?.let { addAll(it) }
                    }
                    else -> setOf(tokenId)
                }
                val blockingHold = activeAtSeq.values.firstOrNull { h ->
                    h.active && (
                        (h.targetKind == "ENTITY" && h.targetId == entityId) ||
                            (h.targetKind == holdTargetKind && h.targetId in holdTargetIds)
                        )
                }
                if (blockingHold != null) {
                    errs.add(VerificationDefect("CHK-08", "ERR_DELETION_UNDER_LEGAL_HOLD", "Cert $certId executed under active legal hold ${blockingHold.holdId}", certId))
                }

                deletedByKind.getOrPut(kind) { linkedSetOf() }.add(tokenId)
                if (kind == "FIELD_KEY" || kind == "BLOB_KEY") {
                    deletedKeyTokens.add(tokenId)
                    val expectedSmtRoot = meta["key_state_smt_root_sha256"]?.toString()
                    val proofMap = optMap(cert["smt_proof_json"], "deletion_certificate($certId).smt_proof_json")
                    if (expectedSmtRoot.isNullOrBlank() || proofMap == null) {
                        errs.add(VerificationDefect("CHK-08", "ERR_SMT_NON_INCLUSION_PROOF_INVALID", "Cert $certId missing SMT proof or T3 root", certId))
                    } else {
                        val proof = parseDeletionProof(proofMap)
                        if (proof == null || proof.tokenId != tokenId || !SparseMerkleTree256.verifyNonInclusion(proof, expectedSmtRoot)) {
                            errs.add(VerificationDefect("CHK-08", "ERR_SMT_NON_INCLUSION_PROOF_INVALID", "Cert $certId failed SparseMerkleTree256 non-inclusion verification", certId))
                        }
                    }
                } else if (kind == "PERSON_PII") {
                    // B-06 (QA-U07): PERSON_PII certs MUST NOT carry arbitrary bogus smt_proof_json
                    if (cert["smt_proof_json"] != null) {
                        errs.add(VerificationDefect("CHK-08", "ERR_PERSON_PII_CERT_MISMATCH", "PERSON_PII cert $certId must have null smt_proof_json", certId))
                    }
                }
            }

            // 3. Verify wrapped_field_keys.json: 0 raw keys, 0 zombie keys, 100% envelope/blob coverage, SparseMerkleTree256 root (all 11 fields incl. created_at_utc)
            val wrappedKeys = requireMapList(wrappedKeysObj["keys"], "pii_governance/wrapped_field_keys.keys")
            val wrappedByToken = wrappedKeys.associateBy { it["key_token_id"].toString() }
            for (wk in wrappedKeys) {
                val tok = wk["key_token_id"].toString()
                if (wk.containsKey("key_material_b64")) {
                    errs.add(VerificationDefect("CHK-08", "ERR_RAW_DEK_LEAK_FORBIDDEN", "Raw key_material_b64 exposed in wrapped_field_keys.json for $tok", tok))
                }
                if (wk["vault_state"] != "ACTIVE") {
                    errs.add(VerificationDefect("CHK-08", "ERR_INACTIVE_KEY_IN_WRAPPED_MANIFEST", "Non-ACTIVE key $tok in wrapped_field_keys.json", tok))
                }
                if (tok in deletedKeyTokens) {
                    errs.add(VerificationDefect("CHK-08", "ERR_ZOMBIE_KEY_IN_WRAPPED_MANIFEST", "Shredded zombie key $tok present in wrapped_field_keys.json", tok))
                }
                val createdIso = wk["created_at_utc"] as? String
                val validCreated = createdIso != null && runCatching {
                    val p = Instant.parse(createdIso)
                    p.nano % 1_000 == 0 && p.toString() == createdIso
                }.getOrDefault(false)
                if (!validCreated) {
                    errs.add(VerificationDefect("CHK-08", "ERR_TIMESTAMP_MISMATCH", "Invalid created_at_utc='$createdIso' on wrapped key $tok", tok))
                }
            }

            val deletedFieldKeys = deletedByKind["FIELD_KEY"] ?: emptySet()
            val deletedBlobKeys = deletedByKind["BLOB_KEY"] ?: emptySet()
            for (ev in events) {
                val evId = ev["event_id"].toString()
                val rawEnvMap = requireMap(ev["text_envelopes_json"], "event($evId).text_envelopes_json")
                for ((slot, rawEnv) in rawEnvMap) {
                    val env = requireMap(rawEnv, "event($evId).text_envelopes_json.$slot")
                    val tok = env["key_token_id"]?.toString().orEmpty()
                    val activeKey = wrappedByToken[tok]
                    if (activeKey != null) {
                        if (activeKey["key_kind"] != "FIELD_KEY" || activeKey["target_id"] != evId || activeKey["slot_name"] != slot) {
                            errs.add(VerificationDefect("CHK-08", "ERR_WRAPPED_KEY_BINDING_MISMATCH", "Active key $tok binding mismatch for $evId:$slot", tok))
                        }
                    } else if (tok !in deletedFieldKeys) {
                        errs.add(VerificationDefect("CHK-08", "ERR_UNATTESTED_KEY_LOSS", "Envelope key $tok on $evId:$slot neither active nor certified deleted", tok))
                    }
                }
            }
            for (eo in eobjs) {
                val tok = eo["encryption_key_token_id"].toString()
                val activeKey = wrappedByToken[tok]
                if (activeKey != null) {
                    if (activeKey["key_kind"] != "BLOB_KEY") {
                        errs.add(VerificationDefect("CHK-08", "ERR_WRAPPED_KEY_BINDING_MISMATCH", "Evidence key $tok has wrong key_kind=${activeKey["key_kind"]}", tok))
                    }
                } else if (tok !in deletedBlobKeys) {
                    errs.add(VerificationDefect("CHK-08", "ERR_UNATTESTED_KEY_LOSS", "Blob key $tok on evidence ${eo["evidence_id"]} neither active nor certified deleted", tok))
                }
            }

            // Select latest statutory key SMT seal deterministically by max t3_seq, never by file line order (QA-R2-m01)
            val keySmtSeal = acts.filter { it["act_kind"] == "SYS:STATUTORY_KEY_SMT_SEAL" }.maxByOrNull { toLong(it["t3_seq"]) }
            if (keySmtSeal == null) {
                errs.add(VerificationDefect("CHK-08", "ERR_MISSING_KEY_SMT_SEAL", "No T3 SYS:STATUTORY_KEY_SMT_SEAL act found"))
            } else {
                val meta = requireMap(keySmtSeal["act_metadata_json"], "t3(${keySmtSeal["act_id"]}).act_metadata_json")
                val expectedTokenRoot = meta["statutory_key_tokens_smt_root_sha256"]?.toString()
                val expectedManifestRoot = meta["statutory_key_manifest_smt_root_sha256"]?.toString()
                val actualTokenRoot = SparseMerkleTree256(wrappedKeys.map { it["key_token_id"].toString() }).rootSha256
                val actualManifestRoot = SparseMerkleTree256(wrappedKeys.map { Sw01CanonicalHash.computeWrappedKeyEntryDigest(it) }).rootSha256
                if (actualTokenRoot != expectedTokenRoot || actualManifestRoot != expectedManifestRoot) {
                    errs.add(
                        VerificationDefect(
                            "CHK-08",
                            "ERR_WRAPPED_KEY_SMT_MISMATCH",
                            "wrapped_field_keys.json SparseMerkleTree256 root mismatch against T3 SYS:STATUTORY_KEY_SMT_SEAL",
                        ),
                    )
                }
            }

            // 4. Verify Hourly Read-Access Merkle + Export-Leaf Merkle + SparseMerkleTree256 Seals (B-05 QA-U06)
            for (leaf in readLeaves) {
                val lid = leaf["log_id"].toString()
                val bucket = leaf["sealed_hour_bucket"].toString()
                val accessedIso = leaf["accessed_at_utc"]?.toString().orEmpty()
                val accessedMicros = toLong(leaf["accessed_at_epoch_us"])
                if (!Sw01CanonicalHash.isCanonicalIsoEqualToMicros(accessedIso, accessedMicros)) {
                    errs.add(VerificationDefect("CHK-08", "ERR_TIMESTAMP_MISMATCH", "Read-access leaf $lid accessed_at_utc='$accessedIso' != epoch_us=$accessedMicros", lid))
                } else {
                    val computedBucket = Sw01CanonicalHash.formatUtcHourBucket(Instant.parse(accessedIso))
                    if (computedBucket != bucket) {
                        errs.add(VerificationDefect("CHK-08", "ERR_READ_ACCESS_BUCKET_MISMATCH", "Read-access leaf $lid timestamp $accessedIso falls in '$computedBucket', not '$bucket'", lid))
                    }
                }
            }
            val merkleActs = acts.filter { it["act_kind"] == "SYS:READ_ACCESS_MERKLE_SEAL" }.sortedBy { toLong(it["t3_seq"]) }
            if (merkleActs.isEmpty()) {
                errs.add(VerificationDefect("CHK-08", "ERR_MISSING_READ_ACCESS_MERKLE_SEAL", "Zero SYS:READ_ACCESS_MERKLE_SEAL acts in T3"))
            } else {
                val leavesByBucket = readLeaves.groupBy { it["sealed_hour_bucket"].toString() }
                val sealedBuckets = linkedSetOf<String>()
                var expectedPrevBatchRoot = Sw01CanonicalHash.GENESIS_HASH
                for (ma in merkleActs) {
                    val meta = requireMap(ma["act_metadata_json"], "t3(${ma["act_id"]}).act_metadata_json")
                    val bucket = meta["hour_bucket"]?.toString().orEmpty()
                    sealedBuckets.add(bucket)
                    val claimedCount = toInt(meta["log_count"])
                    val claimedMerkle = meta["merkle_root_sha256"]?.toString()
                    val claimedSmt = meta["smt_root_sha256"]?.toString()
                    val claimedExportMerkle = meta["exported_leaves_merkle_root_sha256"]?.toString()
                    val claimedPrevBatch = meta["prev_batch_merkle_root"]?.toString()
                    if (claimedPrevBatch != expectedPrevBatchRoot) {
                        errs.add(VerificationDefect("CHK-08", "ERR_READ_ACCESS_MERKLE_MISMATCH", "Hour bucket $bucket prev_batch_merkle_root chain break", bucket))
                    }
                    val bucketLeaves = (leavesByBucket[bucket] ?: emptyList())
                        .sortedWith(compareBy<Map<String, Any?>> { toLong(it["accessed_at_epoch_us"]) }.thenBy { it["log_id"].toString() })
                    val leafHashes = bucketLeaves.map { it["entry_sha256"].toString() }
                    val exportLeafDigests = bucketLeaves.map {
                        Sw01CanonicalHash.computeReadAccessExportLeafDigest(
                            logId = it["log_id"].toString(),
                            entityId = it["entity_id"].toString(),
                            sealedHourBucket = it["sealed_hour_bucket"].toString(),
                            accessedAtUtc = it["accessed_at_utc"].toString(),
                            accessedAtEpochMicros = toLong(it["accessed_at_epoch_us"]),
                            entrySha256 = it["entry_sha256"].toString(),
                        )
                    }
                    val recomputedMerkle = PiiVault.computeMerkleRoot(leafHashes)
                    val recomputedSmt = SparseMerkleTree256(leafHashes).rootSha256
                    val recomputedExportMerkle = PiiVault.computeMerkleRoot(exportLeafDigests)
                    if (bucketLeaves.size != claimedCount || recomputedMerkle != claimedMerkle ||
                        claimedSmt.isNullOrBlank() || recomputedSmt != claimedSmt ||
                        claimedExportMerkle.isNullOrBlank() || recomputedExportMerkle != claimedExportMerkle
                    ) {
                        errs.add(
                            VerificationDefect(
                                "CHK-08",
                                "ERR_READ_ACCESS_MERKLE_MISMATCH",
                                "Hour bucket $bucket Merkle/SMT/ExportLeaf mismatch (count=${bucketLeaves.size}/$claimedCount)",
                                bucket,
                            ),
                        )
                    }
                    expectedPrevBatchRoot = claimedMerkle ?: expectedPrevBatchRoot
                }
                val unsealedBuckets = leavesByBucket.keys - sealedBuckets
                if (unsealedBuckets.isNotEmpty()) {
                    errs.add(VerificationDefect("CHK-08", "ERR_UNSEALED_READ_ACCESS_BUCKET", "Unsealed read_access_log hour buckets: $unsealedBuckets"))
                }
            }

            // 5. Verify raw_voucher_blobs/blob_archive_manifest.jsonl exact full-field equality against b1_evidence_objects (B-06 U09)
            val eobjsById = eobjs.associateBy { it["evidence_id"].toString() }
            val manifestById = blobManifest.associateBy { it["evidence_id"].toString() }
            if (eobjsById.keys != manifestById.keys) {
                errs.add(VerificationDefect("CHK-08", "ERR_BLOB_MANIFEST_MISMATCH", "blob_archive_manifest.jsonl IDs != b1_evidence_objects.jsonl"))
            }
            val manifestCheckedFields = listOf(
                "entity_id", "recorded_seq", "compartment_id", "linked_event_id", "source_channel",
                "origin_taint", "plaintext_sha256", "ciphertext_sha256", "storage_uri", "object_handle_ref",
                "paper_original_retained", "retention_class", "encryption_key_token_id", "authority_act_id",
                "document_link_uri", "retention_until_on",
            )
            for ((eoid, eo) in eobjsById) {
                val bm = manifestById[eoid] ?: continue
                for (f in manifestCheckedFields) {
                    if (bm[f] != eo[f]) {
                        errs.add(VerificationDefect("CHK-08", "ERR_BLOB_MANIFEST_MISMATCH", "Blob manifest $eoid field '$f' mismatch (${bm[f]} vs ${eo[f]})", eoid))
                    }
                }
            }
        }

        // CHK-09: Non-Vacuous Full-History (Active + Closed) T1 Master & Period Reconciliation, Crosswalk Full-Field Parity, K-GAAS 240 & 상법 §398 (B-04)
        recordCheck("CHK-09", "Period Locks, Crosswalk, K-GAAS 240 & §398") { errs ->
            val expectedLeByRowId = linkedMapOf<String, Map<String, Any?>>()
            val expectedCpByRowId = linkedMapOf<String, Map<String, Any?>>()
            val expectedItemsByRowId = linkedMapOf<String, Map<String, Any?>>()
            val expectedPeriodsByRowId = linkedMapOf<String, Map<String, Any?>>()
            val expectedSeatsByRowId = linkedMapOf<String, Map<String, Any?>>()
            val expectedHoldingsByRowId = linkedMapOf<String, Map<String, Any?>>()

            for (ev in events.sortedBy { toLong(it["recorded_seq"]) }) {
                val pl = requireMap(ev["payload_json"], "event(${ev["event_id"]}).payload_json")
                val rowId = pl["row_id"]?.toString()
                when (ev["record_type"].toString()) {
                    "sys.legal_entity" -> if (rowId != null) expectedLeByRowId[rowId] = pl
                    "sys.counterparty" -> if (rowId != null) expectedCpByRowId[rowId] = pl
                    "sys.item" -> if (rowId != null) expectedItemsByRowId[rowId] = pl
                    "sys.period_transition" -> if (rowId != null) expectedPeriodsByRowId[rowId] = pl
                    "sys.org_seat" -> if (rowId != null) expectedSeatsByRowId[rowId] = pl
                    "sys.org_seat_holding" -> if (rowId != null) expectedHoldingsByRowId[rowId] = pl
                }
            }

            // 1. Periods (ALL active + closed rows reconciled 1:1 by row_id, EVERY column checked)
            val allExportedPeriods = requireMapList(t1Masters["periods"], "t1_masters.periods")
            val exportedPeriodsByRowId = allExportedPeriods.associateBy { it["row_id"].toString() }
            if (expectedPeriodsByRowId.isEmpty() || expectedPeriodsByRowId.keys != exportedPeriodsByRowId.keys) {
                errs.add(VerificationDefect("CHK-09", "ERR_PERIOD_STATE_TAMPERED", "periods rows (active+closed) diverge from T3 sys.period_transition events"))
            }
            val activeExpectedPeriods = linkedMapOf<Pair<String, String>, Pair<String, Long?>>()
            for ((rid, exp) in expectedPeriodsByRowId) {
                val got = exportedPeriodsByRowId[rid] ?: continue
                if (got["book_id"] != exp["book_id"] ||
                    got["period_id"] != exp["period_id"] ||
                    got["start_on"] != exp["start_on"] ||
                    got["end_on"] != exp["end_on"] ||
                    got["state"] != exp["state"] ||
                    optLong(got["closed_at_seq"]) != optLong(exp["closed_at_seq"]) ||
                    toLong(got["valid_from_seq"]) != toLong(exp["valid_from_seq"]) ||
                    optLong(got["valid_to_seq"]) != optLong(exp["valid_to_seq"])
                ) {
                    errs.add(VerificationDefect("CHK-09", "ERR_PERIOD_STATE_TAMPERED", "Period row $rid (${exp["book_id"]}/${exp["period_id"]}) diverges from T3 sys.period_transition", rid))
                }
                if (optLong(exp["valid_to_seq"]) == null) {
                    activeExpectedPeriods[exp["book_id"].toString() to exp["period_id"].toString()] =
                        exp["state"].toString() to optLong(exp["closed_at_seq"])
                }
            }
            for (ev in events) {
                if (ev["record_type"].toString().startsWith("sys.")) continue
                val key = ev["book_id"].toString() to ev["attributed_period"].toString()
                val (st, closedAt) = activeExpectedPeriods[key] ?: continue
                if (st in setOf("CLOSED", "CLOSED_CORRECTION_WINDOW", "FILED_LOCKED") && closedAt != null && toLong(ev["recorded_seq"]) > closedAt) {
                    errs.add(VerificationDefect("CHK-09", "ERR_POST_FILED_LOCK_WRITE", "Event ${ev["event_id"]} written after $st lock seq $closedAt", ev["event_id"].toString()))
                }
            }

            // 2. t1_legal_entity (ALL rows reconciled 1:1 by row_id, EVERY column checked)
            val exportedLeByRowId = requireMapList(t1Masters["t1_legal_entity"], "t1_masters.t1_legal_entity").associateBy { it["row_id"].toString() }
            if (expectedLeByRowId.isEmpty() || expectedLeByRowId.keys != exportedLeByRowId.keys) {
                errs.add(VerificationDefect("CHK-09", "ERR_T1_MASTER_TAMPERED", "t1_legal_entity rows diverge from T3 sys.legal_entity"))
            }
            for ((rid, exp) in expectedLeByRowId) {
                val got = exportedLeByRowId[rid] ?: continue
                if (got["jurisdiction_code"] != exp["jurisdiction_code"] ||
                    got["functional_currency"] != exp["functional_currency"] ||
                    toLong(got["functional_minor_unit_scale"]) != toLong(exp["functional_minor_unit_scale"]) ||
                    got["external_reg_ids_json"] != exp["external_reg_ids_json"] ||
                    got["iana_timezone"] != exp["iana_timezone"] ||
                    got["fiscal_year_end_mmdd"] != exp["fiscal_year_end_mmdd"] ||
                    got["required_packs"] != exp["required_packs"] ||
                    got["attributes_json"] != exp["attributes_json"] ||
                    toLong(got["valid_from_seq"]) != toLong(exp["valid_from_seq"]) ||
                    optLong(got["valid_to_seq"]) != optLong(exp["valid_to_seq"])
                ) {
                    errs.add(VerificationDefect("CHK-09", "ERR_T1_MASTER_TAMPERED", "t1_legal_entity row $rid diverges from T3 sys.legal_entity", rid))
                }
            }

            // 3. t1_counterparty (ALL rows reconciled 1:1 by row_id, EVERY column incl. biz_reg_no & relationship_kind)
            val allExportedCounterparties = requireMapList(t1Masters["t1_counterparty"], "t1_masters.t1_counterparty")
            val exportedCpByRowId = allExportedCounterparties.associateBy { it["row_id"].toString() }
            if (expectedCpByRowId.isEmpty() || expectedCpByRowId.keys != exportedCpByRowId.keys) {
                errs.add(VerificationDefect("CHK-09", "ERR_T1_MASTER_TAMPERED", "t1_counterparty rows diverge from T3 sys.counterparty"))
            }
            for ((rid, exp) in expectedCpByRowId) {
                val got = exportedCpByRowId[rid] ?: continue
                if (got["party_id"] != exp["party_id"] ||
                    got["external_reg_ids_json"] != exp["external_reg_ids_json"] ||
                    got["canonical_name"] != exp["canonical_name"] ||
                    got["alias_names"] != exp["alias_names"] ||
                    got["party_roles"] != exp["party_roles"] ||
                    got["bank_master_ref"] != exp["bank_master_ref"] ||
                    got["attributes_json"] != exp["attributes_json"] ||
                    toLong(got["valid_from_seq"]) != toLong(exp["valid_from_seq"]) ||
                    optLong(got["valid_to_seq"]) != optLong(exp["valid_to_seq"])
                ) {
                    errs.add(VerificationDefect("CHK-09", "ERR_T1_MASTER_TAMPERED", "t1_counterparty row $rid (${exp["party_id"]}) diverges from T3 sys.counterparty", rid))
                }
            }

            // 4. t1_item (ALL rows reconciled 1:1 by row_id, EVERY column incl. inventory_account & cogs_account)
            val exportedItemsByRowId = requireMapList(t1Masters["t1_item"], "t1_masters.t1_item").associateBy { it["row_id"].toString() }
            if (expectedItemsByRowId.isEmpty() || expectedItemsByRowId.keys != exportedItemsByRowId.keys) {
                errs.add(VerificationDefect("CHK-09", "ERR_T1_MASTER_TAMPERED", "t1_item rows diverge from T3 sys.item"))
            }
            for ((rid, exp) in expectedItemsByRowId) {
                val got = exportedItemsByRowId[rid] ?: continue
                if (got["item_id"] != exp["item_id"] ||
                    got["sku_code"] != exp["sku_code"] ||
                    got["unit_of_measure"] != exp["unit_of_measure"] ||
                    toLong(got["unit_scale"]) != toLong(exp["unit_scale"]) ||
                    got["attributes_json"] != exp["attributes_json"] ||
                    toLong(got["valid_from_seq"]) != toLong(exp["valid_from_seq"]) ||
                    optLong(got["valid_to_seq"]) != optLong(exp["valid_to_seq"])
                ) {
                    errs.add(VerificationDefect("CHK-09", "ERR_T1_MASTER_TAMPERED", "t1_item row $rid (${exp["item_id"]}) diverges from T3 sys.item", rid))
                }
            }

            // 5. t1_org_seats (ALL rows reconciled 1:1 by row_id, EVERY column)
            val allExportedSeats = requireMapList(t1Masters["t1_org_seats"], "t1_masters.t1_org_seats")
            val exportedSeatsByRowId = allExportedSeats.associateBy { it["row_id"].toString() }
            if (expectedSeatsByRowId.isEmpty() || expectedSeatsByRowId.keys != exportedSeatsByRowId.keys) {
                errs.add(VerificationDefect("CHK-09", "ERR_T1_MASTER_TAMPERED", "t1_org_seats rows diverge from T3 sys.org_seat"))
            }
            for ((rid, exp) in expectedSeatsByRowId) {
                val got = exportedSeatsByRowId[rid] ?: continue
                if (got["seat_id"] != exp["seat_id"] ||
                    got["seat_code"] != exp["seat_code"] ||
                    got["seat_kind"] != exp["seat_kind"] ||
                    got["compartment_ids"] != exp["compartment_ids"] ||
                    got["role_tags"] != exp["role_tags"] ||
                    got["status"] != exp["status"] ||
                    toLong(got["valid_from_seq"]) != toLong(exp["valid_from_seq"]) ||
                    optLong(got["valid_to_seq"]) != optLong(exp["valid_to_seq"])
                ) {
                    errs.add(VerificationDefect("CHK-09", "ERR_T1_MASTER_TAMPERED", "t1_org_seat row $rid (${exp["seat_id"]}) diverges from T3 sys.org_seat", rid))
                }
            }

            // 6. t1_seat_holdings & statutory_approver_crosswalk.json (ALL rows & ALL 9 crosswalk fields reconciled 1:1)
            val exportedHoldings = requireMapList(t1Masters["t1_seat_holdings"], "t1_masters.t1_seat_holdings")
            val exportedHoldingsByRowId = exportedHoldings.associateBy { it["row_id"].toString() }
            if (expectedHoldingsByRowId.isEmpty() || expectedHoldingsByRowId.keys != exportedHoldingsByRowId.keys) {
                errs.add(VerificationDefect("CHK-09", "ERR_APPROVER_CROSSWALK_MISMATCH", "t1_seat_holdings rows diverge from T3 sys.org_seat_holding events"))
            }
            for ((rid, exp) in expectedHoldingsByRowId) {
                val got = exportedHoldingsByRowId[rid] ?: continue
                if (got["holding_id"] != exp["holding_id"] ||
                    got["seat_id"] != exp["seat_id"] ||
                    got["person_token_id"] != exp["person_token_id"] ||
                    got["principal_key_id"] != exp["principal_key_id"] ||
                    got["holding_type"] != exp["holding_type"] ||
                    got["effective_from_utc"] != exp["effective_from_utc"] ||
                    got["valid_to_utc"] != exp["valid_to_utc"] ||
                    toLong(got["valid_from_seq"]) != toLong(exp["valid_from_seq"]) ||
                    optLong(got["valid_to_seq"]) != optLong(exp["valid_to_seq"])
                ) {
                    errs.add(VerificationDefect("CHK-09", "ERR_APPROVER_CROSSWALK_MISMATCH", "Seat holding row $rid (${exp["holding_id"]}) diverges from T3 sys.org_seat_holding", rid))
                }
            }
            val seatsByIdPreferred = allExportedSeats
                .sortedWith(compareBy<Map<String, Any?>> { optLong(it["valid_to_seq"]) != null }.thenByDescending { toLong(it["valid_from_seq"]) })
                .groupBy { it["seat_id"].toString() }
                .mapValues { it.value.first() }
            val exportedHoldingsById = exportedHoldings.associateBy { it["holding_id"].toString() }
            val crosswalkEntries = requireMapList(approverCrosswalk["entries"], "statutory_approver_crosswalk.entries")
            val crosswalkById = crosswalkEntries.associateBy { it["holding_id"].toString() }
            if (crosswalkById.keys != exportedHoldingsById.keys) {
                errs.add(VerificationDefect("CHK-09", "ERR_APPROVER_CROSSWALK_MISMATCH", "statutory_approver_crosswalk.json entries != t1_seat_holdings"))
            } else {
                for ((hid, h) in exportedHoldingsById) {
                    val cw = crosswalkById.getValue(hid)
                    val seat = seatsByIdPreferred[h["seat_id"].toString()]
                    val expSeatCode = seat?.get("seat_code") ?: h["seat_id"]
                    val expSeatStatus = seat?.get("status") ?: "ACTIVE"
                    if (cw["seat_id"] != h["seat_id"] ||
                        cw["seat_code"] != expSeatCode ||
                        cw["seat_status"] != expSeatStatus ||
                        cw["person_token_id"] != h["person_token_id"] ||
                        cw["principal_key_id"] != h["principal_key_id"] ||
                        cw["holding_type"] != h["holding_type"] ||
                        toLong(cw["valid_from_seq"]) != toLong(h["valid_from_seq"]) ||
                        optLong(cw["valid_to_seq"]) != optLong(h["valid_to_seq"])
                    ) {
                        errs.add(VerificationDefect("CHK-09", "ERR_APPROVER_CROSSWALK_MISMATCH", "Crosswalk $hid diverges from t1_seat_holdings / t1_org_seats", hid))
                    }
                }
            }

            // Human act seating & ACTIVE seat status check with temporal seq window enforcement (incl. SIGN:BATCH_ROOT) (QA-R2-m02)
            val childSeqsByBatchRoot = acts
                .filter { it["parent_batch_act_id"] != null }
                .groupBy { it["parent_batch_act_id"].toString() }
                .mapValues { (_, children) -> children.mapNotNull { optLong(it["recorded_seq"]) } }

            for (a in acts) {
                val aid = a["act_id"].toString()
                val actor = requireMap(a["actor_ref_json"], "t3($aid).actor_ref_json")
                if (actor["actor_kind"] == "HUMAN") {
                    val sid = actor["seat_id"]?.toString().orEmpty()
                    val ptok = actor["person_token_id"]?.toString().orEmpty()
                    val pkey = (a["principal_key_id"] ?: actor["principal_key_id"])?.toString().orEmpty()
                    val actRecSeq = optLong(a["recorded_seq"])
                    val effectiveSeqs: List<Long?> = when {
                        actRecSeq != null -> listOf(actRecSeq)
                        a["act_kind"] == "SIGN:BATCH_ROOT" -> childSeqsByBatchRoot[aid]?.takeIf { it.isNotEmpty() } ?: listOf(null)
                        else -> listOf(null)
                    }
                    for (effSeq in effectiveSeqs) {
                        val seated = exportedHoldings.any { h ->
                            val fromSeq = toLong(h["valid_from_seq"])
                            val toSeq = optLong(h["valid_to_seq"])
                            h["seat_id"] == sid &&
                                h["person_token_id"] == ptok &&
                                h["principal_key_id"] == pkey &&
                                if (effSeq == null) toSeq == null else (effSeq >= fromSeq && (toSeq == null || effSeq < toSeq))
                        }
                        if (!seated) {
                            errs.add(VerificationDefect("CHK-09", "ERR_UNSEATED_HUMAN_ACT", "Human act $aid actor ($sid,$ptok,$pkey) not actively seated at seq=$effSeq", aid))
                        }
                        val seatActive = allExportedSeats.any { s ->
                            val fromSeq = toLong(s["valid_from_seq"])
                            val toSeq = optLong(s["valid_to_seq"])
                            s["seat_id"] == sid &&
                                s["status"] == "ACTIVE" &&
                                if (effSeq == null) toSeq == null else (effSeq >= fromSeq && (toSeq == null || effSeq < toSeq))
                        }
                        if (!seatActive) {
                            errs.add(VerificationDefect("CHK-09", "ERR_SEAT_ABOLISHED_OR_INACTIVE", "Human act $aid seat '$sid' is not ACTIVE at seq=$effSeq", aid))
                        }
                    }
                }
            }

            // 7. K-GAAS 240 Post-Close Adjustment Governance
            for (ev in events) {
                val evId = ev["event_id"].toString()
                val rt = ev["record_type"].toString()
                val per = ev["attributed_period"].toString()
                if (rt == "gl.post_close_adjustment" || (per.contains("-ADJ") && !rt.startsWith("sys."))) {
                    if (ev["intervention_tag"] != "CLOSED_PERIOD_CORRECTION") {
                        errs.add(VerificationDefect("CHK-09", "ERR_POST_CLOSE_GOVERNANCE_VIOLATION", "Post-close event $evId missing intervention_tag=CLOSED_PERIOD_CORRECTION", evId))
                    }
                    if (ev["target_ref"] == null) {
                        errs.add(VerificationDefect("CHK-09", "ERR_POST_CLOSE_GOVERNANCE_VIOLATION", "Post-close event $evId missing target_ref", evId))
                    }
                    val act = actsById[ev["authority_act_id"].toString()]
                    if (act == null || !act["act_kind"].toString().startsWith("SIGN:")) {
                        errs.add(VerificationDefect("CHK-09", "ERR_POST_CLOSE_GOVERNANCE_VIOLATION", "Post-close event $evId lacks human SIGN:* authority act", evId))
                    }
                }
            }

            // 8. 상법 §398 Related-Party Board-Resolution Verification
            val relatedParties = allExportedCounterparties
                .filter {
                    val attr = optMap(it["attributes_json"], "t1_counterparty(${it["party_id"]}).attributes_json")
                    val rpFlag = attr?.get("is_related_party")
                    rpFlag != null && requireBool(rpFlag, "t1_counterparty(${it["party_id"]}).is_related_party")
                }
                .map { it["party_id"].toString() }
                .toSet()

            val boardEventsByRecordId = events
                .filter { it["record_type"] == "lg.board_resolution_s398" && it["status"] != "REVERSED" }
                .associateBy { it["record_id"].toString() }
            val linksByEvent = links.groupBy { it["event_id"].toString() }
            val legsByEvent = legs.groupBy { it["event_id"].toString() }

            for ((evId, evLegs) in legsByEvent) {
                val ev = eventsById[evId] ?: continue
                if (ev["record_type"] == "gl.opening_balance_rp06a") continue
                val txRpParties = evLegs.mapNotNull { it["party_id"]?.toString() }.filter { it in relatedParties }.toSet()
                if (txRpParties.isEmpty()) continue
                val s398Links = (linksByEvent[evId] ?: emptyList()).filter { it["link_kind"] == "BOARD_RESOLUTION_S398" }
                for (rpId in txRpParties) {
                    val matchedBoard = s398Links.any { lnk ->
                        val boardEv = boardEventsByRecordId[lnk["to_record_id"].toString()] ?: return@any false
                        val bpl = requireMap(boardEv["payload_json"], "board_resolution(${boardEv["event_id"]}).payload_json")
                        val bAct = actsById[boardEv["authority_act_id"].toString()] ?: return@any false
                        bpl["party_id"] == rpId && bAct["act_kind"].toString().startsWith("SIGN:")
                    }
                    if (!matchedBoard) {
                        errs.add(VerificationDefect("CHK-09", "ERR_S398_BOARD_RESOLUTION_MISSING", "Related-party tx $evId ($rpId) lacks valid lg.board_resolution_s398 board link", evId))
                    }
                }
            }
        }

        val passedCount = checkResults.count { it.passed }
        val verdict = if (defects.isEmpty() && passedCount == checkResults.size) "PASS" else "FAIL"
        return Sw01VerificationReport(
            verdict = verdict,
            bundleDir = bundleRoot.toString(),
            entityId = entityId,
            manifestSha256 = manifestSha,
            checksPassed = passedCount,
            checksTotal = checkResults.size,
            checks = checkResults,
            defects = defects,
        )
    }

    private fun hasSymlinkSegment(root: Path, target: Path): Boolean {
        val rel = root.relativize(target)
        var cur = root
        for (i in 0 until rel.nameCount) {
            cur = cur.resolve(rel.getName(i))
            if (Files.isSymbolicLink(cur)) return true
        }
        return false
    }

    private fun checkExactJsonNodeKeys(
        node: JsonNode,
        expected: Set<String>,
        label: String,
        errs: MutableList<VerificationDefect>,
    ) {
        val actual = linkedSetOf<String>()
        val it = node.fieldNames()
        while (it.hasNext()) actual.add(it.next())
        if (actual != expected) {
            val extra = actual - expected
            val missing = expected - actual
            errs.add(
                VerificationDefect(
                    "CHK-01",
                    "ERR_SCHEMA_UNEXPECTED_OR_MISSING_KEY",
                    "Closed-schema violation in $label (extra=$extra missing=$missing)",
                    label,
                ),
            )
        }
    }

    private fun checkExactKeys(
        obj: Map<String, Any?>,
        expected: Set<String>,
        label: String,
        errs: MutableList<VerificationDefect>,
        checkId: String = "CHK-01",
    ) {
        if (obj.keys != expected) {
            val extra = obj.keys - expected
            val missing = expected - obj.keys
            errs.add(
                VerificationDefect(
                    checkId,
                    "ERR_SCHEMA_UNEXPECTED_OR_MISSING_KEY",
                    "Closed-schema violation in $label (extra=$extra missing=$missing)",
                    label,
                ),
            )
        }
    }

    private fun checkEntityId(
        actual: Any?,
        expectedEntityId: String,
        label: String,
        errs: MutableList<VerificationDefect>,
    ) {
        if (actual !is String || actual != expectedEntityId) {
            errs.add(
                VerificationDefect(
                    "CHK-01",
                    "ERR_ENTITY_ID_MISMATCH",
                    "entity_id='$actual' != manifest '$expectedEntityId' in $label",
                    label,
                ),
            )
        }
    }

    private fun checkUniqueKey(
        rows: List<Map<String, Any?>>,
        tableName: String,
        keyLabel: String,
        errs: MutableList<VerificationDefect>,
        extractor: (Map<String, Any?>) -> String?,
    ) {
        val seen = linkedSetOf<String>()
        for (row in rows) {
            val k = extractor(row)
            if (k.isNullOrBlank()) {
                errs.add(VerificationDefect("CHK-01", "ERR_MISSING_PRIMARY_KEY", "Missing $keyLabel in $tableName", tableName))
            } else if (!seen.add(k)) {
                errs.add(VerificationDefect("CHK-01", "ERR_DUPLICATE_PRIMARY_KEY", "Duplicate $keyLabel='$k' in $tableName", "$tableName:$k"))
            }
        }
    }

    private fun readJsonObjectStrict(path: Path, name: String): Map<String, Any?> {
        val raw = Files.readString(path, StandardCharsets.UTF_8)
        val node = Sw01CanonicalHash.parseJsonStrictNoFloats(raw, name)
        if (!node.isObject) {
            throw CpaVerifierError("ERR_MALFORMED_JSON", "Expected JSON object in $name")
        }
        @Suppress("UNCHECKED_CAST")
        return Sw01CanonicalHash.jsonNodeToPlainValue(node) as Map<String, Any?>
    }

    private fun readJsonlStrict(path: Path, name: String): List<Map<String, Any?>> {
        val lines = Files.readAllLines(path, StandardCharsets.UTF_8)
        val out = mutableListOf<Map<String, Any?>>()
        lines.forEachIndexed { idx, line ->
            val trimmed = line.trim()
            if (trimmed.isEmpty()) return@forEachIndexed
            val node = Sw01CanonicalHash.parseJsonStrictNoFloats(trimmed, "$name:${idx + 1}")
            if (!node.isObject) {
                throw CpaVerifierError("ERR_MALFORMED_JSON", "Expected JSON object at $name:${idx + 1}")
            }
            @Suppress("UNCHECKED_CAST")
            out.add(Sw01CanonicalHash.jsonNodeToPlainValue(node) as Map<String, Any?>)
        }
        return out
    }

    private fun parseDeletionProof(proofMap: Map<String, Any?>): DeletionProofV1? {
        if (proofMap.keys != KEYS_SMT_PROOF) return null
        val sv = proofMap["schema_version"] as? String ?: return null
        val tok = proofMap["token_id"] as? String ?: return null
        val root = proofMap["smt_root_sha256"] as? String ?: return null
        val rawSibs = proofMap["non_default_siblings"] as? List<*> ?: return null
        val sibs = mutableListOf<Pair<Int, String>>()
        val seenLevels = linkedSetOf<Int>()
        for (item in rawSibs) {
            val pair = item as? List<*> ?: return null
            if (pair.size != 2) return null
            val lvlLong = pair[0] as? Long ?: return null
            if (lvlLong < 0L || lvlLong > 255L) return null
            val lvl = lvlLong.toInt()
            if (!seenLevels.add(lvl)) return null
            val hex = pair[1] as? String ?: return null
            if (hex.length != 64 || !hex.all { it in '0'..'9' || it in 'a'..'f' }) return null
            sibs.add(lvl to hex)
        }
        return DeletionProofV1(sv, tok, root, sibs)
    }

    @Suppress("UNCHECKED_CAST")
    private fun requireMap(v: Any?, label: String): Map<String, Any?> {
        if (v !is Map<*, *>) {
            throw CpaVerifierError("ERR_EXPECTED_OBJECT", "Expected JSON object for '$label', got ${v?.javaClass?.simpleName ?: "null"}")
        }
        return v as Map<String, Any?>
    }

    private fun optMap(v: Any?, label: String): Map<String, Any?>? = if (v == null) null else requireMap(v, label)

    @Suppress("UNCHECKED_CAST")
    private fun requireMapList(v: Any?, label: String): List<Map<String, Any?>> {
        if (v !is List<*>) {
            throw CpaVerifierError("ERR_EXPECTED_ARRAY", "Expected JSON array of objects for '$label', got ${v?.javaClass?.simpleName ?: "null"}")
        }
        for (i in v.indices) {
            if (v[i] !is Map<*, *>) {
                throw CpaVerifierError("ERR_EXPECTED_OBJECT", "Expected JSON object at $label[$i], got ${v[i]?.javaClass?.simpleName ?: "null"}")
            }
        }
        return v as List<Map<String, Any?>>
    }

    private fun requireStringList(v: Any?, label: String): List<String> {
        if (v !is List<*>) {
            throw CpaVerifierError("ERR_EXPECTED_STRING_ARRAY", "Expected JSON string array for '$label', got ${v?.javaClass?.simpleName ?: "null"}")
        }
        val out = ArrayList<String>(v.size)
        for (i in v.indices) {
            val elem = v[i]
            if (elem !is String) {
                throw CpaVerifierError("ERR_EXPECTED_STRING", "Expected JSON string at $label[$i], got ${elem?.javaClass?.simpleName ?: "null"}")
            }
            out.add(elem)
        }
        return out
    }

    private fun requireBool(v: Any?, label: String): Boolean {
        if (v !is Boolean) {
            throw CpaVerifierError("ERR_EXPECTED_BOOLEAN", "Expected JSON boolean for '$label', got ${v?.javaClass?.simpleName ?: "null"}")
        }
        return v
    }

    private fun toLong(v: Any?): Long = Sw01CanonicalHash.requireLong(v, "int64")

    private fun optLong(v: Any?): Long? = if (v == null) null else Sw01CanonicalHash.requireLong(v, "opt_int64")

    private fun toInt(v: Any?): Int {
        val l = Sw01CanonicalHash.requireLong(v, "int32")
        if (l < Int.MIN_VALUE || l > Int.MAX_VALUE) {
            throw CpaVerifierError("ERR_INT32_OVERFLOW", "Integer overflows int32: $l")
        }
        return l.toInt()
    }

    private fun toShort(v: Any?, label: String): Short {
        val l = Sw01CanonicalHash.requireLong(v, label)
        if (l < Short.MIN_VALUE || l > Short.MAX_VALUE) {
            throw CpaVerifierError("ERR_INT16_OVERFLOW", "Integer overflows int16 for '$label': $l")
        }
        return l.toInt().toShort()
    }

    private fun optShort(v: Any?, label: String): Short? = if (v == null) null else toShort(v, label)
}
