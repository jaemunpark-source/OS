package kr.ai.os.cpa

import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.sql.Connection
import java.sql.ResultSet
import java.time.Instant
import java.time.LocalDate

data class Sw01ExportSummary(
    val entityId: String,
    val fiscalYear: Int,
    val outputDir: Path,
    val manifestSha256: String,
    val fileCount: Int,
    val statutoryCounts: Map<String, Int>,
)

/**
 * Deterministic SW01 offline audit & custody exit-bundle exporter.
 * Runs exclusively under `l0_auditor_readonly` against `audit_ro.*` zero-PII security_barrier views.
 */
object Sw01BundleExporter {
    @JvmOverloads
    fun exportBundle(
        auditorConn: Connection,
        entityId: EntityId,
        fiscalYear: Int,
        outputDir: Path,
        expectedRole: String = CpaAuditSchemaBootstrap.CANONICAL_AUDITOR_ROLE,
    ): Sw01ExportSummary = CpaAuditSchemaBootstrap.withAuditorEntityContext(auditorConn, entityId, expectedRole = expectedRole) {
        exportBundleScoped(auditorConn, entityId, fiscalYear, outputDir)
    }

    fun exportBundle(
        auditorConn: Connection,
        auditorCfg: CpaAuditorPgConfig,
        entityId: EntityId,
        fiscalYear: Int,
        outputDir: Path,
    ): Sw01ExportSummary = exportBundle(auditorConn, entityId, fiscalYear, outputDir, expectedRole = auditorCfg.auditorRole)

    private fun exportBundleScoped(
        auditorConn: Connection,
        entityId: EntityId,
        fiscalYear: Int,
        outputDir: Path,
    ): Sw01ExportSummary {
        Files.createDirectories(outputDir)
        Files.createDirectories(outputDir.resolve("pii_governance"))
        Files.createDirectories(outputDir.resolve("raw_voucher_blobs"))

        val eid = entityId.value
        val events = exportEvents(auditorConn, eid)
        val legs = exportLedgerLegs(auditorConn, eid)
        val lots = exportLotGenealogy(auditorConn, eid)
        val allocs = exportSettlementAllocs(auditorConn, eid)
        val links = exportRecordLinks(auditorConn, eid)
        val eobjs = exportEvidenceObjects(auditorConn, eid)
        val acts = exportT3SealedActs(auditorConn, eid)
        val distinctSigAlgs = acts.map { it["sig_alg"]?.toString().orEmpty() }.toSet()
        if (acts.isNotEmpty() && distinctSigAlgs != setOf(CpaVerifierModule.HARDENED_SIG_ALG)) {
            throw CpaVerifierError(
                "ERR_UNHARDENED_T3_SIG_ALG",
                "SW01_HARDENED_V2 export requires '${CpaVerifierModule.HARDENED_SIG_ALG}' T3 seals; found $distinctSigAlgs",
            )
        }
        val chainHeads = exportT3ChainHeads(auditorConn, eid)
        val t1Masters = exportT1MastersAndPeriods(auditorConn, eid, chainHeads)
        val rp06a = buildRp06aOpeningBridge(eid, fiscalYear, events, legs)
        val l2Rules = buildLayer2Snapshot(auditorConn, eid, fiscalYear, events)
        val approverCrosswalk = buildApproverCrosswalk(eid, t1Masters)
        val wrappedKeys = exportWrappedFieldKeys(auditorConn, eid)
        val delCerts = exportDeletionCertificates(auditorConn, eid)
        val legalHolds = exportLegalHolds(auditorConn, eid)
        val readLeaves = exportReadAccessMerkleLeaves(auditorConn, eid)

        val blobManifestRows = eobjs.map { eo ->
            linkedMapOf(
                "evidence_id" to eo["evidence_id"],
                "entity_id" to eo["entity_id"],
                "recorded_seq" to eo["recorded_seq"],
                "compartment_id" to eo["compartment_id"],
                "linked_event_id" to eo["linked_event_id"],
                "source_channel" to eo["source_channel"],
                "origin_taint" to eo["origin_taint"],
                "plaintext_sha256" to eo["plaintext_sha256"],
                "ciphertext_sha256" to eo["ciphertext_sha256"],
                "storage_uri" to eo["storage_uri"],
                "object_handle_ref" to eo["object_handle_ref"],
                "paper_original_retained" to eo["paper_original_retained"],
                "retention_class" to eo["retention_class"],
                "encryption_key_token_id" to eo["encryption_key_token_id"],
                "authority_act_id" to eo["authority_act_id"],
                "document_link_uri" to eo["document_link_uri"],
                "retention_until_on" to eo["retention_until_on"],
            )
        }

        val bundleFiles = linkedMapOf<String, ByteArray>(
            "b1_events.jsonl" to toJsonlBytes(events),
            "b1_ledger_legs.jsonl" to toJsonlBytes(legs),
            "b1_lot_genealogy.jsonl" to toJsonlBytes(lots),
            "b1_settlement_allocs.jsonl" to toJsonlBytes(allocs),
            "b1_record_links.jsonl" to toJsonlBytes(links),
            "b1_evidence_objects.jsonl" to toJsonlBytes(eobjs),
            "t3_sealed_acts.jsonl" to toJsonlBytes(acts),
            "t1_masters_and_periods.json" to toJsonBytes(t1Masters),
            "rp06a_opening_balance_bridge.json" to toJsonBytes(rp06a),
            "layer2_custom_rules_snapshot.json" to toJsonBytes(
                mapOf(
                    "schema_version" to "Layer2CustomRulesSnapshotV1",
                    "entity_id" to eid,
                    "fiscal_year" to fiscalYear,
                    "rules" to l2Rules,
                ),
            ),
            "statutory_approver_crosswalk.json" to toJsonBytes(approverCrosswalk),
            "pii_governance/wrapped_field_keys.json" to toJsonBytes(
                mapOf(
                    "schema_version" to "WrappedFieldKeysV1",
                    "entity_id" to eid,
                    "keys" to wrappedKeys,
                ),
            ),
            "pii_governance/deletion_certificates.json" to toJsonBytes(
                mapOf(
                    "schema_version" to "DeletionCertificatesV1",
                    "entity_id" to eid,
                    "certificates" to delCerts,
                ),
            ),
            "pii_governance/legal_holds.json" to toJsonBytes(
                mapOf(
                    "schema_version" to "LegalHoldsV1",
                    "entity_id" to eid,
                    "holds" to legalHolds,
                ),
            ),
            "pii_governance/read_access_merkle_leaves.jsonl" to toJsonlBytes(readLeaves),
            "raw_voucher_blobs/blob_archive_manifest.jsonl" to toJsonlBytes(blobManifestRows),
        )

        val fileDescriptors = linkedMapOf<String, Map<String, Any>>()
        for ((relPath, bytes) in bundleFiles.toSortedMap()) {
            val target = outputDir.resolve(relPath)
            Files.createDirectories(target.parent)
            Files.write(target, bytes)
            fileDescriptors[relPath] = mapOf(
                "sha256" to CanonicalJson.sha256Tagged(bytes),
                "bytes" to bytes.size.toLong(),
            )
        }

        val statutoryCurrencyLegs = legs.filter { it["book_id"] == "STATUTORY" && it["resource_class"] == "CURRENCY" }
        val physicalLegs = legs.filter { it["book_id"] == "PHYSICAL" && it["resource_class"] == "INVENTORY_LOT" }
        var totalDebitBig = BigInteger.ZERO
        var totalCreditBig = BigInteger.ZERO
        for (leg in statutoryCurrencyLegs) {
            val amt = leg["functional_amount"] as Long
            if (amt > 0L) {
                totalDebitBig = totalDebitBig.add(BigInteger.valueOf(amt))
            } else if (amt < 0L) {
                totalCreditBig = totalCreditBig.add(BigInteger.valueOf(amt).negate())
            }
        }
        val totalDebitMinor = totalDebitBig.longValueExact()
        val totalCreditMinor = totalCreditBig.longValueExact()

        val counts = linkedMapOf(
            "events" to events.size,
            "ledger_legs" to legs.size,
            "statutory_currency_legs" to statutoryCurrencyLegs.size,
            "physical_inventory_legs" to physicalLegs.size,
            "lot_genealogy" to lots.size,
            "settlement_allocs" to allocs.size,
            "record_links" to links.size,
            "evidence_objects" to eobjs.size,
            "t3_sealed_acts" to acts.size,
            "blob_archive_manifest" to blobManifestRows.size,
            "wrapped_field_keys" to wrappedKeys.size,
            "deletion_certificates" to delCerts.size,
            "legal_holds" to legalHolds.size,
            "read_access_merkle_leaves" to readLeaves.size,
            "layer2_rules" to l2Rules.size,
        )

        val netDriftMinor = totalDebitBig.subtract(totalCreditBig).longValueExact()
        val manifest = linkedMapOf<String, Any>(
            "export_schema_version" to CpaVerifierModule.SW01_EXPORT_SCHEMA_VERSION,
            "sig_alg" to CpaVerifierModule.HARDENED_SIG_ALG,
            "entity_id" to eid,
            "fiscal_year" to fiscalYear,
            "statutory_counts" to counts,
            "statutory_totals" to mapOf(
                "statutory_debit_total_minor" to totalDebitMinor,
                "statutory_credit_total_minor" to totalCreditMinor,
                "net_drift_minor" to netDriftMinor,
            ),
            "files" to fileDescriptors,
        )
        val manifestBytes = toJsonBytes(manifest)
        Files.write(outputDir.resolve("exit_manifest_v1.json"), manifestBytes)
        return Sw01ExportSummary(
            entityId = eid,
            fiscalYear = fiscalYear,
            outputDir = outputDir,
            manifestSha256 = CanonicalJson.sha256Tagged(manifestBytes),
            fileCount = bundleFiles.size + 1,
            statutoryCounts = counts,
        )
    }

    private fun exportEvents(conn: Connection, entityId: String): List<Map<String, Any?>> {
        val out = mutableListOf<Map<String, Any?>>()
        val sql = """
            SELECT event_id, core_schema_version, entity_id, chain_id, recorded_seq, recorded_at,
                   occurred_on, governing_contract_signed_on, attributed_period, book_id, pack_id,
                   pack_semver, payload_schema_version, record_type, record_id, version_no, status,
                   authority_mode, compartment_id, derived_wall_set, security_fence_tags,
                   parent_event_id, causal_root_event_id, causal_hop_depth, target_ref,
                   violation_flags, declined_options_json::text AS declined_options_json,
                   outcome_watch_json::text AS outcome_watch_json, intervention_tag,
                   context_provenance_json::text AS context_provenance_json,
                   evidence_anchors_json::text AS evidence_anchors_json,
                   payload_json::text AS payload_json,
                   text_envelopes_json::text AS text_envelopes_json,
                   content_sha256, zk_leaf_sha256_hex,
                   actor_ref::text AS actor_ref, taint_envelope::text AS taint_envelope,
                   evidence_refs, prior_authority_act_ids, matched_mandate_ids,
                   extracted_facts_json::text AS extracted_facts_json, authority_act_id
            FROM audit_ro.v_statutory_events
            WHERE entity_id = ?
            ORDER BY recorded_seq ASC, event_id ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val recAt = rs.getTimestamp("recorded_at").toInstant()
                    out.add(
                        linkedMapOf(
                            "event_id" to rs.getObject("event_id").toString(),
                            "core_schema_version" to rs.getInt("core_schema_version"),
                            "entity_id" to rs.getString("entity_id"),
                            "chain_id" to rs.getString("chain_id"),
                            "recorded_seq" to rs.getLong("recorded_seq"),
                            "recorded_at" to recAt.toString(),
                            "recorded_at_epoch_us" to Sw01CanonicalHash.toEpochMicros(recAt),
                            "occurred_on" to rs.getObject("occurred_on", LocalDate::class.java).toString(),
                            "governing_contract_signed_on" to rs.getObject("governing_contract_signed_on", LocalDate::class.java)?.toString(),
                            "attributed_period" to rs.getString("attributed_period"),
                            "book_id" to rs.getString("book_id"),
                            "pack_id" to rs.getString("pack_id"),
                            "pack_semver" to rs.getString("pack_semver"),
                            "payload_schema_version" to rs.getInt("payload_schema_version"),
                            "record_type" to rs.getString("record_type"),
                            "record_id" to rs.getObject("record_id").toString(),
                            "version_no" to rs.getInt("version_no"),
                            "status" to rs.getString("status"),
                            "authority_mode" to rs.getString("authority_mode"),
                            "compartment_id" to rs.getString("compartment_id"),
                            "derived_wall_set" to stringArray(rs, "derived_wall_set"),
                            "security_fence_tags" to stringArray(rs, "security_fence_tags"),
                            "parent_event_id" to rs.getObject("parent_event_id")?.toString(),
                            "causal_root_event_id" to rs.getObject("causal_root_event_id")?.toString(),
                            "causal_hop_depth" to rs.getInt("causal_hop_depth"),
                            "target_ref" to rs.getObject("target_ref")?.toString(),
                            "violation_flags" to stringArray(rs, "violation_flags"),
                            "declined_options_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("declined_options_json"), "event.declined_options_json"),
                            "outcome_watch_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("outcome_watch_json"), "event.outcome_watch_json"),
                            "intervention_tag" to rs.getString("intervention_tag"),
                            "context_provenance_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("context_provenance_json"), "event.context_provenance_json"),
                            "evidence_anchors_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("evidence_anchors_json"), "event.evidence_anchors_json"),
                            "payload_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("payload_json"), "event.payload_json"),
                            "text_envelopes_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("text_envelopes_json"), "event.text_envelopes_json"),
                            "content_sha256" to rs.getString("content_sha256"),
                            "zk_leaf_sha256_hex" to rs.getString("zk_leaf_sha256_hex"),
                            "actor_ref" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("actor_ref"), "event.actor_ref"),
                            "taint_envelope" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("taint_envelope"), "event.taint_envelope"),
                            "evidence_refs" to uuidArray(rs, "evidence_refs"),
                            "prior_authority_act_ids" to uuidArray(rs, "prior_authority_act_ids"),
                            "matched_mandate_ids" to stringArray(rs, "matched_mandate_ids"),
                            "extracted_facts_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("extracted_facts_json"), "event.extracted_facts_json"),
                            "authority_act_id" to rs.getObject("authority_act_id").toString(),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun exportLedgerLegs(conn: Connection, entityId: String): List<Map<String, Any?>> {
        val out = mutableListOf<Map<String, Any?>>()
        val sql = """
            SELECT leg_id, core_schema_version, entity_id, recorded_seq, occurred_on, attributed_period,
                   book_id, event_id, compartment_id, resource_class, item_id, lot_id,
                   account_or_bin_id, stock_status, unit_code, unit_scale, functional_currency,
                   txn_amount, functional_amount, party_id, order_or_project_id, org_unit_id,
                   cost_center_id, cross_entity_corr_id, counterparty_entity_id, allow_negative_bin,
                   is_external_custody, is_cash_leg, anchor_ref_idx, zk_leaf_sha256_hex, authority_act_id
            FROM audit_ro.v_statutory_ledger_legs
            WHERE entity_id = ?
            ORDER BY recorded_seq ASC, event_id ASC, leg_id ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out.add(
                        linkedMapOf(
                            "leg_id" to rs.getObject("leg_id").toString(),
                            "core_schema_version" to rs.getInt("core_schema_version"),
                            "entity_id" to rs.getString("entity_id"),
                            "recorded_seq" to rs.getLong("recorded_seq"),
                            "occurred_on" to rs.getObject("occurred_on", LocalDate::class.java).toString(),
                            "attributed_period" to rs.getString("attributed_period"),
                            "book_id" to rs.getString("book_id"),
                            "event_id" to rs.getObject("event_id").toString(),
                            "compartment_id" to rs.getString("compartment_id"),
                            "resource_class" to rs.getString("resource_class"),
                            "item_id" to rs.getString("item_id"),
                            "lot_id" to rs.getString("lot_id"),
                            "account_or_bin_id" to rs.getString("account_or_bin_id"),
                            "stock_status" to rs.getString("stock_status"),
                            "unit_code" to rs.getString("unit_code"),
                            "unit_scale" to rs.getInt("unit_scale"),
                            "functional_currency" to rs.getString("functional_currency"),
                            "txn_amount" to rs.getLong("txn_amount"),
                            "functional_amount" to rs.getLong("functional_amount"),
                            "party_id" to rs.getString("party_id"),
                            "order_or_project_id" to rs.getString("order_or_project_id"),
                            "org_unit_id" to rs.getString("org_unit_id"),
                            "cost_center_id" to rs.getString("cost_center_id"),
                            "cross_entity_corr_id" to rs.getObject("cross_entity_corr_id")?.toString(),
                            "counterparty_entity_id" to rs.getString("counterparty_entity_id"),
                            "allow_negative_bin" to rs.getBoolean("allow_negative_bin"),
                            "is_external_custody" to rs.getBoolean("is_external_custody"),
                            "is_cash_leg" to rs.getBoolean("is_cash_leg"),
                            "anchor_ref_idx" to (rs.getObject("anchor_ref_idx") as? Number)?.toInt(),
                            "zk_leaf_sha256_hex" to rs.getString("zk_leaf_sha256_hex"),
                            "authority_act_id" to rs.getObject("authority_act_id").toString(),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun exportLotGenealogy(conn: Connection, entityId: String): List<Map<String, Any?>> {
        val out = mutableListOf<Map<String, Any?>>()
        val sql = """
            SELECT edge_id, core_schema_version, entity_id, recorded_seq, occurred_on, attributed_period,
                   event_id, source_entity_id, source_event_id, consumed_item_id, consumed_lot_id,
                   consumed_unit_code, consumed_unit_scale, produced_item_id, produced_lot_id,
                   produced_unit_code, produced_unit_scale, consumed_qty, produced_qty,
                   qty_ratio::text AS qty_ratio, is_reversal, reversal_of_edge_id, anchor_ref_idx,
                   spec_or_recipe_event_id, import_declaration_ref, export_declaration_ref
            FROM audit_ro.v_statutory_lot_genealogy
            WHERE entity_id = ?
            ORDER BY recorded_seq ASC, edge_id ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out.add(
                        linkedMapOf(
                            "edge_id" to rs.getObject("edge_id").toString(),
                            "core_schema_version" to rs.getInt("core_schema_version"),
                            "entity_id" to rs.getString("entity_id"),
                            "recorded_seq" to rs.getLong("recorded_seq"),
                            "occurred_on" to rs.getObject("occurred_on", LocalDate::class.java).toString(),
                            "attributed_period" to rs.getString("attributed_period"),
                            "event_id" to rs.getObject("event_id").toString(),
                            "source_entity_id" to rs.getString("source_entity_id"),
                            "source_event_id" to rs.getObject("source_event_id")?.toString(),
                            "consumed_item_id" to rs.getString("consumed_item_id"),
                            "consumed_lot_id" to rs.getString("consumed_lot_id"),
                            "consumed_unit_code" to rs.getString("consumed_unit_code"),
                            "consumed_unit_scale" to rs.getInt("consumed_unit_scale"),
                            "produced_item_id" to rs.getString("produced_item_id"),
                            "produced_lot_id" to rs.getString("produced_lot_id"),
                            "produced_unit_code" to rs.getString("produced_unit_code"),
                            "produced_unit_scale" to rs.getInt("produced_unit_scale"),
                            "consumed_qty" to rs.getLong("consumed_qty"),
                            "produced_qty" to rs.getLong("produced_qty"),
                            "qty_ratio" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("qty_ratio"), "lot_genealogy.qty_ratio"),
                            "is_reversal" to rs.getBoolean("is_reversal"),
                            "reversal_of_edge_id" to rs.getObject("reversal_of_edge_id")?.toString(),
                            "anchor_ref_idx" to (rs.getObject("anchor_ref_idx") as? Number)?.toInt(),
                            "spec_or_recipe_event_id" to rs.getObject("spec_or_recipe_event_id")?.toString(),
                            "import_declaration_ref" to rs.getString("import_declaration_ref"),
                            "export_declaration_ref" to rs.getString("export_declaration_ref"),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun exportSettlementAllocs(conn: Connection, entityId: String): List<Map<String, Any?>> {
        val out = mutableListOf<Map<String, Any?>>()
        val sql = """
            SELECT alloc_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                   settling_leg_period, settling_leg_id, settled_leg_period, settled_leg_id,
                   unit_code, unit_scale, functional_currency, allocated_txn_amount,
                   allocated_functional_amount, realized_fx_gain_loss_minor,
                   is_cash_settlement, is_reversal, authority_act_id
            FROM audit_ro.v_statutory_settlement_alloc
            WHERE entity_id = ?
            ORDER BY recorded_seq ASC, alloc_id ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out.add(
                        linkedMapOf(
                            "alloc_id" to rs.getObject("alloc_id").toString(),
                            "entity_id" to rs.getString("entity_id"),
                            "recorded_seq" to rs.getLong("recorded_seq"),
                            "occurred_on" to rs.getObject("occurred_on", LocalDate::class.java).toString(),
                            "attributed_period" to rs.getString("attributed_period"),
                            "event_id" to rs.getObject("event_id").toString(),
                            "settling_leg_period" to rs.getString("settling_leg_period"),
                            "settling_leg_id" to rs.getObject("settling_leg_id").toString(),
                            "settled_leg_period" to rs.getString("settled_leg_period"),
                            "settled_leg_id" to rs.getObject("settled_leg_id").toString(),
                            "unit_code" to rs.getString("unit_code"),
                            "unit_scale" to rs.getInt("unit_scale"),
                            "functional_currency" to rs.getString("functional_currency"),
                            "allocated_txn_amount" to rs.getLong("allocated_txn_amount"),
                            "allocated_functional_amount" to rs.getLong("allocated_functional_amount"),
                            "realized_fx_gain_loss_minor" to rs.getLong("realized_fx_gain_loss_minor"),
                            "is_cash_settlement" to rs.getBoolean("is_cash_settlement"),
                            "is_reversal" to rs.getBoolean("is_reversal"),
                            "authority_act_id" to rs.getObject("authority_act_id").toString(),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun exportRecordLinks(conn: Connection, entityId: String): List<Map<String, Any?>> {
        val out = mutableListOf<Map<String, Any?>>()
        val sql = """
            SELECT link_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                   from_record_type, from_record_id, to_record_type, to_record_id, link_kind,
                   allocated_qty_minor, unit_code, unit_scale, is_reversal, reversal_of_link_id,
                   compartment_id, authority_act_id
            FROM audit_ro.v_statutory_record_links
            WHERE entity_id = ?
            ORDER BY recorded_seq ASC, link_id ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out.add(
                        linkedMapOf(
                            "link_id" to rs.getObject("link_id").toString(),
                            "entity_id" to rs.getString("entity_id"),
                            "recorded_seq" to rs.getLong("recorded_seq"),
                            "occurred_on" to rs.getObject("occurred_on", LocalDate::class.java).toString(),
                            "attributed_period" to rs.getString("attributed_period"),
                            "event_id" to rs.getObject("event_id").toString(),
                            "from_record_type" to rs.getString("from_record_type"),
                            "from_record_id" to rs.getObject("from_record_id").toString(),
                            "to_record_type" to rs.getString("to_record_type"),
                            "to_record_id" to rs.getObject("to_record_id").toString(),
                            "link_kind" to rs.getString("link_kind"),
                            "allocated_qty_minor" to (rs.getObject("allocated_qty_minor") as? Number)?.toLong(),
                            "unit_code" to rs.getString("unit_code"),
                            "unit_scale" to (rs.getObject("unit_scale") as? Number)?.toInt(),
                            "is_reversal" to rs.getBoolean("is_reversal"),
                            "reversal_of_link_id" to rs.getObject("reversal_of_link_id")?.toString(),
                            "compartment_id" to rs.getString("compartment_id"),
                            "authority_act_id" to rs.getObject("authority_act_id").toString(),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun exportEvidenceObjects(conn: Connection, entityId: String): List<Map<String, Any?>> {
        val out = mutableListOf<Map<String, Any?>>()
        val sql = """
            SELECT evidence_id, core_schema_version, entity_id, recorded_seq, compartment_id,
                   linked_event_id, source_channel, plaintext_sha256, ciphertext_sha256,
                   storage_uri, object_handle_ref, origin_taint, security_fence_tags,
                   paper_original_retained, retention_class, encryption_key_token_id,
                   redacted_derivative_of_evidence_id, bank_settled_at_utc,
                   attestation_json::text AS attestation_json, authority_act_id,
                   document_link_uri, retention_until_on
            FROM audit_ro.v_statutory_evidence_manifest
            WHERE entity_id = ?
            ORDER BY recorded_seq ASC, evidence_id ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out.add(
                        linkedMapOf(
                            "evidence_id" to rs.getObject("evidence_id").toString(),
                            "core_schema_version" to rs.getInt("core_schema_version"),
                            "entity_id" to rs.getString("entity_id"),
                            "recorded_seq" to rs.getLong("recorded_seq"),
                            "compartment_id" to rs.getString("compartment_id"),
                            "linked_event_id" to rs.getObject("linked_event_id")?.toString(),
                            "source_channel" to rs.getString("source_channel"),
                            "plaintext_sha256" to rs.getString("plaintext_sha256"),
                            "ciphertext_sha256" to rs.getString("ciphertext_sha256"),
                            "storage_uri" to rs.getString("storage_uri"),
                            "object_handle_ref" to rs.getString("object_handle_ref"),
                            "origin_taint" to rs.getString("origin_taint"),
                            "security_fence_tags" to stringArray(rs, "security_fence_tags"),
                            "paper_original_retained" to rs.getBoolean("paper_original_retained"),
                            "retention_class" to rs.getString("retention_class"),
                            "encryption_key_token_id" to rs.getString("encryption_key_token_id"),
                            "redacted_derivative_of_evidence_id" to rs.getObject("redacted_derivative_of_evidence_id")?.toString(),
                            "bank_settled_at_utc" to rs.getTimestamp("bank_settled_at_utc")?.toInstant()?.toString(),
                            "attestation_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("attestation_json"), "evidence.attestation_json"),
                            "authority_act_id" to rs.getObject("authority_act_id").toString(),
                            "document_link_uri" to rs.getString("document_link_uri"),
                            "retention_until_on" to rs.getObject("retention_until_on", LocalDate::class.java)?.toString(),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun exportT3SealedActs(conn: Connection, entityId: String): List<Map<String, Any?>> {
        val out = mutableListOf<Map<String, Any?>>()
        val sql = """
            SELECT act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256,
                   timeline_epoch, t3_seq, recorded_seq, act_kind, outcome, ui_lane_label,
                   committed_ids, staged_proposal_id, signature_scope, authority_basis,
                   signer_saw_text, signer_saw_sha256, high_risk_acks_json::text AS high_risk_acks_json,
                   parent_batch_act_id, act_metadata_json::text AS act_metadata_json,
                   actor_ref_json::text AS actor_ref_json, principal_key_id, model_origin,
                   model_snapshot_id, prompt_template_sha256, network_state, sig_alg, key_epoch,
                   act_payload_sha256, b1_row_hashes_json::text AS b1_row_hashes_json,
                   prev_entry_sha256, entry_sha256, recorded_at_utc, shipped_external
            FROM audit_ro.v_t3_sealed_acts
            WHERE entity_id = ?
            ORDER BY chain_id ASC, t3_seq ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val recAt = rs.getTimestamp("recorded_at_utc").toInstant()
                    out.add(
                        linkedMapOf(
                            "act_id" to rs.getObject("act_id").toString(),
                            "core_schema_version" to rs.getInt("core_schema_version"),
                            "entity_id" to rs.getString("entity_id"),
                            "chain_id" to rs.getString("chain_id"),
                            "bundle_id" to rs.getObject("bundle_id").toString(),
                            "bundle_sha256" to rs.getString("bundle_sha256"),
                            "timeline_epoch" to rs.getLong("timeline_epoch"),
                            "t3_seq" to rs.getLong("t3_seq"),
                            "recorded_seq" to (rs.getObject("recorded_seq") as? Number)?.toLong(),
                            "act_kind" to rs.getString("act_kind"),
                            "outcome" to rs.getString("outcome"),
                            "ui_lane_label" to rs.getString("ui_lane_label"),
                            "committed_ids" to stringArray(rs, "committed_ids"),
                            "staged_proposal_id" to rs.getObject("staged_proposal_id")?.toString(),
                            "signature_scope" to rs.getString("signature_scope"),
                            "authority_basis" to rs.getString("authority_basis"),
                            "signer_saw_text" to rs.getString("signer_saw_text"),
                            "signer_saw_sha256" to rs.getString("signer_saw_sha256"),
                            "high_risk_acks_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("high_risk_acks_json"), "t3.high_risk_acks_json"),
                            "parent_batch_act_id" to rs.getObject("parent_batch_act_id")?.toString(),
                            "act_metadata_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("act_metadata_json"), "t3.act_metadata_json"),
                            "actor_ref_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("actor_ref_json"), "t3.actor_ref_json"),
                            "principal_key_id" to rs.getString("principal_key_id"),
                            "model_origin" to rs.getString("model_origin"),
                            "model_snapshot_id" to rs.getString("model_snapshot_id"),
                            "prompt_template_sha256" to rs.getString("prompt_template_sha256"),
                            "network_state" to rs.getString("network_state"),
                            "sig_alg" to rs.getString("sig_alg"),
                            "key_epoch" to rs.getInt("key_epoch"),
                            "act_payload_sha256" to rs.getString("act_payload_sha256"),
                            "b1_row_hashes_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString("b1_row_hashes_json"), "t3.b1_row_hashes_json"),
                            "prev_entry_sha256" to rs.getString("prev_entry_sha256"),
                            "entry_sha256" to rs.getString("entry_sha256"),
                            "recorded_at_utc" to recAt.toString(),
                            "recorded_at_epoch_us" to Sw01CanonicalHash.toEpochMicros(recAt),
                            "shipped_external" to rs.getBoolean("shipped_external"),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun exportT3ChainHeads(conn: Connection, entityId: String): List<Map<String, Any?>> {
        val out = mutableListOf<Map<String, Any?>>()
        val sql = """
            SELECT entity_id, chain_id, timeline_epoch, policy_epoch, last_recorded_seq,
                   last_t3_seq, last_recorded_at, last_entry_sha256, key_state_smt_root_sha256, fork_halted
            FROM audit_ro.v_t3_entity_chain_head
            WHERE entity_id = ?
            ORDER BY chain_id ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out.add(
                        linkedMapOf(
                            "entity_id" to rs.getString("entity_id"),
                            "chain_id" to rs.getString("chain_id"),
                            "timeline_epoch" to rs.getLong("timeline_epoch"),
                            "policy_epoch" to rs.getLong("policy_epoch"),
                            "last_recorded_seq" to rs.getLong("last_recorded_seq"),
                            "last_t3_seq" to rs.getLong("last_t3_seq"),
                            "last_recorded_at" to rs.getTimestamp("last_recorded_at").toInstant().toString(),
                            "last_entry_sha256" to rs.getString("last_entry_sha256"),
                            "key_state_smt_root_sha256" to rs.getString("key_state_smt_root_sha256"),
                            "fork_halted" to rs.getBoolean("fork_halted"),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun exportT1MastersAndPeriods(
        conn: Connection,
        entityId: String,
        chainHeads: List<Map<String, Any?>>,
    ): Map<String, Any?> {
        val legalEntities = queryRows(
            conn,
            "SELECT row_id, entity_id, jurisdiction_code, functional_currency, functional_minor_unit_scale, external_reg_ids_json::text, iana_timezone, fiscal_year_end_mmdd, required_packs, attributes_json::text, valid_from_seq, valid_to_seq FROM audit_ro.v_t1_legal_entity WHERE entity_id = ? ORDER BY valid_from_seq ASC, row_id ASC",
            entityId,
        ) { rs ->
            linkedMapOf(
                "row_id" to rs.getObject(1).toString(),
                "entity_id" to rs.getString(2),
                "jurisdiction_code" to rs.getString(3),
                "functional_currency" to rs.getString(4),
                "functional_minor_unit_scale" to rs.getInt(5),
                "external_reg_ids_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString(6)),
                "iana_timezone" to rs.getString(7),
                "fiscal_year_end_mmdd" to rs.getString(8),
                "required_packs" to stringArrayIdx(rs, 9),
                "attributes_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString(10)),
                "valid_from_seq" to rs.getLong(11),
                "valid_to_seq" to (rs.getObject(12) as? Number)?.toLong(),
            )
        }
        val counterparties = queryRows(
            conn,
            "SELECT row_id, party_id, entity_id, external_reg_ids_json::text, canonical_name, alias_names, party_roles, bank_master_ref, attributes_json::text, valid_from_seq, valid_to_seq FROM audit_ro.v_t1_counterparty WHERE entity_id = ? ORDER BY party_id ASC, valid_from_seq ASC, row_id ASC",
            entityId,
        ) { rs ->
            linkedMapOf(
                "row_id" to rs.getObject(1).toString(),
                "party_id" to rs.getString(2),
                "entity_id" to rs.getString(3),
                "external_reg_ids_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString(4)),
                "canonical_name" to rs.getString(5),
                "alias_names" to stringArrayIdx(rs, 6),
                "party_roles" to stringArrayIdx(rs, 7),
                "bank_master_ref" to rs.getString(8),
                "attributes_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString(9)),
                "valid_from_seq" to rs.getLong(10),
                "valid_to_seq" to (rs.getObject(11) as? Number)?.toLong(),
            )
        }
        val items = queryRows(
            conn,
            "SELECT row_id, item_id, entity_id, sku_code, unit_of_measure, unit_scale, attributes_json::text, valid_from_seq, valid_to_seq FROM audit_ro.v_t1_item WHERE entity_id = ? ORDER BY item_id ASC, valid_from_seq ASC, row_id ASC",
            entityId,
        ) { rs ->
            linkedMapOf(
                "row_id" to rs.getObject(1).toString(),
                "item_id" to rs.getString(2),
                "entity_id" to rs.getString(3),
                "sku_code" to rs.getString(4),
                "unit_of_measure" to rs.getString(5),
                "unit_scale" to rs.getInt(6),
                "attributes_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString(7)),
                "valid_from_seq" to rs.getLong(8),
                "valid_to_seq" to (rs.getObject(9) as? Number)?.toLong(),
            )
        }
        val periods = queryRows(
            conn,
            "SELECT row_id, entity_id, book_id, period_id, start_on, end_on, state, closed_at_seq, valid_from_seq, valid_to_seq FROM audit_ro.v_periods WHERE entity_id = ? ORDER BY book_id ASC, period_id ASC, valid_from_seq ASC, row_id ASC",
            entityId,
        ) { rs ->
            linkedMapOf(
                "row_id" to rs.getObject(1).toString(),
                "entity_id" to rs.getString(2),
                "book_id" to rs.getString(3),
                "period_id" to rs.getString(4),
                "start_on" to rs.getObject(5, LocalDate::class.java).toString(),
                "end_on" to rs.getObject(6, LocalDate::class.java).toString(),
                "state" to rs.getString(7),
                "closed_at_seq" to (rs.getObject(8) as? Number)?.toLong(),
                "valid_from_seq" to rs.getLong(9),
                "valid_to_seq" to (rs.getObject(10) as? Number)?.toLong(),
            )
        }
        val seats = queryRows(
            conn,
            "SELECT row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, role_tags, status, valid_from_seq, valid_to_seq FROM audit_ro.v_t1_org_seats WHERE entity_id = ? ORDER BY seat_id ASC, valid_from_seq ASC, row_id ASC",
            entityId,
        ) { rs ->
            linkedMapOf(
                "row_id" to rs.getObject(1).toString(),
                "seat_id" to rs.getString(2),
                "entity_id" to rs.getString(3),
                "seat_code" to rs.getString(4),
                "seat_kind" to rs.getString(5),
                "compartment_ids" to stringArrayIdx(rs, 6),
                "role_tags" to stringArrayIdx(rs, 7),
                "status" to rs.getString(8),
                "valid_from_seq" to rs.getLong(9),
                "valid_to_seq" to (rs.getObject(10) as? Number)?.toLong(),
            )
        }
        val holdings = queryRows(
            conn,
            "SELECT row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_to_utc, valid_from_seq, valid_to_seq FROM audit_ro.v_t1_seat_holdings WHERE entity_id = ? ORDER BY seat_id ASC, valid_from_seq ASC, row_id ASC",
            entityId,
        ) { rs ->
            linkedMapOf(
                "row_id" to rs.getObject(1).toString(),
                "holding_id" to rs.getString(2),
                "entity_id" to rs.getString(3),
                "seat_id" to rs.getString(4),
                "person_token_id" to rs.getString(5),
                "principal_key_id" to rs.getString(6),
                "holding_type" to rs.getString(7),
                "effective_from_utc" to rs.getTimestamp(8).toInstant().toString(),
                "valid_to_utc" to rs.getTimestamp(9)?.toInstant()?.toString(),
                "valid_from_seq" to rs.getLong(10),
                "valid_to_seq" to (rs.getObject(11) as? Number)?.toLong(),
            )
        }
        val packPins = queryRows(
            conn,
            "SELECT row_id, entity_id, pack_id, pack_semver, manifest_sha256, ir_ast_json::text, status, valid_from_seq, valid_to_seq FROM audit_ro.v_t1_entity_pack_pins WHERE entity_id = ? ORDER BY pack_id ASC, pack_semver ASC, valid_from_seq ASC, row_id ASC",
            entityId,
        ) { rs ->
            linkedMapOf(
                "row_id" to rs.getObject(1).toString(),
                "entity_id" to rs.getString(2),
                "pack_id" to rs.getString(3),
                "pack_semver" to rs.getString(4),
                "manifest_sha256" to rs.getString(5),
                "ir_ast_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString(6)),
                "status" to rs.getString(7),
                "valid_from_seq" to rs.getLong(8),
                "valid_to_seq" to (rs.getObject(9) as? Number)?.toLong(),
            )
        }
        return linkedMapOf(
            "entity_id" to entityId,
            "t3_entity_chain_head" to chainHeads,
            "t1_legal_entity" to legalEntities,
            "t1_counterparty" to counterparties,
            "t1_item" to items,
            "periods" to periods,
            "t1_org_seats" to seats,
            "t1_seat_holdings" to holdings,
            "t1_entity_pack_pins" to packPins,
        )
    }

    private fun buildRp06aOpeningBridge(
        entityId: String,
        fiscalYear: Int,
        events: List<Map<String, Any?>>,
        legs: List<Map<String, Any?>>,
    ): Map<String, Any?> {
        val finObEv = events.firstOrNull { it["record_type"] == "gl.opening_balance_rp06a" }
        val physObEv = events.firstOrNull { it["record_type"] == "inv.opening_balance_rp06a" }
        val currencyOpening = sortedMapOf<String, Long>()
        if (finObEv != null) {
            val evId = finObEv["event_id"]
            for (l in legs) {
                if (l["event_id"] == evId && l["book_id"] == "STATUTORY" && l["resource_class"] == "CURRENCY") {
                    val acct = l["account_or_bin_id"].toString()
                    currencyOpening[acct] = Math.addExact(currencyOpening[acct] ?: 0L, l["functional_amount"] as Long)
                }
            }
        }
        val physicalOpening = sortedMapOf<String, Long>()
        if (physObEv != null) {
            val evId = physObEv["event_id"]
            for (l in legs) {
                if (l["event_id"] == evId && l["book_id"] == "PHYSICAL" && l["resource_class"] == "INVENTORY_LOT") {
                    val bin = l["account_or_bin_id"].toString()
                    val amt = l["txn_amount"] as Long
                    if (bin.startsWith("WH_") && amt > 0L) {
                        val key = "${l["item_id"]}|${l["unit_code"]}|${l["unit_scale"]}"
                        physicalOpening[key] = Math.addExact(physicalOpening[key] ?: 0L, amt)
                    }
                }
            }
        }
        return linkedMapOf(
            "schema_version" to "Rp06aOpeningBalanceBridgeV1",
            "entity_id" to entityId,
            "fiscal_year" to fiscalYear,
            "opening_event_id" to finObEv?.get("event_id"),
            "physical_opening_event_id" to physObEv?.get("event_id"),
            "currency_opening_balances" to currencyOpening,
            "physical_opening_units" to physicalOpening,
        )
    }

    private fun buildLayer2Snapshot(
        conn: Connection,
        entityId: String,
        fiscalYear: Int,
        events: List<Map<String, Any?>>,
    ): List<Map<String, Any?>> {
        val fyPrefix = "$fiscalYear-"
        val invocCount = linkedMapOf<String, Int>()
        val outputSum = linkedMapOf<String, Long>()
        for (ev in events) {
            if (!ev["attributed_period"].toString().startsWith(fyPrefix)) continue
            @Suppress("UNCHECKED_CAST")
            val prov = ev["context_provenance_json"] as? Map<String, Any?> ?: continue
            val calcId = prov["calc_id"]?.toString() ?: continue
            invocCount[calcId] = (invocCount[calcId] ?: 0) + 1
            val outMinor = Sw01CanonicalHash.requireLong(prov["output_minor"], "context_provenance_json.output_minor")
            outputSum[calcId] = Math.addExact(outputSum[calcId] ?: 0L, outMinor)
        }
        val out = mutableListOf<Map<String, Any?>>()
        val sql = """
            SELECT row_id, pack_id, pack_semver, manifest_sha256, ir_ast_json::text, status, valid_from_seq, valid_to_seq
            FROM audit_ro.v_t1_entity_pack_pins
            WHERE entity_id = ? AND pack_id LIKE ?
            ORDER BY pack_id ASC, pack_semver ASC, valid_from_seq ASC
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, "cust.$entityId.%")
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val packId = rs.getString("pack_id")
                    val semver = rs.getString("pack_semver")
                    @Suppress("UNCHECKED_CAST")
                    val ir = Sw01CanonicalHash.canonicalizeJsonText(rs.getString(5), "pack_pin.ir_ast_json") as? Map<String, Any?> ?: emptyMap()
                    val calcId = ir["calc_id"]?.toString() ?: "$packId.v$semver"
                    val src = ir["formula_source"]?.toString() ?: ""
                    out.add(
                        linkedMapOf(
                            "row_id" to rs.getObject("row_id").toString(),
                            "calc_id" to calcId,
                            "pack_id" to packId,
                            "pack_semver" to semver,
                            "pin_status" to rs.getString("status"),
                            "manifest_sha256" to rs.getString("manifest_sha256"),
                            "effective_from_on" to ir["effective_from_on"],
                            "effective_to_on" to ir["effective_to_on"],
                            "formula_spec" to ir["formula_spec"],
                            "formula_source" to src,
                            "formula_sha256" to CanonicalJson.sha256Tagged(CanonicalJson.normalizeNfc(src)),
                            "calc_source_plain_ko" to ir["calc_source_plain_ko"],
                            "cfo_5d_approval_act_id" to ir["cfo_5d_approval_act_id"],
                            "valid_from_seq" to rs.getLong("valid_from_seq"),
                            "valid_to_seq" to (rs.getObject("valid_to_seq") as? Number)?.toLong(),
                            "fy_invocation_count" to (invocCount[calcId] ?: 0),
                            "fy_total_output_minor" to (outputSum[calcId] ?: 0L),
                            "replay_12m_drift_krw" to ((ir["replay_12m_drift_krw"] as? Number)?.toLong() ?: 0L),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun buildApproverCrosswalk(entityId: String, t1Masters: Map<String, Any?>): Map<String, Any?> {
        @Suppress("UNCHECKED_CAST")
        val allSeats = t1Masters["t1_org_seats"] as List<Map<String, Any?>>
        val seats = allSeats
            .sortedWith(compareBy<Map<String, Any?>> { it["valid_to_seq"] != null }.thenByDescending { (it["valid_from_seq"] as Number).toLong() })
            .groupBy { it["seat_id"].toString() }
            .mapValues { it.value.first() }
        @Suppress("UNCHECKED_CAST")
        val holdings = t1Masters["t1_seat_holdings"] as List<Map<String, Any?>>
        val entries = holdings.map { h ->
            val sid = h["seat_id"].toString()
            val seat = seats[sid]
            linkedMapOf(
                "holding_id" to h["holding_id"],
                "seat_id" to sid,
                "seat_code" to (seat?.get("seat_code") ?: sid),
                "seat_status" to (seat?.get("status") ?: "ACTIVE"),
                "person_token_id" to h["person_token_id"],
                "principal_key_id" to h["principal_key_id"],
                "holding_type" to h["holding_type"],
                "valid_from_seq" to h["valid_from_seq"],
                "valid_to_seq" to h["valid_to_seq"],
            )
        }
        return linkedMapOf(
            "schema_version" to "StatutoryApproverCrosswalkV1",
            "entity_id" to entityId,
            "entries" to entries,
        )
    }

    private fun exportWrappedFieldKeys(conn: Connection, entityId: String): List<Map<String, Any?>> = queryRows(
        conn,
        """
        SELECT key_token_id, entity_id, key_kind, target_id, slot_name, kek_id, wrap_alg,
               backup_wrap_epoch_id, wrapped_dek_digest_sha256, vault_state, created_at_utc
        FROM audit_ro.v_active_field_key_manifest
        WHERE entity_id = ?
        ORDER BY key_token_id ASC
        """.trimIndent(),
        entityId,
    ) { rs ->
        linkedMapOf(
            "key_token_id" to rs.getString("key_token_id"),
            "entity_id" to rs.getString("entity_id"),
            "key_kind" to rs.getString("key_kind"),
            "target_id" to rs.getObject("target_id")?.toString(),
            "slot_name" to rs.getString("slot_name"),
            "kek_id" to rs.getString("kek_id"),
            "wrap_alg" to rs.getString("wrap_alg"),
            "backup_wrap_epoch_id" to rs.getString("backup_wrap_epoch_id"),
            "wrapped_dek_digest_sha256" to rs.getString("wrapped_dek_digest_sha256"),
            "vault_state" to rs.getString("vault_state"),
            "created_at_utc" to rs.getTimestamp("created_at_utc").toInstant().toString(),
        )
    }

    private fun exportDeletionCertificates(conn: Connection, entityId: String): List<Map<String, Any?>> = queryRows(
        conn,
        """
        SELECT cert_id, entity_id, target_kind, token_id, deleted_at_utc, legal_basis,
               deleted_by_actor, smt_proof_json::text, authority_act_id
        FROM audit_ro.v_deletion_certificates
        WHERE entity_id = ?
        ORDER BY deleted_at_utc ASC, cert_id ASC
        """.trimIndent(),
        entityId,
    ) { rs ->
        linkedMapOf(
            "cert_id" to rs.getObject("cert_id").toString(),
            "entity_id" to rs.getString("entity_id"),
            "target_kind" to rs.getString("target_kind"),
            "token_id" to rs.getString("token_id"),
            "deleted_at_utc" to rs.getTimestamp("deleted_at_utc").toInstant().toString(),
            "legal_basis" to rs.getString("legal_basis"),
            "deleted_by_actor" to rs.getString("deleted_by_actor"),
            "smt_proof_json" to Sw01CanonicalHash.canonicalizeJsonText(rs.getString(8), "deletion_certificate.smt_proof_json"),
            "authority_act_id" to rs.getObject("authority_act_id")?.toString(),
        )
    }

    private fun exportLegalHolds(conn: Connection, entityId: String): List<Map<String, Any?>> = queryRows(
        conn,
        """
        SELECT hold_id, entity_id, target_kind, target_id, reason_code, active, created_at_utc
        FROM audit_ro.v_legal_holds
        WHERE entity_id = ?
        ORDER BY created_at_utc ASC, hold_id ASC
        """.trimIndent(),
        entityId,
    ) { rs ->
        linkedMapOf(
            "hold_id" to rs.getObject("hold_id").toString(),
            "entity_id" to rs.getString("entity_id"),
            "target_kind" to rs.getString("target_kind"),
            "target_id" to rs.getString("target_id"),
            "reason_code" to rs.getString("reason_code"),
            "active" to rs.getBoolean("active"),
            "created_at_utc" to rs.getTimestamp("created_at_utc").toInstant().toString(),
        )
    }

    private fun exportReadAccessMerkleLeaves(conn: Connection, entityId: String): List<Map<String, Any?>> = queryRows(
        conn,
        """
        SELECT log_id, entity_id, sealed_hour_bucket, accessed_at_utc, entry_sha256
        FROM audit_ro.v_read_access_merkle_leaves
        WHERE entity_id = ?
        ORDER BY sealed_hour_bucket ASC, accessed_at_utc ASC, log_id ASC
        """.trimIndent(),
        entityId,
    ) { rs ->
        val ts: Instant = rs.getTimestamp("accessed_at_utc").toInstant()
        linkedMapOf(
            "log_id" to rs.getObject("log_id").toString(),
            "entity_id" to rs.getString("entity_id"),
            "sealed_hour_bucket" to rs.getString("sealed_hour_bucket"),
            "accessed_at_utc" to ts.toString(),
            "accessed_at_epoch_us" to Sw01CanonicalHash.toEpochMicros(ts),
            "entry_sha256" to rs.getString("entry_sha256"),
        )
    }

    private fun queryRows(
        conn: Connection,
        sql: String,
        entityId: String,
        mapper: (ResultSet) -> Map<String, Any?>,
    ): List<Map<String, Any?>> {
        val out = mutableListOf<Map<String, Any?>>()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) out.add(mapper(rs))
            }
        }
        return out
    }

    private fun stringArray(rs: ResultSet, col: String): List<String> {
        val arr = rs.getArray(col) ?: return emptyList()
        @Suppress("UNCHECKED_CAST")
        return (arr.array as Array<String>).toList()
    }

    private fun stringArrayIdx(rs: ResultSet, idx: Int): List<String> {
        val arr = rs.getArray(idx) ?: return emptyList()
        @Suppress("UNCHECKED_CAST")
        return (arr.array as Array<String>).toList()
    }

    private fun uuidArray(rs: ResultSet, col: String): List<String> {
        val arr = rs.getArray(col) ?: return emptyList()
        @Suppress("UNCHECKED_CAST")
        return (arr.array as Array<Any>).map { it.toString() }
    }

    private fun toJsonBytes(obj: Any?): ByteArray =
        "${CanonicalJson.serialize(obj)}\n".toByteArray(StandardCharsets.UTF_8)

    private fun toJsonlBytes(rows: List<Map<String, Any?>>): ByteArray {
        if (rows.isEmpty()) return ByteArray(0)
        val sb = StringBuilder()
        for (r in rows) {
            sb.append(CanonicalJson.serialize(r)).append('\n')
        }
        return sb.toString().toByteArray(StandardCharsets.UTF_8)
    }
}
