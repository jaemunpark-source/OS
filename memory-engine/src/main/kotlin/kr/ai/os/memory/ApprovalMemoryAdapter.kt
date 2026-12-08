package kr.ai.os.memory

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.Card5tDisputeCommand
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.MemoryDeskPort
import kr.ai.os.core.ModuleTxExecutor
import kr.ai.os.core.PgConfig
import kr.ai.os.core.PrecedentCardSnapshot
import kr.ai.os.core.PrecedentCommitCommand
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.UUID

/**
 * ServiceLoader SPI implementation of [MemoryDeskPort] owned exclusively by `:memory-engine`.
 * Routes all writes to `core_memory.*` and `brain.*` strictly through [ModuleTxExecutor]
 * with schema-boundary validation (`"core_memory"`, `"brain"`).
 */
class ApprovalMemoryAdapter : MemoryDeskPort {
    companion object {
        private val DIFF_FIELD_TO_WORKFLOW_TYPE: Map<String, String> = mapOf(
            "freight_carrier_id" to "FREIGHT_ROUTING",
            "routing_seat_id" to "TEAM_PREF_ROUTING",
            "memo_template_code" to "TEAM_PREF_MEMO",
            "ops_tag_code" to "OPS_DISPATCH_PREF",
        )
    }

    override fun commitOneTapPrecedent(exec: ModuleTxExecutor, cmd: PrecedentCommitCommand): String {
        val wfType = DIFF_FIELD_TO_WORKFLOW_TYPE[cmd.structuredDiffField]
            ?: throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Unsupported structured diff field '${cmd.structuredDiffField}' for core_memory.b3b_playbook_card",
            )
        val ruleCode = "B07_ONETAP_${cmd.structuredDiffField.uppercase()}"
        val titleKo = CanonicalJson.normalizeNfc(cmd.proseRuleText).take(80)
        val predicateJson = CanonicalJson.serialize(
            linkedMapOf(
                "workflow_category" to cmd.workflowCategory,
                "module_id" to cmd.moduleId,
                "structured_diff_field" to cmd.structuredDiffField,
                "structured_diff_value" to cmd.structuredDiffValue,
            ),
        )
        exec.executeModuleOwnedWrite(
            allowedSchema = "core_memory",
            sql = """
                INSERT INTO core_memory.b3b_playbook_card (
                    row_id, card_id, entity_id, rule_code, title_ko,
                    tier, lifecycle_state, ratification_channel, precedent_domain,
                    compartment_ids, workflow_types, conflict_domain_tags, scope_filter_json,
                    contract_bound, valid_from_kst, valid_to_kst, taint_verified_clean,
                    structured_predicate, prose_rule_ko, write_gate_lane,
                    created_by_seat_id, source_approval_act_id, source_event_id, valid_from_seq
                ) VALUES (
                    ?,?,?,?,?,
                    'TIER_B_RATIFIED_PRECEDENT','ACTIVE_RATIFIED','APPROVAL_CARD_ONETAP','TEAM_OPERATING_PREFERENCE',
                    ?,?,ARRAY[]::TEXT[],?::jsonb,
                    'NONE',?,?,TRUE,
                    ?::jsonb,?,?,
                    ?,?,?,?
                )
            """.trimIndent(),
            binder = { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, cmd.cardId)
                ps.setString(3, cmd.entityId.value)
                ps.setString(4, ruleCode)
                ps.setString(5, titleKo)
                ps.setArray(6, exec.createArrayOf("text", arrayOf(cmd.compartmentId)))
                ps.setArray(7, exec.createArrayOf("text", arrayOf(wfType)))
                ps.setString(8, CanonicalJson.serialize(cmd.scopeFilter))
                ps.setObject(9, cmd.validFromKst)
                ps.setObject(10, cmd.validToKst)
                ps.setString(11, predicateJson)
                ps.setString(12, CanonicalJson.normalizeNfc(cmd.proseRuleText))
                ps.setString(13, cmd.writeGateLane)
                ps.setString(14, cmd.createdBySeatId)
                ps.setObject(15, cmd.sourceApprovalActId)
                if (cmd.sourceEventId != null) ps.setObject(16, cmd.sourceEventId) else ps.setNull(16, java.sql.Types.OTHER)
                ps.setLong(17, cmd.recordedSeq)
            },
        )
        return cmd.cardId
    }

    override fun loadActivePrecedentForUpdate(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        cardId: String,
    ): PrecedentCardSnapshot? = exec.queryReadOnly(
        sql = """
            SELECT row_id, card_id, entity_id, lifecycle_state, ratification_channel,
                   compartment_ids, scope_filter_json::text, valid_from_kst, valid_to_kst,
                   structured_predicate::text, prose_rule_ko, created_by_seat_id,
                   source_approval_act_id, source_event_id, revoked_by_act_id
            FROM core_memory.b3b_playbook_card
            WHERE entity_id = ? AND card_id = ? AND valid_to_seq IS NULL
            FOR UPDATE
        """.trimIndent(),
        binder = { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, cardId)
        },
        mapper = { rs ->
            if (!rs.next()) null else mapSnapshotRow(rs)
        },
    )

    override fun revertOneTapPrecedent(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        cardId: String,
        revokeSeq: Long,
        revokeActId: UUID,
    ): Boolean {
        val current = exec.queryReadOnly(
            sql = """
                SELECT row_id, rule_code, title_ko, tier, lifecycle_state, ratification_channel,
                       precedent_domain, compartment_ids, workflow_types, conflict_domain_tags,
                       scope_filter_json::text, contract_bound, valid_from_kst, valid_to_kst,
                       regime_tag, review_by_date, retires_terms, taint_verified_clean,
                       structured_predicate::text, prose_rule_ko, write_gate_lane,
                       created_by_seat_id, source_approval_act_id, source_event_id
                FROM core_memory.b3b_playbook_card
                WHERE entity_id = ? AND card_id = ? AND valid_to_seq IS NULL
                FOR UPDATE
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, cardId)
            },
            mapper = { rs ->
                if (!rs.next()) {
                    null
                } else {
                    @Suppress("UNCHECKED_CAST")
                    val comps = (rs.getArray("compartment_ids").array as Array<String>)
                    @Suppress("UNCHECKED_CAST")
                    val wfTypes = (rs.getArray("workflow_types").array as Array<String>)
                    @Suppress("UNCHECKED_CAST")
                    val conflictTags = (rs.getArray("conflict_domain_tags").array as Array<String>)
                    @Suppress("UNCHECKED_CAST")
                    val retires = (rs.getArray("retires_terms").array as Array<String>)
                    mapOf(
                        "row_id" to (rs.getObject("row_id") as UUID),
                        "rule_code" to rs.getString("rule_code"),
                        "title_ko" to rs.getString("title_ko"),
                        "tier" to rs.getString("tier"),
                        "lifecycle_state" to rs.getString("lifecycle_state"),
                        "ratification_channel" to rs.getString("ratification_channel"),
                        "precedent_domain" to rs.getString("precedent_domain"),
                        "compartment_ids" to comps,
                        "workflow_types" to wfTypes,
                        "conflict_domain_tags" to conflictTags,
                        "scope_filter_json" to rs.getString("scope_filter_json"),
                        "contract_bound" to rs.getString("contract_bound"),
                        "valid_from_kst" to rs.getObject("valid_from_kst", LocalDate::class.java),
                        "valid_to_kst" to rs.getObject("valid_to_kst", LocalDate::class.java),
                        "regime_tag" to rs.getString("regime_tag"),
                        "review_by_date" to rs.getObject("review_by_date", LocalDate::class.java),
                        "retires_terms" to retires,
                        "taint_verified_clean" to rs.getBoolean("taint_verified_clean"),
                        "structured_predicate" to rs.getString("structured_predicate"),
                        "prose_rule_ko" to rs.getString("prose_rule_ko"),
                        "write_gate_lane" to rs.getString("write_gate_lane"),
                        "created_by_seat_id" to rs.getString("created_by_seat_id"),
                        "source_approval_act_id" to (rs.getObject("source_approval_act_id") as? UUID),
                        "source_event_id" to (rs.getObject("source_event_id") as? UUID),
                    )
                }
            },
        ) ?: return false

        if (current["lifecycle_state"] == "REVOKED") return false

        exec.executeModuleOwnedWrite(
            allowedSchema = "core_memory",
            sql = "UPDATE core_memory.b3b_playbook_card SET valid_to_seq = ? WHERE entity_id = ? AND row_id = ? AND valid_to_seq IS NULL",
            binder = { ps ->
                ps.setLong(1, revokeSeq)
                ps.setString(2, entityId.value)
                ps.setObject(3, current["row_id"] as UUID)
            },
        )

        @Suppress("UNCHECKED_CAST")
        val comps = current["compartment_ids"] as Array<String>
        @Suppress("UNCHECKED_CAST")
        val wfTypes = current["workflow_types"] as Array<String>
        @Suppress("UNCHECKED_CAST")
        val conflictTags = current["conflict_domain_tags"] as Array<String>
        @Suppress("UNCHECKED_CAST")
        val retires = current["retires_terms"] as Array<String>

        exec.executeModuleOwnedWrite(
            allowedSchema = "core_memory",
            sql = """
                INSERT INTO core_memory.b3b_playbook_card (
                    row_id, card_id, entity_id, rule_code, title_ko,
                    tier, lifecycle_state, ratification_channel, precedent_domain,
                    compartment_ids, workflow_types, conflict_domain_tags, scope_filter_json,
                    contract_bound, valid_from_kst, valid_to_kst, regime_tag, review_by_date,
                    retires_terms, taint_verified_clean, structured_predicate, prose_rule_ko,
                    write_gate_lane, created_by_seat_id, source_approval_act_id, source_event_id,
                    revoked_by_act_id, valid_from_seq
                ) VALUES (
                    ?,?,?,?,?,
                    ?,'REVOKED',?,?,
                    ?,?,?,?::jsonb,
                    ?,?,?,?,?,
                    ?,?,?::jsonb,?,
                    ?,?,?,?,
                    ?,?
                )
            """.trimIndent(),
            binder = { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, cardId)
                ps.setString(3, entityId.value)
                ps.setString(4, current["rule_code"] as String)
                ps.setString(5, current["title_ko"] as String)
                ps.setString(6, current["tier"] as String)
                ps.setString(7, current["ratification_channel"] as String)
                ps.setString(8, current["precedent_domain"] as String)
                ps.setArray(9, exec.createArrayOf("text", comps))
                ps.setArray(10, exec.createArrayOf("text", wfTypes))
                ps.setArray(11, exec.createArrayOf("text", conflictTags))
                ps.setString(12, current["scope_filter_json"] as String)
                ps.setString(13, current["contract_bound"] as String)
                ps.setObject(14, current["valid_from_kst"] as LocalDate)
                val validTo = current["valid_to_kst"] as? LocalDate
                if (validTo != null) ps.setObject(15, validTo) else ps.setNull(15, java.sql.Types.DATE)
                val regime = current["regime_tag"] as? String
                if (regime != null) ps.setString(16, regime) else ps.setNull(16, java.sql.Types.VARCHAR)
                val revBy = current["review_by_date"] as? LocalDate
                if (revBy != null) ps.setObject(17, revBy) else ps.setNull(17, java.sql.Types.DATE)
                ps.setArray(18, exec.createArrayOf("text", retires))
                ps.setBoolean(19, current["taint_verified_clean"] as Boolean)
                val pred = current["structured_predicate"] as? String
                if (pred != null) ps.setString(20, pred) else ps.setNull(20, java.sql.Types.VARCHAR)
                ps.setString(21, current["prose_rule_ko"] as String)
                ps.setString(22, current["write_gate_lane"] as String)
                ps.setString(23, current["created_by_seat_id"] as? String)
                val srcAct = current["source_approval_act_id"] as? UUID
                if (srcAct != null) ps.setObject(24, srcAct) else ps.setNull(24, java.sql.Types.OTHER)
                val srcEv = current["source_event_id"] as? UUID
                if (srcEv != null) ps.setObject(25, srcEv) else ps.setNull(25, java.sql.Types.OTHER)
                ps.setObject(26, revokeActId)
                ps.setLong(27, revokeSeq)
            },
        )
        return true
    }

    override fun queryWeeklyPrecedentDigest(
        pool: HikariDataSource,
        entityId: EntityId,
        sinceUtc: Instant,
    ): List<PrecedentCardSnapshot> {
        pool.connection.use { conn ->
            conn.autoCommit = true
            return conn.prepareStatement(
                """
                SELECT c.row_id, c.card_id, c.entity_id, c.lifecycle_state, c.ratification_channel,
                       c.compartment_ids, c.scope_filter_json::text, c.valid_from_kst, c.valid_to_kst,
                       c.structured_predicate::text, c.prose_rule_ko, c.created_by_seat_id,
                       c.source_approval_act_id, c.source_event_id, c.revoked_by_act_id
                FROM core_memory.b3b_playbook_card c
                LEFT JOIN t3.sealed_act sa ON sa.act_id = c.source_approval_act_id
                WHERE c.entity_id = ?
                  AND c.ratification_channel = 'APPROVAL_CARD_ONETAP'
                  AND c.valid_to_seq IS NULL
                  AND COALESCE(sa.recorded_at_utc, (c.valid_from_kst::timestamp AT TIME ZONE 'Asia/Seoul')) >= ?
                ORDER BY COALESCE(sa.recorded_at_utc, (c.valid_from_kst::timestamp AT TIME ZONE 'Asia/Seoul')) DESC,
                         c.valid_from_seq DESC
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setTimestamp(2, Timestamp.from(sinceUtc))
                ps.executeQuery().use { rs ->
                    val out = mutableListOf<PrecedentCardSnapshot>()
                    while (rs.next()) {
                        out.add(mapSnapshotRow(rs))
                    }
                    out
                }
            }
        }
    }

    override fun recordCard5tDispute(exec: ModuleTxExecutor, cmd: Card5tDisputeCommand): UUID {
        exec.executeModuleOwnedWrite(
            allowedSchema = "core_memory",
            sql = """
                INSERT INTO core_memory.card_5t_dispute (
                    dispute_id, entity_id, compartment_id, contract_id, party_id, source_event_id,
                    claim_channel, origin_taint, signed_amount_minor, claimed_amount_minor, won_gap_minor,
                    unit_code, unit_scale, claim_summary_ko, disposition, rationale_code,
                    is_spot_override, signed_amendment_act_id, authority_act_id, recorded_at_utc
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,'KRW',0,?,?,?,FALSE,?,?,?)
            """.trimIndent(),
            binder = { ps ->
                ps.setObject(1, cmd.disputeId)
                ps.setString(2, cmd.entityId.value)
                ps.setString(3, cmd.compartmentId)
                ps.setString(4, cmd.contractId)
                ps.setString(5, cmd.partyId)
                if (cmd.sourceEventId != null) ps.setObject(6, cmd.sourceEventId) else ps.setNull(6, java.sql.Types.OTHER)
                ps.setString(7, cmd.claimChannel)
                ps.setString(8, cmd.originTaint.name)
                ps.setLong(9, cmd.signedAmountMinor)
                ps.setLong(10, cmd.claimedAmountMinor)
                ps.setLong(11, cmd.wonGapMinor)
                ps.setString(12, CanonicalJson.normalizeNfc(cmd.claimSummaryText))
                ps.setString(13, cmd.disposition)
                ps.setString(14, cmd.rationaleCode)
                if (cmd.signedAmendmentActId != null) ps.setObject(15, cmd.signedAmendmentActId) else ps.setNull(15, java.sql.Types.OTHER)
                ps.setObject(16, cmd.authorityActId)
                ps.setTimestamp(17, Timestamp.from(cmd.recordedAtUtc))
            },
        )
        return cmd.disputeId
    }

    override fun findActivePrecedentsBySources(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        eventIds: List<UUID>,
        actIds: List<UUID>,
    ): List<String> {
        if (eventIds.isEmpty() && actIds.isEmpty()) return emptyList()
        val hasTable = exec.queryReadOnly(
            sql = "SELECT to_regclass('core_memory.b3b_playbook_card') IS NOT NULL",
            mapper = { rs -> rs.next() && rs.getBoolean(1) },
        )
        if (!hasTable) return emptyList()
        return exec.queryReadOnly(
            sql = """
                SELECT card_id
                FROM core_memory.b3b_playbook_card
                WHERE entity_id = ? AND valid_to_seq IS NULL AND lifecycle_state <> 'REVOKED'
                  AND (source_event_id = ANY(?) OR source_approval_act_id = ANY(?))
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setArray(2, exec.createArrayOf("uuid", eventIds.toTypedArray()))
                ps.setArray(3, exec.createArrayOf("uuid", actIds.toTypedArray()))
            },
            mapper = { rs ->
                val out = mutableListOf<String>()
                while (rs.next()) out.add(rs.getString(1))
                out
            },
        )
    }

    override fun quarantineTaintedPrecedentsByEvents(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        cardIds: List<String>,
        revokeSeq: Long,
        revokeActId: UUID,
    ): List<String> {
        val revoked = mutableListOf<String>()
        for (cardId in cardIds.distinct()) {
            if (revertOneTapPrecedent(exec, entityId, cardId, revokeSeq, revokeActId)) {
                revoked.add(cardId)
            }
        }
        return revoked
    }

    override fun purgeUnwoundMemoryDocs(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        eventIds: List<UUID>,
        cardIds: List<String>,
    ): Int {
        if (eventIds.isEmpty() && cardIds.isEmpty()) return 0
        val docsExist = exec.queryReadOnly(
            sql = "SELECT to_regclass('brain.memory_docs') IS NOT NULL",
            mapper = { rs -> rs.next() && rs.getBoolean(1) },
        )
        if (!docsExist) return 0
        val revokedDocIds = exec.queryModuleOwnedWriteReturning(
            allowedSchema = "brain",
            sql = """
                UPDATE brain.memory_docs
                SET doc_status = 'REVOKED', ai_discoverable = FALSE
                WHERE entity_id = ?
                  AND doc_status <> 'REVOKED'
                  AND (
                      source_event_id = ANY(?)
                      OR cited_event_ids && ?
                      OR source_card_id = ANY(?)
                  )
                RETURNING doc_id
            """.trimIndent(),
            binder = { ps ->
                val uuidArr = exec.createArrayOf("uuid", eventIds.toTypedArray())
                ps.setString(1, entityId.value)
                ps.setArray(2, uuidArr)
                ps.setArray(3, uuidArr)
                ps.setArray(4, exec.createArrayOf("text", cardIds.toTypedArray()))
            },
            mapper = { rs ->
                val ids = mutableListOf<UUID>()
                while (rs.next()) ids.add(rs.getObject(1) as UUID)
                ids
            },
        )
        if (revokedDocIds.isNotEmpty()) {
            val embExist = exec.queryReadOnly(
                sql = "SELECT to_regclass('brain.memory_embeddings') IS NOT NULL",
                mapper = { rs -> rs.next() && rs.getBoolean(1) },
            )
            if (embExist) {
                exec.executeModuleOwnedWrite(
                    allowedSchema = "brain",
                    sql = "DELETE FROM brain.memory_embeddings WHERE entity_id = ? AND doc_id = ANY(?)",
                    binder = { ps ->
                        ps.setString(1, entityId.value)
                        ps.setArray(2, exec.createArrayOf("uuid", revokedDocIds.toTypedArray()))
                    },
                )
            }
        }
        return revokedDocIds.size
    }

    override fun bootstrapMemorySchemaForTest(cfg: PgConfig, resetSchemas: Boolean) {
        MemoryDatabaseBootstrap.bootstrapMemorySchema(cfg, resetMemorySchemas = resetSchemas)
    }

    override fun seedActivePrecedentForTest(exec: ModuleTxExecutor, cmd: PrecedentCommitCommand) {
        commitOneTapPrecedent(exec, cmd)
    }

    override fun seedMemoryDocWithEmbeddingForTest(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        docId: UUID,
        sourceEventId: UUID,
        compartmentId: String,
        searchText: String,
    ) {
        exec.executeModuleOwnedWrite(
            allowedSchema = "brain",
            sql = """
                INSERT INTO brain.memory_docs (
                    doc_id, entity_id, source_kind, source_event_id, compartment_id,
                    doc_status, ai_discoverable, occurred_at_kst, search_text
                ) VALUES (?,?,'EVENT_NOTE',?,?,'ACTIVE',TRUE,now(),?)
            """.trimIndent(),
            binder = { ps ->
                ps.setObject(1, docId)
                ps.setString(2, entityId.value)
                ps.setObject(3, sourceEventId)
                ps.setString(4, compartmentId)
                ps.setString(5, searchText)
            },
        )
        exec.executeModuleOwnedWrite(
            allowedSchema = "brain",
            sql = """
                INSERT INTO brain.memory_embeddings (doc_id, model_id, entity_id, embedding_dim, embedding)
                VALUES (?,'test-embed-v1',?,2,ARRAY[1,0]::DOUBLE PRECISION[])
            """.trimIndent(),
            binder = { ps ->
                ps.setObject(1, docId)
                ps.setString(2, entityId.value)
            },
        )
    }

    override fun inspectMemoryDocForTest(
        pool: HikariDataSource,
        entityId: EntityId,
        docId: UUID,
    ): Pair<String, Boolean>? {
        pool.connection.use { conn ->
            conn.autoCommit = true
            return conn.prepareStatement(
                "SELECT doc_status, ai_discoverable FROM brain.memory_docs WHERE entity_id = ? AND doc_id = ?",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, docId)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) null else rs.getString(1) to rs.getBoolean(2)
                }
            }
        }
    }

    override fun countEmbeddingsForTest(
        pool: HikariDataSource,
        entityId: EntityId,
        docId: UUID,
    ): Int {
        pool.connection.use { conn ->
            conn.autoCommit = true
            return conn.prepareStatement(
                "SELECT COUNT(*) FROM brain.memory_embeddings WHERE entity_id = ? AND doc_id = ?",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, docId)
                ps.executeQuery().use { rs ->
                    rs.next()
                    rs.getInt(1)
                }
            }
        }
    }

    private fun mapSnapshotRow(rs: java.sql.ResultSet): PrecedentCardSnapshot {
        @Suppress("UNCHECKED_CAST")
        val comps = (rs.getArray("compartment_ids").array as Array<String>)
        val scopeNode = CanonicalJson.mapper.readTree(rs.getString("scope_filter_json"))
        val scopeMap = linkedMapOf<String, String>()
        scopeNode.fields().forEachRemaining { (k, v) -> scopeMap[k] = v.asText() }
        val predText = rs.getString("structured_predicate")
        val predNode = predText?.let { runCatching { CanonicalJson.mapper.readTree(it) }.getOrNull() }
        val wfCategory = predNode?.get("workflow_category")?.asText() ?: "NON_STATUTORY_TEAM_OPS"
        val moduleId = predNode?.get("module_id")?.asText() ?: "OPS-01"
        return PrecedentCardSnapshot(
            rowId = rs.getObject("row_id") as UUID,
            cardId = rs.getString("card_id"),
            entityId = rs.getString("entity_id"),
            workflowCategory = wfCategory,
            moduleId = moduleId,
            lifecycleState = rs.getString("lifecycle_state"),
            ratificationChannel = rs.getString("ratification_channel"),
            compartmentId = comps.firstOrNull().orEmpty(),
            scopeFilter = scopeMap,
            validFromKst = rs.getObject("valid_from_kst", LocalDate::class.java),
            validToKst = rs.getObject("valid_to_kst", LocalDate::class.java),
            proseRuleText = rs.getString("prose_rule_ko"),
            createdBySeatId = rs.getString("created_by_seat_id"),
            sourceApprovalActId = rs.getObject("source_approval_act_id") as? UUID,
            sourceEventId = rs.getObject("source_event_id") as? UUID,
            revokedByActId = rs.getObject("revoked_by_act_id") as? UUID,
        )
    }
}
