package kr.ai.os.memory

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.OriginTaint
import kr.ai.os.core.SourceChannel
import java.nio.charset.StandardCharsets
import java.sql.Connection
import java.sql.Date
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.util.UUID

/**
 * Band-1 durable customer memory repository (`core_memory.*` schema; TRUSTED_CORE_GATE).
 * Owns temporal version-append playbooks, glossary, Card 5T disputes, durable source records, and SW01 portability.
 */
class Band1MemoryStore(private val writerPool: HikariDataSource) {

    internal fun resolveEntityZone(conn: Connection, entityId: String): ZoneId {
        val sql = """
            SELECT iana_timezone
            FROM public.t1_legal_entity
            WHERE entity_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC
            LIMIT 1
        """.trimIndent()
        val tz = conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else null }
        }
        return runCatching { if (!tz.isNullOrBlank()) ZoneId.of(tz) else ZoneId.of("Asia/Seoul") }
            .getOrElse { ZoneId.of("Asia/Seoul") }
    }

    internal fun nextEntityMemorySeq(conn: Connection, entityId: String, tableName: String): Long {
        conn.prepareStatement("SELECT pg_advisory_xact_lock(?)").use { ps ->
            ps.setLong(1, CanonicalJson.advisoryKeyInt64("CORE_MEMORY_SEQ:$tableName", entityId))
            ps.execute()
        }
        val sql = "SELECT COALESCE(MAX(GREATEST(valid_from_seq, COALESCE(valid_to_seq, 0))), 0) + 1 FROM $tableName WHERE entity_id = ?"
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                rs.next()
                return rs.getLong(1)
            }
        }
    }

    internal fun collectActiveRetiredTerms(
        conn: Connection,
        entityId: String,
        asOfDateKst: LocalDate,
        excludeCardId: String? = null,
    ): Set<String> {
        val sql = if (excludeCardId != null) {
            """
            SELECT retires_terms
            FROM core_memory.b3b_playbook_card
            WHERE entity_id = ? AND valid_to_seq IS NULL AND lifecycle_state = 'ACTIVE_RATIFIED'
              AND valid_from_kst <= ?
              AND (contract_bound = 'MSA_ACTIVE' OR valid_to_kst IS NULL OR valid_to_kst >= ?)
              AND card_id <> ? AND cardinality(retires_terms) > 0
            """.trimIndent()
        } else {
            """
            SELECT retires_terms
            FROM core_memory.b3b_playbook_card
            WHERE entity_id = ? AND valid_to_seq IS NULL AND lifecycle_state = 'ACTIVE_RATIFIED'
              AND valid_from_kst <= ?
              AND (contract_bound = 'MSA_ACTIVE' OR valid_to_kst IS NULL OR valid_to_kst >= ?)
              AND cardinality(retires_terms) > 0
            """.trimIndent()
        }
        val out = linkedSetOf<String>()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.setDate(2, Date.valueOf(asOfDateKst))
            ps.setDate(3, Date.valueOf(asOfDateKst))
            if (excludeCardId != null) ps.setString(4, excludeCardId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    @Suppress("UNCHECKED_CAST")
                    val arr = rs.getArray(1)?.array as? Array<String> ?: continue
                    arr.forEach { term ->
                        val norm = CanonicalJson.normalizeNfc(term).trim()
                        if (norm.isNotEmpty()) out.add(norm)
                    }
                }
            }
        }
        return out
    }

    fun appendPlaybookCard(cmd: PlaybookCardCommand): PlaybookCardRecord {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val rec = appendPlaybookCardInTx(conn, cmd)
                conn.commit()
                return rec
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    internal fun appendPlaybookCardInTx(
        conn: Connection,
        cmd: PlaybookCardCommand,
        enforceRetiredTermWriteGuard: Boolean = true,
    ): PlaybookCardRecord {
        CanonicalJson.assertNoFloats(cmd.scopeFilter, "scopeFilter")
        CanonicalJson.assertNoFloats(cmd.structuredPredicate, "structuredPredicate")
        CanonicalJson.assertNoSurveillanceKeys(cmd.scopeFilter, "scopeFilter")
        ProviderStateGuard.assertNoProviderManagedState(cmd.scopeFilter, "scopeFilter")
        if (cmd.structuredPredicate != null) {
            CanonicalJson.assertNoSurveillanceKeys(cmd.structuredPredicate, "structuredPredicate")
            ProviderStateGuard.assertNoProviderManagedState(cmd.structuredPredicate, "structuredPredicate")
        }

        val normCardId = CanonicalJson.normalizeNfc(cmd.cardId).trim()
        val normRuleCode = CanonicalJson.normalizeNfc(cmd.ruleCode).trim()
        val normTitle = CanonicalJson.normalizeNfc(cmd.titleKo).trim()
        val normProse = CanonicalJson.normalizeNfc(cmd.proseRuleKo).trim()
        val normRegime = cmd.regimeTag?.let { CanonicalJson.normalizeNfc(it).trim() }?.takeIf { it.isNotEmpty() }
        val normRetires = cmd.retiresTerms.map { CanonicalJson.normalizeNfc(it).trim() }.filter { it.isNotEmpty() }.distinct()

        RawPiiGuard.assertNoRawClass0Pii(normTitle, "b3b_playbook_card.title_ko")
        RawPiiGuard.assertNoRawClass0Pii(normProse, "b3b_playbook_card.prose_rule_ko")
        if (normProse.length > 220) {
            throw Layer0Error("ERR_PROSE_RULE_TOO_LONG", "prose_rule_ko exceeds 220 chars (len=${normProse.length})")
        }
        if (cmd.tier == PlaybookTier.TIER_A_STATUTORY_SAFETY && normRegime != null) {
            throw Layer0Error(
                "ERR_STATUTORY_REGIME_TAG_FORBIDDEN",
                "regime_tag is permitted strictly on non-statutory TIER_B_RATIFIED_PRECEDENT cards",
            )
        }
        val effectiveWorkflowTypes = if (cmd.ratificationChannel == RatificationChannel.APPROVAL_CARD_ONETAP) {
            B07PrecedentValidator.validateNonAccountingOneTapScope(cmd.compartmentIds, cmd.workflowTypes)
        } else {
            cmd.workflowTypes
        }
        if (enforceRetiredTermWriteGuard && cmd.lifecycleState == PlaybookLifecycleState.ACTIVE_RATIFIED) {
            val activeRetired = collectActiveRetiredTerms(
                conn = conn,
                entityId = cmd.entityId.value,
                asOfDateKst = cmd.validFromKst,
                excludeCardId = normCardId,
            )
            val corpus = buildString {
                append(normRuleCode).append(' ').append(normTitle).append(' ').append(normProse)
                if (cmd.scopeFilter.isNotEmpty()) {
                    append(' ').append(CanonicalJson.serialize(cmd.scopeFilter))
                }
                if (cmd.structuredPredicate != null) {
                    append(' ').append(CanonicalJson.serialize(cmd.structuredPredicate))
                }
            }
            val hits = ExactCodeTokenizer.findRetiredTermHits(corpus, activeRetired)
            if (hits.isNotEmpty()) {
                throw Layer0Error(
                    "ERR_RETIRED_TERM_USED",
                    "Playbook card '$normCardId' references retired policy terms: $hits",
                )
            }
        }

        val nextSeq = nextEntityMemorySeq(conn, cmd.entityId.value, "core_memory.b3b_playbook_card")
        conn.prepareStatement(
            "UPDATE core_memory.b3b_playbook_card SET valid_to_seq = ? WHERE entity_id = ? AND card_id = ? AND valid_to_seq IS NULL",
        ).use { ps ->
            ps.setLong(1, nextSeq)
            ps.setString(2, cmd.entityId.value)
            ps.setString(3, normCardId)
            ps.executeUpdate()
        }

        val rowId = UUID.randomUUID()
        val scopeJson = CanonicalJson.serialize(cmd.scopeFilter)
        val predJson = cmd.structuredPredicate?.let { CanonicalJson.serialize(it) }
        val sql = """
            INSERT INTO core_memory.b3b_playbook_card (
                row_id, card_id, entity_id, rule_code, title_ko, tier, lifecycle_state,
                ratification_channel, precedent_domain, compartment_ids, workflow_types,
                conflict_domain_tags, scope_filter_json, contract_bound, valid_from_kst,
                valid_to_kst, regime_tag, review_by_date, retires_terms, taint_verified_clean,
                structured_predicate, prose_rule_ko, write_gate_lane, created_by_seat_id,
                source_approval_act_id, source_event_id, revoked_by_act_id, valid_from_seq, valid_to_seq
            ) VALUES (
                ?,?,?,?,?,?,?,
                ?,?,?,?,
                ?,?::jsonb,?,?,
                ?,?,?,?,?,
                ?::jsonb,?,?,?,
                ?,?,?,?,NULL
            )
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setObject(1, rowId)
            ps.setString(2, normCardId)
            ps.setString(3, cmd.entityId.value)
            ps.setString(4, normRuleCode)
            ps.setString(5, normTitle)
            ps.setString(6, cmd.tier.name)
            ps.setString(7, cmd.lifecycleState.name)
            ps.setString(8, cmd.ratificationChannel.name)
            ps.setString(9, cmd.precedentDomain.name)
            ps.setArray(10, conn.createArrayOf("text", cmd.compartmentIds.toTypedArray()))
            ps.setArray(11, conn.createArrayOf("text", effectiveWorkflowTypes.toTypedArray()))
            ps.setArray(12, conn.createArrayOf("text", cmd.conflictDomainTags.toTypedArray()))
            ps.setString(13, scopeJson)
            ps.setString(14, cmd.contractBound.name)
            ps.setDate(15, Date.valueOf(cmd.validFromKst))
            if (cmd.validToKst != null) ps.setDate(16, Date.valueOf(cmd.validToKst)) else ps.setNull(16, java.sql.Types.DATE)
            ps.setString(17, normRegime)
            if (cmd.reviewByDate != null) ps.setDate(18, Date.valueOf(cmd.reviewByDate)) else ps.setNull(18, java.sql.Types.DATE)
            ps.setArray(19, conn.createArrayOf("text", normRetires.toTypedArray()))
            ps.setBoolean(20, cmd.taintVerifiedClean)
            if (predJson != null) ps.setString(21, predJson) else ps.setNull(21, java.sql.Types.OTHER)
            ps.setString(22, normProse)
            ps.setString(23, cmd.writeGateLane.name)
            ps.setString(24, cmd.createdBySeatId)
            if (cmd.sourceApprovalActId != null) ps.setObject(25, cmd.sourceApprovalActId) else ps.setNull(25, java.sql.Types.OTHER)
            if (cmd.sourceEventId != null) ps.setObject(26, cmd.sourceEventId) else ps.setNull(26, java.sql.Types.OTHER)
            if (cmd.revokedByActId != null) ps.setObject(27, cmd.revokedByActId) else ps.setNull(27, java.sql.Types.OTHER)
            ps.setLong(28, nextSeq)
            ps.executeUpdate()
        }

        return PlaybookCardRecord(
            rowId = rowId,
            cardId = normCardId,
            entityId = cmd.entityId.value,
            ruleCode = normRuleCode,
            titleKo = normTitle,
            tier = cmd.tier,
            lifecycleState = cmd.lifecycleState,
            ratificationChannel = cmd.ratificationChannel,
            precedentDomain = cmd.precedentDomain,
            compartmentIds = cmd.compartmentIds,
            workflowTypes = effectiveWorkflowTypes,
            conflictDomainTags = cmd.conflictDomainTags,
            scopeFilter = cmd.scopeFilter,
            contractBound = cmd.contractBound,
            validFromKst = cmd.validFromKst,
            validToKst = cmd.validToKst,
            regimeTag = normRegime,
            reviewByDate = cmd.reviewByDate,
            retiresTerms = normRetires,
            taintVerifiedClean = cmd.taintVerifiedClean,
            structuredPredicate = cmd.structuredPredicate,
            proseRuleKo = normProse,
            writeGateLane = cmd.writeGateLane,
            createdBySeatId = cmd.createdBySeatId,
            sourceApprovalActId = cmd.sourceApprovalActId,
            sourceEventId = cmd.sourceEventId,
            revokedByActId = cmd.revokedByActId,
            validFromSeq = nextSeq,
            validToSeq = null,
        )
    }

    /**
     * Lane A: Untrusted external / AI-extracted inputs ALWAYS enter strictly as STAGED_UNVERIFIED.
     */
    fun stageUntrustedPlaybookCandidate(cmd: PlaybookCardCommand): PlaybookCardRecord {
        return appendPlaybookCard(
            cmd.copy(
                lifecycleState = PlaybookLifecycleState.STAGED_UNVERIFIED,
                ratificationChannel = RatificationChannel.FORMAL_POLICY_APPROVAL,
                taintVerifiedClean = false,
                sourceApprovalActId = null,
            ),
        )
    }

    /**
     * Lane B: B-07 fenced one-tap precedent commit verified against live T1 seat/holding/credential + T3 + PG18 CHECK.
     */
    fun commitOneTapPrecedent(req: OneTapPrecedentRequest): PlaybookCardRecord {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val rec = commitOneTapPrecedentInTx(conn, req)
                conn.commit()
                return rec
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    internal fun commitOneTapPrecedentInTx(conn: Connection, req: OneTapPrecedentRequest): PlaybookCardRecord {
        if (req.checkerActor.actorKind != ActorKind.HUMAN) {
            throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "Agents may never ratify B-07 precedents")
        }
        val seatId = req.checkerActor.seatId
            ?: throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Checker missing seat_id")
        val personTok = req.checkerActor.personTokenId
            ?: throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Checker missing person_token_id")

        val seatSql = """
            SELECT s.status, s.compartment_ids, h.holding_type, h.principal_key_id,
                   h.effective_from_utc, h.valid_to_utc, pc.status AS cred_status, ch.fork_halted
            FROM public.t1_org_seat s
            JOIN public.t1_seat_holding h
              ON h.entity_id = s.entity_id AND h.seat_id = s.seat_id
             AND h.person_token_id = ? AND h.valid_to_seq IS NULL
            JOIN public.t1_person_credential pc
              ON pc.entity_id = h.entity_id AND pc.person_token_id = h.person_token_id
             AND pc.principal_key_id = h.principal_key_id AND pc.valid_to_seq IS NULL
            JOIN t3.entity_chain_head ch
              ON ch.entity_id = s.entity_id AND ch.chain_id = 'default'
            WHERE s.entity_id = ? AND s.seat_id = ? AND s.valid_to_seq IS NULL
            ORDER BY s.valid_from_seq DESC, h.valid_from_seq DESC, pc.valid_from_seq DESC
            LIMIT 1
        """.trimIndent()
        val (managerCompartments, verifiedPrincipalKeyId) = conn.prepareStatement(seatSql).use { ps ->
            ps.setString(1, personTok)
            ps.setString(2, req.entityId.value)
            ps.setString(3, seatId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "No active Tier-1 holding/credential for $seatId/$personTok")
                }
                if (rs.getBoolean("fork_halted")) {
                    throw Layer0Error("ERR_CHAIN_FORK_HALTED", "Entity chain ${req.entityId.value} is fork-halted")
                }
                if (rs.getString("status") != "ACTIVE") {
                    throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Seat '$seatId' is not ACTIVE")
                }
                if (rs.getString("cred_status") != "ACTIVE") {
                    throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Credential for $personTok is not ACTIVE")
                }
                val hType = rs.getString("holding_type")
                if (hType !in setOf("PRIMARY", "ACTING")) {
                    throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "Holding type '$hType' ineligible for B-07 one-tap")
                }
                val effFrom = rs.getTimestamp("effective_from_utc").toInstant()
                val validTo = rs.getTimestamp("valid_to_utc")?.toInstant()
                if (req.nowUtc.isBefore(effFrom) || (validTo != null && !req.nowUtc.isBefore(validTo))) {
                    throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Holding outside effective window for $seatId")
                }
                @Suppress("UNCHECKED_CAST")
                val comps = (rs.getArray("compartment_ids")?.array as? Array<String>)?.toSet() ?: emptySet()
                comps to rs.getString("principal_key_id")
            }
        }

        if (!t3CommittedActExists(conn, req.entityId.value, req.sourceApprovalActId)) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "source_approval_act_id '${req.sourceApprovalActId}' is not a COMMITTED T3 act in entity '${req.entityId.value}'",
            )
        }

        val synth = B07PrecedentValidator.validateAndSynthesize(req, managerCompartments, verifiedPrincipalKeyId)
        val cmd = PlaybookCardCommand(
            cardId = req.cardId,
            entityId = req.entityId,
            ruleCode = req.ruleCode,
            titleKo = req.titleKo,
            tier = PlaybookTier.TIER_B_RATIFIED_PRECEDENT,
            lifecycleState = PlaybookLifecycleState.ACTIVE_RATIFIED,
            ratificationChannel = RatificationChannel.APPROVAL_CARD_ONETAP,
            precedentDomain = PrecedentDomain.TEAM_OPERATING_PREFERENCE,
            compartmentIds = req.compartmentIds.map { CanonicalJson.normalizeNfc(it).trim() },
            workflowTypes = synth.normalizedWorkflowTypes,
            conflictDomainTags = req.conflictDomainTags,
            scopeFilter = synth.normalizedScopeFilter,
            contractBound = ContractBound.NONE,
            validFromKst = req.validFromKst,
            validToKst = synth.validToKst,
            regimeTag = req.regimeTag,
            reviewByDate = req.reviewByDate,
            retiresTerms = emptyList(),
            taintVerifiedClean = true,
            structuredPredicate = synth.structuredPredicate,
            proseRuleKo = synth.proseRuleKo,
            writeGateLane = req.writeGateLane,
            createdBySeatId = seatId,
            sourceApprovalActId = req.sourceApprovalActId,
            sourceEventId = req.sourceEventId,
        )
        return appendPlaybookCardInTx(conn, cmd)
    }

    /**
     * 1-click temporal revert via append-only REVOKED row (fn_t1_temporal_guard) + brain cleanup + impact preview.
     */
    fun revertPlaybookCard(entityId: EntityId, cardId: String, revokedByActId: UUID): RevertCardResult {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val current = loadOpenCardInTx(conn, entityId.value, cardId)
                    ?: throw Layer0Error("ERR_PLAYBOOK_CARD_NOT_FOUND", "No open playbook card '$cardId' in ${entityId.value}")

                val revoked = appendPlaybookCardInTx(
                    conn,
                    PlaybookCardCommand(
                        cardId = current.cardId,
                        entityId = entityId,
                        ruleCode = current.ruleCode,
                        titleKo = current.titleKo,
                        tier = current.tier,
                        lifecycleState = PlaybookLifecycleState.REVOKED,
                        ratificationChannel = current.ratificationChannel,
                        precedentDomain = current.precedentDomain,
                        compartmentIds = current.compartmentIds,
                        workflowTypes = current.workflowTypes,
                        conflictDomainTags = current.conflictDomainTags,
                        scopeFilter = current.scopeFilter,
                        contractBound = current.contractBound,
                        validFromKst = current.validFromKst,
                        validToKst = current.validToKst,
                        regimeTag = current.regimeTag,
                        reviewByDate = current.reviewByDate,
                        retiresTerms = current.retiresTerms,
                        taintVerifiedClean = current.taintVerifiedClean,
                        structuredPredicate = current.structuredPredicate,
                        proseRuleKo = current.proseRuleKo,
                        writeGateLane = current.writeGateLane,
                        createdBySeatId = current.createdBySeatId,
                        sourceApprovalActId = current.sourceApprovalActId,
                        sourceEventId = current.sourceEventId,
                        revokedByActId = revokedByActId,
                    ),
                    enforceRetiredTermWriteGuard = false,
                )

                val deletedEmb = revokeCardInBrainIfPresent(conn, entityId.value, cardId)
                val impacted = findEventsCitingCard(conn, entityId.value, cardId)
                conn.commit()
                return RevertCardResult(
                    cardId = cardId,
                    newRowId = revoked.rowId,
                    deletedEmbeddingsCount = deletedEmb,
                    impactedEventIds = impacted,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * Batch era-retirement by non-statutory `regime_tag` preserving TIER_A statutory rules and 10-yr B1 books.
     */
    fun retireRegimeEra(entityId: EntityId, regimeTag: String, revokedByActId: UUID? = null): RegimeRetirementReport {
        val normTag = CanonicalJson.normalizeNfc(regimeTag).trim()
        if (normTag.isEmpty()) throw Layer0Error("ERR_INVALID_REGIME_TAG", "regime_tag must be non-blank")
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val statutoryCount = conn.prepareStatement(
                    """
                    SELECT COUNT(*) FROM core_memory.b3b_playbook_card
                    WHERE entity_id = ? AND valid_to_seq IS NULL
                      AND tier = 'TIER_A_STATUTORY_SAFETY' AND lifecycle_state = 'ACTIVE_RATIFIED'
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }

                val targets = listOpenCardsInTx(conn, entityId.value).filter {
                    it.tier == PlaybookTier.TIER_B_RATIFIED_PRECEDENT &&
                        it.lifecycleState == PlaybookLifecycleState.ACTIVE_RATIFIED &&
                        it.regimeTag == normTag
                }
                val retiredIds = mutableListOf<String>()
                var deletedEmb = 0
                for (card in targets) {
                    appendPlaybookCardInTx(
                        conn,
                        PlaybookCardCommand(
                            cardId = card.cardId,
                            entityId = entityId,
                            ruleCode = card.ruleCode,
                            titleKo = card.titleKo,
                            tier = card.tier,
                            lifecycleState = PlaybookLifecycleState.EXPIRED,
                            ratificationChannel = card.ratificationChannel,
                            precedentDomain = card.precedentDomain,
                            compartmentIds = card.compartmentIds,
                            workflowTypes = card.workflowTypes,
                            conflictDomainTags = card.conflictDomainTags,
                            scopeFilter = card.scopeFilter,
                            contractBound = card.contractBound,
                            validFromKst = card.validFromKst,
                            validToKst = card.validToKst,
                            regimeTag = card.regimeTag,
                            reviewByDate = card.reviewByDate,
                            retiresTerms = card.retiresTerms,
                            taintVerifiedClean = card.taintVerifiedClean,
                            structuredPredicate = card.structuredPredicate,
                            proseRuleKo = card.proseRuleKo,
                            writeGateLane = card.writeGateLane,
                            createdBySeatId = card.createdBySeatId,
                            sourceApprovalActId = card.sourceApprovalActId,
                            sourceEventId = card.sourceEventId,
                            revokedByActId = revokedByActId,
                        ),
                        enforceRetiredTermWriteGuard = false,
                    )
                    retiredIds.add(card.cardId)
                    // Mark brain projection REVOKED and delete embeddings to match rebuildFromCore() exclusion parity.
                    deletedEmb += revokeCardInBrainIfPresent(conn, entityId.value, card.cardId, newStatus = "REVOKED")
                }
                conn.commit()
                return RegimeRetirementReport(
                    entityId = entityId.value,
                    regimeTag = normTag,
                    retiredCardIds = retiredIds,
                    preservedStatutoryCardsCount = statutoryCount,
                    deletedEmbeddingsCount = deletedEmb,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    fun findDueForReview(entityId: EntityId, asOfDateKst: LocalDate): List<PlaybookCardRecord> {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            return listOpenCardsInTx(conn, entityId.value).filter { card ->
                card.tier == PlaybookTier.TIER_B_RATIFIED_PRECEDENT &&
                    card.lifecycleState == PlaybookLifecycleState.ACTIVE_RATIFIED &&
                    (
                        (card.reviewByDate != null && !card.reviewByDate.isAfter(asOfDateKst)) ||
                            (card.contractBound != ContractBound.MSA_ACTIVE && card.validToKst != null && card.validToKst.isBefore(asOfDateKst))
                        )
            }
        }
    }

    fun listOpenPlaybookCards(entityId: EntityId): List<PlaybookCardRecord> {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            return listOpenCardsInTx(conn, entityId.value)
        }
    }

    fun upsertGlossaryTerm(cmd: GlossaryTermCommand): GlossaryTermRecord {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val rec = upsertGlossaryTermInTx(conn, cmd)
                conn.commit()
                return rec
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    internal fun upsertGlossaryTermInTx(conn: Connection, cmd: GlossaryTermCommand): GlossaryTermRecord {
        val normTermId = CanonicalJson.normalizeNfc(cmd.termId).trim()
        val normAlias = CanonicalJson.normalizeNfc(cmd.aliasKo).trim()
        val normCanon = CanonicalJson.normalizeNfc(cmd.canonicalTermKo).trim()
        val normCode = cmd.canonicalCode?.let { CanonicalJson.normalizeNfc(it).trim() }?.takeIf { it.isNotEmpty() }
        RawPiiGuard.assertNoRawClass0Pii(normAlias, "b3b_glossary.alias_ko")
        RawPiiGuard.assertNoRawClass0Pii(normCanon, "b3b_glossary.canonical_term_ko")
        if (normAlias.length < 2) {
            throw Layer0Error("ERR_INVALID_GLOSSARY_TERM", "alias_ko must be at least 2 chars")
        }
        val nextSeq = nextEntityMemorySeq(conn, cmd.entityId.value, "core_memory.b3b_glossary")
        conn.prepareStatement(
            "UPDATE core_memory.b3b_glossary SET valid_to_seq = ? WHERE entity_id = ? AND term_id = ? AND valid_to_seq IS NULL",
        ).use { ps ->
            ps.setLong(1, nextSeq)
            ps.setString(2, cmd.entityId.value)
            ps.setString(3, normTermId)
            ps.executeUpdate()
        }
        val rowId = UUID.randomUUID()
        conn.prepareStatement(
            """
            INSERT INTO core_memory.b3b_glossary (
                row_id, entity_id, term_id, alias_ko, canonical_term_ko, canonical_code,
                compartment_ids, lifecycle_state, source_approval_act_id, valid_from_seq, valid_to_seq
            ) VALUES (?,?,?,?,?,?,?,?,?,?,NULL)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, rowId)
            ps.setString(2, cmd.entityId.value)
            ps.setString(3, normTermId)
            ps.setString(4, normAlias)
            ps.setString(5, normCanon)
            ps.setString(6, normCode)
            ps.setArray(7, conn.createArrayOf("text", cmd.compartmentIds.toTypedArray()))
            ps.setString(8, cmd.lifecycleState)
            if (cmd.sourceApprovalActId != null) ps.setObject(9, cmd.sourceApprovalActId) else ps.setNull(9, java.sql.Types.OTHER)
            ps.setLong(10, nextSeq)
            ps.executeUpdate()
        }
        return GlossaryTermRecord(
            rowId = rowId,
            entityId = cmd.entityId.value,
            termId = normTermId,
            aliasKo = normAlias,
            canonicalTermKo = normCanon,
            canonicalCode = normCode,
            compartmentIds = cmd.compartmentIds,
            lifecycleState = cmd.lifecycleState,
            validFromSeq = nextSeq,
            validToSeq = null,
        )
    }

    internal fun listActiveGlossaryInTx(conn: Connection, entityId: String, allowedWalls: Set<String>): List<GlossaryTermRecord> {
        val sql = """
            SELECT row_id, entity_id, term_id, alias_ko, canonical_term_ko, canonical_code,
                   compartment_ids, lifecycle_state, valid_from_seq, valid_to_seq
            FROM core_memory.b3b_glossary
            WHERE entity_id = ? AND valid_to_seq IS NULL AND lifecycle_state = 'ACTIVE'
              AND compartment_ids && ?
            ORDER BY valid_from_seq ASC
        """.trimIndent()
        val wallsArr = allowedWalls.toTypedArray()
        val out = mutableListOf<GlossaryTermRecord>()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.setArray(2, conn.createArrayOf("text", wallsArr))
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    @Suppress("UNCHECKED_CAST")
                    val comps = (rs.getArray("compartment_ids").array as Array<String>).toList()
                    out.add(
                        GlossaryTermRecord(
                            rowId = rs.getObject("row_id") as UUID,
                            entityId = rs.getString("entity_id"),
                            termId = rs.getString("term_id"),
                            aliasKo = rs.getString("alias_ko"),
                            canonicalTermKo = rs.getString("canonical_term_ko"),
                            canonicalCode = rs.getString("canonical_code"),
                            compartmentIds = comps,
                            lifecycleState = rs.getString("lifecycle_state"),
                            validFromSeq = rs.getLong("valid_from_seq"),
                            validToSeq = (rs.getObject("valid_to_seq") as? Number)?.toLong(),
                        ),
                    )
                }
            }
        }
        return out
    }

    /**
     * Deterministic Card 5T verbal-claim wall & immutable dispute logger (Spec 4B v2.1 §4.3 #2).
     */
    fun evaluateAndLogCard5t(req: Card5tRequest): Card5tRecord {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val rec = evaluateAndLogCard5tInTx(conn, req)
                conn.commit()
                return rec
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    internal fun evaluateAndLogCard5tInTx(conn: Connection, req: Card5tRequest): Card5tRecord {
        // Bind claimChannel strictly against compiled 17-channel SourceChannel allow-list to block taint spoofing.
        val verifiedChannel = SourceChannel.parseStrict(req.claimChannel, req.originTaint)
        val verifiedTaint = verifiedChannel.originTaint

        if (req.signedAmount.unitCode != req.claimedAmount.unitCode || req.signedAmount.unitScale != req.claimedAmount.unitScale) {
            throw Layer0Error(
                "ERR_SETTLEMENT_UNIT_MISMATCH",
                "Card 5T unit mismatch: signed=${req.signedAmount.unitCode}/${req.signedAmount.unitScale} vs claimed=${req.claimedAmount.unitCode}/${req.claimedAmount.unitScale}",
            )
        }
        if (req.attemptPromoteToPlaybook) {
            throw Layer0Error(
                "ERR_PRECEDENT_FASTPATH_FORBIDDEN",
                "Verbal claims and Card 5O SPOT_OVERRIDE may never promote into b3b_playbook_card",
            )
        }
        val normSummary = CanonicalJson.normalizeNfc(req.claimSummaryKo).trim()
        RawPiiGuard.assertNoRawClass0Pii(normSummary, "card_5t_dispute.claim_summary_ko")
        if (normSummary.length > 220) {
            throw Layer0Error("ERR_PROSE_RULE_TOO_LONG", "Card 5T summary exceeds 220 chars")
        }
        val wonGapMinor = try {
            Math.subtractExact(req.claimedAmount.amountMinor, req.signedAmount.amountMinor)
        } catch (_: ArithmeticException) {
            throw Layer0Error("ERR_AMOUNT_OVERFLOW", "Card 5T won_gap_minor int64 overflow")
        }

        val effectiveDisposition: Card5tDisposition
        val governingAmountMinor: Long
        val governingLane: WriteGateLane
        val effectiveIsSpotOverride: Boolean
        val effectiveSignedActId: UUID?

        when {
            verifiedTaint == OriginTaint.EXTERNAL_UNTRUSTED -> {
                effectiveDisposition = if (req.requestedDisposition == Card5tDisposition.DISPUTE_HOLD_SETTLEMENT) {
                    Card5tDisposition.DISPUTE_HOLD_SETTLEMENT
                } else {
                    Card5tDisposition.REJECT_UNSUPPORTED_CLAIM
                }
                governingAmountMinor = req.signedAmount.amountMinor
                governingLane = WriteGateLane.STAGE_5C_DEPT
                effectiveIsSpotOverride = false
                effectiveSignedActId = null
            }
            req.isSpotOverride -> {
                val actId = req.signedAmendmentActId
                    ?: throw Layer0Error("ERR_SPOT_OVERRIDE_REQUIRES_T3_ACT", "SPOT_OVERRIDE requires signed 5D T3 act")
                if (!t3CommittedActExists(conn, req.entityId.value, actId, requiredLane = "5D")) {
                    throw Layer0Error(
                        "ERR_SPOT_OVERRIDE_REQUIRES_T3_ACT",
                        "SPOT_OVERRIDE requires COMMITTED 5D T3 act in entity '${req.entityId.value}'",
                    )
                }
                effectiveDisposition = Card5tDisposition.HONOR_AS_SIGNED_AMENDMENT
                governingAmountMinor = req.claimedAmount.amountMinor
                governingLane = WriteGateLane.STAGE_5D_CFO_2FA
                effectiveIsSpotOverride = true
                effectiveSignedActId = actId
            }
            req.requestedDisposition == Card5tDisposition.HONOR_AS_SIGNED_AMENDMENT -> {
                val actId = req.signedAmendmentActId
                    ?: throw Layer0Error("ERR_AMENDMENT_REQUIRES_SIGNED_ACT", "HONOR_AS_SIGNED_AMENDMENT requires signed bilateral T3 act")
                if (!t3CommittedActExists(conn, req.entityId.value, actId)) {
                    throw Layer0Error(
                        "ERR_AMENDMENT_REQUIRES_SIGNED_ACT",
                        "signed_amendment_act_id '$actId' is not a COMMITTED T3 act in entity '${req.entityId.value}'",
                    )
                }
                effectiveDisposition = Card5tDisposition.HONOR_AS_SIGNED_AMENDMENT
                governingAmountMinor = req.claimedAmount.amountMinor
                governingLane = WriteGateLane.STAGE_5C_DEPT
                effectiveIsSpotOverride = false
                effectiveSignedActId = actId
            }
            else -> {
                effectiveDisposition = req.requestedDisposition
                governingAmountMinor = req.signedAmount.amountMinor
                governingLane = WriteGateLane.STAGE_5C_DEPT
                effectiveIsSpotOverride = false
                effectiveSignedActId = null
            }
        }

        val disputeId = UUID.randomUUID()
        val nowUtc = Instant.now()
        val sql = """
            INSERT INTO core_memory.card_5t_dispute (
                dispute_id, entity_id, compartment_id, contract_id, party_id, source_event_id,
                claim_channel, origin_taint, signed_amount_minor, claimed_amount_minor, won_gap_minor,
                unit_code, unit_scale, claim_summary_ko, disposition, rationale_code,
                is_spot_override, signed_amendment_act_id, authority_act_id, recorded_at_utc
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setObject(1, disputeId)
            ps.setString(2, req.entityId.value)
            ps.setString(3, CanonicalJson.normalizeNfc(req.compartmentId))
            ps.setString(4, CanonicalJson.normalizeNfc(req.contractId))
            ps.setString(5, CanonicalJson.normalizeNfc(req.partyId))
            if (req.sourceEventId != null) ps.setObject(6, req.sourceEventId) else ps.setNull(6, java.sql.Types.OTHER)
            ps.setString(7, verifiedChannel.name)
            ps.setString(8, verifiedTaint.name)
            ps.setLong(9, req.signedAmount.amountMinor)
            ps.setLong(10, req.claimedAmount.amountMinor)
            ps.setLong(11, wonGapMinor)
            ps.setString(12, req.signedAmount.unitCode)
            ps.setShort(13, req.signedAmount.unitScale)
            ps.setString(14, normSummary)
            ps.setString(15, effectiveDisposition.name)
            ps.setString(16, req.rationaleCode?.let { CanonicalJson.normalizeNfc(it) })
            ps.setBoolean(17, effectiveIsSpotOverride)
            if (effectiveSignedActId != null) ps.setObject(18, effectiveSignedActId) else ps.setNull(18, java.sql.Types.OTHER)
            if (req.authorityActId != null) ps.setObject(19, req.authorityActId) else ps.setNull(19, java.sql.Types.OTHER)
            ps.setTimestamp(20, Timestamp.from(nowUtc))
            ps.executeUpdate()
        }

        return Card5tRecord(
            disputeId = disputeId,
            entityId = req.entityId.value,
            compartmentId = req.compartmentId,
            contractId = req.contractId,
            partyId = req.partyId,
            sourceEventId = req.sourceEventId,
            claimChannel = verifiedChannel.name,
            originTaint = verifiedTaint,
            signedAmountMinor = req.signedAmount.amountMinor,
            claimedAmountMinor = req.claimedAmount.amountMinor,
            wonGapMinor = wonGapMinor,
            unitCode = req.signedAmount.unitCode,
            unitScale = req.signedAmount.unitScale,
            claimSummaryKo = normSummary,
            disposition = effectiveDisposition,
            governingAmountMinor = governingAmountMinor,
            governingLane = governingLane,
            promotedToPlaybook = false,
            isSpotOverride = effectiveIsSpotOverride,
            signedAmendmentActId = effectiveSignedActId,
            recordedAtUtc = nowUtc,
        )
    }

    internal fun appendSourceRecordInTx(conn: Connection, cmd: MemorySourceRecordCommand): UUID {
        CanonicalJson.assertNoFloats(cmd.metadata, "memorySource.metadata")
        CanonicalJson.assertNoSurveillanceKeys(cmd.metadata, "memorySource.metadata")
        ProviderStateGuard.assertNoProviderManagedState(cmd.metadata, "memorySource.metadata")

        val normBody = CanonicalJson.normalizeNfc(cmd.bodyText)
        RawPiiGuard.assertNoRawClass0Pii(normBody, "memory_source_record.body_text")
        if (cmd.sourceKind == MemorySourceKind.REVERSAL_NOTICE) {
            ExactCodeTokenizer.assertValidReversalNoticeText(normBody)
        }

        val nextSeq = nextEntityMemorySeq(conn, cmd.entityId.value, "core_memory.memory_source_record")
        conn.prepareStatement(
            "UPDATE core_memory.memory_source_record SET valid_to_seq = ? WHERE entity_id = ? AND record_id = ? AND valid_to_seq IS NULL",
        ).use { ps ->
            ps.setLong(1, nextSeq)
            ps.setString(2, cmd.entityId.value)
            ps.setObject(3, cmd.recordId)
            ps.executeUpdate()
        }
        val rowId = UUID.randomUUID()
        val sql = """
            INSERT INTO core_memory.memory_source_record (
                row_id, record_id, entity_id, source_kind, source_event_id, cited_event_ids,
                parent_record_id, origin_taint, contract_id, party_id, thread_id,
                compartment_id, derived_wall_set, ai_discoverable, security_fence_tags,
                doc_status, authority_rank, occurred_at_utc, valid_to_kst,
                pii_vault_refs, field_key_refs, blob_key_refs, body_text, metadata_json,
                valid_from_seq, valid_to_seq
            ) VALUES (
                ?,?,?,?,?,?,
                ?,?,?,?,?,
                ?,?,?,?,
                ?,?,?,?,
                ?,?,?,?,?::jsonb,
                ?,NULL
            )
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setObject(1, rowId)
            ps.setObject(2, cmd.recordId)
            ps.setString(3, cmd.entityId.value)
            ps.setString(4, cmd.sourceKind.name)
            if (cmd.sourceEventId != null) ps.setObject(5, cmd.sourceEventId) else ps.setNull(5, java.sql.Types.OTHER)
            ps.setArray(6, conn.createArrayOf("uuid", cmd.citedEventIds.toTypedArray()))
            if (cmd.parentRecordId != null) ps.setObject(7, cmd.parentRecordId) else ps.setNull(7, java.sql.Types.OTHER)
            ps.setString(8, cmd.originTaint.name)
            ps.setString(9, cmd.contractId?.let { CanonicalJson.normalizeNfc(it) })
            ps.setString(10, cmd.partyId?.let { CanonicalJson.normalizeNfc(it) })
            ps.setString(11, cmd.threadId?.let { CanonicalJson.normalizeNfc(it) })
            ps.setString(12, CanonicalJson.normalizeNfc(cmd.compartmentId))
            ps.setArray(13, conn.createArrayOf("text", cmd.derivedWallSet.map { CanonicalJson.normalizeNfc(it) }.toTypedArray()))
            ps.setBoolean(14, cmd.aiDiscoverable)
            ps.setArray(15, conn.createArrayOf("text", cmd.securityFenceTags.map { CanonicalJson.normalizeNfc(it) }.toTypedArray()))
            ps.setString(16, cmd.docStatus.name)
            ps.setShort(17, cmd.authorityRank)
            ps.setTimestamp(18, Timestamp.from(cmd.occurredAtUtc))
            if (cmd.validToKst != null) ps.setDate(19, Date.valueOf(cmd.validToKst)) else ps.setNull(19, java.sql.Types.DATE)
            ps.setArray(20, conn.createArrayOf("text", cmd.piiVaultRefs.toTypedArray()))
            ps.setArray(21, conn.createArrayOf("text", cmd.fieldKeyRefs.toTypedArray()))
            ps.setArray(22, conn.createArrayOf("text", cmd.blobKeyRefs.toTypedArray()))
            ps.setString(23, normBody)
            ps.setString(24, CanonicalJson.serialize(cmd.metadata))
            ps.setLong(25, nextSeq)
            ps.executeUpdate()
        }
        return cmd.recordId
    }

    internal fun revokeSourceRecordsInTx(conn: Connection, entityId: String, recordIds: Collection<UUID>) {
        if (recordIds.isEmpty()) return
        val sql = """
            SELECT record_id, source_kind, source_event_id, cited_event_ids, parent_record_id,
                   origin_taint, contract_id, party_id, thread_id, compartment_id, derived_wall_set,
                   ai_discoverable, security_fence_tags, authority_rank, occurred_at_utc, valid_to_kst,
                   pii_vault_refs, field_key_refs, blob_key_refs, body_text, metadata_json::text
            FROM core_memory.memory_source_record
            WHERE entity_id = ? AND record_id = ANY(?) AND valid_to_seq IS NULL AND doc_status <> 'REVOKED'
        """.trimIndent()
        val toRevoke = mutableListOf<MemorySourceRecordCommand>()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.setArray(2, conn.createArrayOf("uuid", recordIds.toTypedArray()))
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    @Suppress("UNCHECKED_CAST")
                    val cited = (rs.getArray("cited_event_ids")?.array as? Array<UUID>)?.toList() ?: emptyList()
                    @Suppress("UNCHECKED_CAST")
                    val derived = (rs.getArray("derived_wall_set")?.array as? Array<String>)?.toList() ?: emptyList()
                    @Suppress("UNCHECKED_CAST")
                    val fences = (rs.getArray("security_fence_tags")?.array as? Array<String>)?.toList() ?: emptyList()
                    @Suppress("UNCHECKED_CAST")
                    val piiRefs = (rs.getArray("pii_vault_refs")?.array as? Array<String>)?.toList() ?: emptyList()
                    @Suppress("UNCHECKED_CAST")
                    val fkeyRefs = (rs.getArray("field_key_refs")?.array as? Array<String>)?.toList() ?: emptyList()
                    @Suppress("UNCHECKED_CAST")
                    val bkeyRefs = (rs.getArray("blob_key_refs")?.array as? Array<String>)?.toList() ?: emptyList()
                    @Suppress("UNCHECKED_CAST")
                    val meta = CanonicalJson.mapper.readValue(rs.getString("metadata_json"), Map::class.java) as Map<String, Any?>
                    toRevoke.add(
                        MemorySourceRecordCommand(
                            recordId = rs.getObject("record_id") as UUID,
                            entityId = EntityId(entityId),
                            sourceKind = MemorySourceKind.valueOf(rs.getString("source_kind")),
                            sourceEventId = rs.getObject("source_event_id") as? UUID,
                            citedEventIds = cited,
                            parentRecordId = rs.getObject("parent_record_id") as? UUID,
                            originTaint = OriginTaint.valueOf(rs.getString("origin_taint")),
                            contractId = rs.getString("contract_id"),
                            partyId = rs.getString("party_id"),
                            threadId = rs.getString("thread_id"),
                            compartmentId = rs.getString("compartment_id"),
                            derivedWallSet = derived,
                            aiDiscoverable = rs.getBoolean("ai_discoverable"),
                            securityFenceTags = fences,
                            docStatus = MemoryDocStatus.REVOKED,
                            authorityRank = rs.getShort("authority_rank"),
                            occurredAtUtc = rs.getTimestamp("occurred_at_utc").toInstant(),
                            validToKst = rs.getDate("valid_to_kst")?.toLocalDate(),
                            piiVaultRefs = piiRefs,
                            fieldKeyRefs = fkeyRefs,
                            blobKeyRefs = bkeyRefs,
                            bodyText = rs.getString("body_text"),
                            metadata = meta + ("revoked_by_r2d" to true),
                        ),
                    )
                }
            }
        }
        for (cmd in toRevoke) {
            appendSourceRecordInTx(conn, cmd)
        }
    }

    /**
     * Portable SW01 JSONL export of Band-1 durable customer memory (ZERO brain.* internals; CS-016 clean).
     */
    fun exportSw01Jsonl(entityId: EntityId, nowUtc: Instant = Instant.now()): Sw01ExportBundle {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.isReadOnly = true
            conn.transactionIsolation = Connection.TRANSACTION_REPEATABLE_READ
            try {
                val excluded = collectPipaExcludedTokensInTx(conn, entityId.value)
                val lines = mutableListOf<String>()

                for (card in listOpenCardsInTx(conn, entityId.value).sortedWith(compareBy<PlaybookCardRecord> { it.validFromSeq }.thenBy { it.cardId })) {
                    if (card.sourceEventId != null && card.sourceEventId in excluded.redactedEventIds) continue
                    lines.add(
                        CanonicalJson.serialize(
                            linkedMapOf(
                                "record_kind" to "B3B_PLAYBOOK_CARD",
                                "card_id" to card.cardId,
                                "rule_code" to card.ruleCode,
                                "title_ko" to card.titleKo,
                                "tier" to card.tier.name,
                                "lifecycle_state" to card.lifecycleState.name,
                                "ratification_channel" to card.ratificationChannel.name,
                                "precedent_domain" to card.precedentDomain.name,
                                "compartment_ids" to card.compartmentIds,
                                "workflow_types" to card.workflowTypes,
                                "conflict_domain_tags" to card.conflictDomainTags,
                                "scope_filter" to card.scopeFilter,
                                "contract_bound" to card.contractBound.name,
                                "valid_from_kst" to card.validFromKst.toString(),
                                "valid_to_kst" to card.validToKst?.toString(),
                                "regime_tag" to card.regimeTag,
                                "review_by_date" to card.reviewByDate?.toString(),
                                "retires_terms" to card.retiresTerms,
                                "taint_verified_clean" to card.taintVerifiedClean,
                                "structured_predicate" to card.structuredPredicate,
                                "prose_rule_ko" to card.proseRuleKo,
                                "write_gate_lane" to card.writeGateLane.name,
                                "created_by_seat_id" to card.createdBySeatId,
                                "source_approval_act_id" to card.sourceApprovalActId?.toString(),
                                "source_event_id" to card.sourceEventId?.toString(),
                                "revoked_by_act_id" to card.revokedByActId?.toString(),
                                "valid_from_seq" to card.validFromSeq,
                            ),
                        ),
                    )
                }

                conn.prepareStatement(
                    """
                    SELECT term_id, alias_ko, canonical_term_ko, canonical_code, compartment_ids,
                           lifecycle_state, source_approval_act_id
                    FROM core_memory.b3b_glossary
                    WHERE entity_id = ? AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq ASC, term_id ASC
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            @Suppress("UNCHECKED_CAST")
                            val comps = (rs.getArray("compartment_ids").array as Array<String>).toList()
                            lines.add(
                                CanonicalJson.serialize(
                                    linkedMapOf(
                                        "record_kind" to "B3B_GLOSSARY",
                                        "term_id" to rs.getString("term_id"),
                                        "alias_ko" to rs.getString("alias_ko"),
                                        "canonical_term_ko" to rs.getString("canonical_term_ko"),
                                        "canonical_code" to rs.getString("canonical_code"),
                                        "compartment_ids" to comps,
                                        "lifecycle_state" to rs.getString("lifecycle_state"),
                                        "source_approval_act_id" to rs.getObject("source_approval_act_id")?.toString(),
                                    ),
                                ),
                            )
                        }
                    }
                }

                conn.prepareStatement(
                    """
                    SELECT dispute_id, compartment_id, contract_id, party_id, source_event_id, claim_channel,
                           origin_taint, signed_amount_minor, claimed_amount_minor, won_gap_minor,
                           unit_code, unit_scale, claim_summary_ko, disposition, rationale_code,
                           is_spot_override, signed_amendment_act_id, authority_act_id
                    FROM core_memory.card_5t_dispute
                    WHERE entity_id = ?
                    ORDER BY recorded_at_utc ASC, dispute_id ASC
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            val srcEv = rs.getObject("source_event_id") as? UUID
                            if (srcEv != null && srcEv in excluded.redactedEventIds) continue
                            lines.add(
                                CanonicalJson.serialize(
                                    linkedMapOf(
                                        "record_kind" to "CARD_5T_DISPUTE",
                                        "dispute_id" to rs.getObject("dispute_id").toString(),
                                        "compartment_id" to rs.getString("compartment_id"),
                                        "contract_id" to rs.getString("contract_id"),
                                        "party_id" to rs.getString("party_id"),
                                        "source_event_id" to srcEv?.toString(),
                                        "claim_channel" to rs.getString("claim_channel"),
                                        "origin_taint" to rs.getString("origin_taint"),
                                        "signed_amount_minor" to rs.getLong("signed_amount_minor"),
                                        "claimed_amount_minor" to rs.getLong("claimed_amount_minor"),
                                        "won_gap_minor" to rs.getLong("won_gap_minor"),
                                        "unit_code" to rs.getString("unit_code"),
                                        "unit_scale" to rs.getShort("unit_scale").toInt(),
                                        "claim_summary_ko" to rs.getString("claim_summary_ko"),
                                        "disposition" to rs.getString("disposition"),
                                        "rationale_code" to rs.getString("rationale_code"),
                                        "is_spot_override" to rs.getBoolean("is_spot_override"),
                                        "signed_amendment_act_id" to rs.getObject("signed_amendment_act_id")?.toString(),
                                        "authority_act_id" to rs.getObject("authority_act_id")?.toString(),
                                    ),
                                ),
                            )
                        }
                    }
                }

                val rawSources = mutableListOf<MemorySourceRecordCommand>()
                conn.prepareStatement(
                    """
                    SELECT record_id, source_kind, source_event_id, cited_event_ids, parent_record_id,
                           origin_taint, contract_id, party_id, thread_id, compartment_id, derived_wall_set,
                           ai_discoverable, security_fence_tags, doc_status, authority_rank, occurred_at_utc,
                           valid_to_kst, pii_vault_refs, field_key_refs, blob_key_refs, body_text, metadata_json::text
                    FROM core_memory.memory_source_record
                    WHERE entity_id = ? AND valid_to_seq IS NULL
                    ORDER BY occurred_at_utc ASC, record_id ASC
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            @Suppress("UNCHECKED_CAST")
                            val cited = (rs.getArray("cited_event_ids")?.array as? Array<UUID>)?.toList() ?: emptyList()
                            @Suppress("UNCHECKED_CAST")
                            val derived = (rs.getArray("derived_wall_set")?.array as? Array<String>)?.toList() ?: emptyList()
                            @Suppress("UNCHECKED_CAST")
                            val fences = (rs.getArray("security_fence_tags")?.array as? Array<String>)?.toList() ?: emptyList()
                            @Suppress("UNCHECKED_CAST")
                            val piiRefs = (rs.getArray("pii_vault_refs")?.array as? Array<String>)?.toList() ?: emptyList()
                            @Suppress("UNCHECKED_CAST")
                            val fkeyRefs = (rs.getArray("field_key_refs")?.array as? Array<String>)?.toList() ?: emptyList()
                            @Suppress("UNCHECKED_CAST")
                            val bkeyRefs = (rs.getArray("blob_key_refs")?.array as? Array<String>)?.toList() ?: emptyList()
                            @Suppress("UNCHECKED_CAST")
                            val meta = CanonicalJson.mapper.readValue(rs.getString("metadata_json"), Map::class.java) as Map<String, Any?>
                            rawSources.add(
                                MemorySourceRecordCommand(
                                    recordId = rs.getObject("record_id") as UUID,
                                    entityId = entityId,
                                    sourceKind = MemorySourceKind.valueOf(rs.getString("source_kind")),
                                    sourceEventId = rs.getObject("source_event_id") as? UUID,
                                    citedEventIds = cited,
                                    parentRecordId = rs.getObject("parent_record_id") as? UUID,
                                    originTaint = OriginTaint.valueOf(rs.getString("origin_taint")),
                                    contractId = rs.getString("contract_id"),
                                    partyId = rs.getString("party_id"),
                                    threadId = rs.getString("thread_id"),
                                    compartmentId = rs.getString("compartment_id"),
                                    derivedWallSet = derived,
                                    aiDiscoverable = rs.getBoolean("ai_discoverable"),
                                    securityFenceTags = fences,
                                    docStatus = MemoryDocStatus.valueOf(rs.getString("doc_status")),
                                    authorityRank = rs.getShort("authority_rank"),
                                    occurredAtUtc = rs.getTimestamp("occurred_at_utc").toInstant(),
                                    validToKst = rs.getDate("valid_to_kst")?.toLocalDate(),
                                    piiVaultRefs = piiRefs,
                                    fieldKeyRefs = fkeyRefs,
                                    blobKeyRefs = bkeyRefs,
                                    bodyText = rs.getString("body_text"),
                                    metadata = meta,
                                ),
                            )
                        }
                    }
                }

                val excludedRecordIds = linkedSetOf<UUID>()
                for (row in topologicalSortByParent(rawSources)) {
                    val parentExcluded = row.parentRecordId != null && row.parentRecordId in excludedRecordIds
                    if (parentExcluded || isExcludedByPipa(row.piiVaultRefs, row.fieldKeyRefs, row.blobKeyRefs, row.sourceEventId, row.citedEventIds, excluded)) {
                        excludedRecordIds.add(row.recordId)
                        continue
                    }
                    lines.add(
                        CanonicalJson.serialize(
                            linkedMapOf(
                                "record_kind" to "MEMORY_SOURCE_RECORD",
                                "record_id" to row.recordId.toString(),
                                "source_kind" to row.sourceKind.name,
                                "source_event_id" to row.sourceEventId?.toString(),
                                "cited_event_ids" to row.citedEventIds.map { it.toString() },
                                "parent_record_id" to row.parentRecordId?.toString(),
                                "origin_taint" to row.originTaint.name,
                                "contract_id" to row.contractId,
                                "party_id" to row.partyId,
                                "deal_thread_id" to row.threadId,
                                "compartment_id" to row.compartmentId,
                                "derived_wall_set" to row.derivedWallSet,
                                "ai_discoverable" to row.aiDiscoverable,
                                "security_fence_tags" to row.securityFenceTags,
                                "doc_status" to row.docStatus.name,
                                "authority_rank" to row.authorityRank.toInt(),
                                "occurred_at_utc" to row.occurredAtUtc.toString(),
                                "valid_to_kst" to row.validToKst?.toString(),
                                "pii_vault_refs" to row.piiVaultRefs,
                                "field_key_refs" to row.fieldKeyRefs,
                                "blob_key_refs" to row.blobKeyRefs,
                                "body_text" to row.bodyText,
                                "metadata" to row.metadata,
                            ),
                        ),
                    )
                }

                conn.commit()
                val sha = CanonicalJson.sha256Tagged(lines.joinToString("\n"))
                return Sw01ExportBundle(
                    entityId = entityId.value,
                    exportedAtUtc = nowUtc.toString(),
                    recordCount = lines.size,
                    contentSha256 = sha,
                    jsonlLines = lines,
                )
            } finally {
                runCatching { conn.isReadOnly = false }
            }
        }
    }

    fun importSw01Jsonl(targetEntityId: EntityId, bundle: Sw01ExportBundle): Sw01ImportReport {
        if (bundle.schemaVersion != "SW01MemoryExportV1") {
            throw Layer0Error("ERR_SW01_SCHEMA_INVALID", "Unsupported SW01 schema: ${bundle.schemaVersion}")
        }
        val computedSha = CanonicalJson.sha256Tagged(bundle.jsonlLines.joinToString("\n"))
        if (computedSha != bundle.contentSha256 || bundle.recordCount != bundle.jsonlLines.size) {
            throw Layer0Error("ERR_SW01_CHECKSUM_MISMATCH", "SW01 JSONL integrity checksum or count mismatch")
        }

        val parsed = bundle.jsonlLines.map { line ->
            val tree = CanonicalJson.mapper.readTree(line)
            CanonicalJson.assertNoFloats(tree, "sw01")
            @Suppress("UNCHECKED_CAST")
            val map = CanonicalJson.mapper.convertValue(tree, Map::class.java) as Map<String, Any?>
            ProviderStateGuard.assertNoProviderManagedState(map, "sw01")
            CanonicalJson.assertNoSurveillanceKeys(map, "sw01")
            map
        }
        // Import non-retiring / older cards before newer retiring cards to preserve historical Band-1 state cleanly.
        val sortedParsed = parsed.sortedWith(
            compareBy<Map<String, Any?>> { it["record_kind"]?.toString() != "B3B_PLAYBOOK_CARD" }
                .thenBy { (it["valid_from_seq"] as? Number)?.toLong() ?: Long.MAX_VALUE }
                .thenBy { toStringList(it["retires_terms"]).isNotEmpty() },
        )

        var cards = 0
        var glossary = 0
        var disputes = 0
        var sources = 0

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                for (map in sortedParsed) {
                    when (map["record_kind"]?.toString()) {
                        "B3B_PLAYBOOK_CARD" -> {
                            val srcAct = (map["source_approval_act_id"] as? String)?.let { UUID.fromString(it) }
                            val revAct = (map["revoked_by_act_id"] as? String)?.let { UUID.fromString(it) }
                            val srcActValid = srcAct != null && t3CommittedActExists(conn, targetEntityId.value, srcAct)
                            val revActValid = revAct != null && t3CommittedActExists(conn, targetEntityId.value, revAct)
                            val rawChannel = RatificationChannel.valueOf(map["ratification_channel"].toString())
                            val rawState = PlaybookLifecycleState.valueOf(map["lifecycle_state"].toString())

                            // Never silently promote an unverified B-07 one-tap precedent into an active formal policy across entities.
                            val (effChannel, effState) = if (rawChannel == RatificationChannel.APPROVAL_CARD_ONETAP && !srcActValid) {
                                val quarantinedState = if (rawState == PlaybookLifecycleState.ACTIVE_RATIFIED) {
                                    PlaybookLifecycleState.STAGED_UNVERIFIED
                                } else {
                                    rawState
                                }
                                RatificationChannel.FORMAL_POLICY_APPROVAL to quarantinedState
                            } else {
                                rawChannel to rawState
                            }
                            @Suppress("UNCHECKED_CAST")
                            val scopeMap = (map["scope_filter"] as? Map<String, Any?>) ?: emptyMap()
                            @Suppress("UNCHECKED_CAST")
                            val predMap = map["structured_predicate"] as? Map<String, Any?>
                            appendPlaybookCardInTx(
                                conn,
                                PlaybookCardCommand(
                                    cardId = map["card_id"].toString(),
                                    entityId = targetEntityId,
                                    ruleCode = map["rule_code"].toString(),
                                    titleKo = map["title_ko"].toString(),
                                    tier = PlaybookTier.valueOf(map["tier"].toString()),
                                    lifecycleState = effState,
                                    ratificationChannel = effChannel,
                                    precedentDomain = PrecedentDomain.valueOf(map["precedent_domain"].toString()),
                                    compartmentIds = toStringList(map["compartment_ids"]),
                                    workflowTypes = toStringList(map["workflow_types"]),
                                    conflictDomainTags = toStringList(map["conflict_domain_tags"]),
                                    scopeFilter = scopeMap,
                                    contractBound = ContractBound.valueOf(map["contract_bound"].toString()),
                                    validFromKst = LocalDate.parse(map["valid_from_kst"].toString()),
                                    validToKst = (map["valid_to_kst"] as? String)?.let { LocalDate.parse(it) },
                                    regimeTag = map["regime_tag"] as? String,
                                    reviewByDate = (map["review_by_date"] as? String)?.let { LocalDate.parse(it) },
                                    retiresTerms = toStringList(map["retires_terms"]),
                                    taintVerifiedClean = (map["taint_verified_clean"] as? Boolean ?: false) && effState != PlaybookLifecycleState.STAGED_UNVERIFIED,
                                    structuredPredicate = predMap,
                                    proseRuleKo = map["prose_rule_ko"].toString(),
                                    writeGateLane = WriteGateLane.valueOf(map["write_gate_lane"].toString()),
                                    createdBySeatId = map["created_by_seat_id"] as? String,
                                    sourceApprovalActId = if (srcActValid) srcAct else null,
                                    sourceEventId = (map["source_event_id"] as? String)?.let { UUID.fromString(it) },
                                    revokedByActId = if (revActValid) revAct else null,
                                ),
                                enforceRetiredTermWriteGuard = false,
                            )
                            cards++
                        }
                        "B3B_GLOSSARY" -> {
                            val srcAct = (map["source_approval_act_id"] as? String)?.let { UUID.fromString(it) }
                            val srcActValid = srcAct != null && t3CommittedActExists(conn, targetEntityId.value, srcAct)
                            upsertGlossaryTermInTx(
                                conn,
                                GlossaryTermCommand(
                                    entityId = targetEntityId,
                                    termId = map["term_id"].toString(),
                                    aliasKo = map["alias_ko"].toString(),
                                    canonicalTermKo = map["canonical_term_ko"].toString(),
                                    canonicalCode = map["canonical_code"] as? String,
                                    compartmentIds = toStringList(map["compartment_ids"]),
                                    lifecycleState = map["lifecycle_state"].toString(),
                                    sourceApprovalActId = if (srcActValid) srcAct else null,
                                ),
                            )
                            glossary++
                        }
                        "CARD_5T_DISPUTE" -> {
                            val origId = map["dispute_id"].toString()
                            val deterministicId = UUID.nameUUIDFromBytes(
                                "card5t:${targetEntityId.value}:$origId".toByteArray(StandardCharsets.UTF_8),
                            )
                            val signedAct = (map["signed_amendment_act_id"] as? String)?.let { UUID.fromString(it) }
                            val authAct = (map["authority_act_id"] as? String)?.let { UUID.fromString(it) }
                            val rawSpotOverride = map["is_spot_override"] as? Boolean ?: false
                            val channel = SourceChannel.parseStrict(
                                map["claim_channel"].toString(),
                                OriginTaint.valueOf(map["origin_taint"].toString()),
                            )
                            val signedActValid = signedAct != null &&
                                channel.originTaint != OriginTaint.EXTERNAL_UNTRUSTED &&
                                t3CommittedActExists(
                                    conn,
                                    targetEntityId.value,
                                    signedAct,
                                    requiredLane = if (rawSpotOverride) "5D" else null,
                                )
                            val authActValid = authAct != null && t3CommittedActExists(conn, targetEntityId.value, authAct)
                            val disp = Card5tDisposition.valueOf(map["disposition"].toString())
                            val safeDisp = if (disp == Card5tDisposition.HONOR_AS_SIGNED_AMENDMENT && !signedActValid) {
                                Card5tDisposition.DISPUTE_HOLD_SETTLEMENT
                            } else {
                                disp
                            }
                            val summary = CanonicalJson.normalizeNfc(map["claim_summary_ko"].toString()).trim()
                            RawPiiGuard.assertNoRawClass0Pii(summary, "sw01.card_5t_dispute.claim_summary_ko")
                            val inserted = conn.prepareStatement(
                                """
                                INSERT INTO core_memory.card_5t_dispute (
                                    dispute_id, entity_id, compartment_id, contract_id, party_id, source_event_id,
                                    claim_channel, origin_taint, signed_amount_minor, claimed_amount_minor, won_gap_minor,
                                    unit_code, unit_scale, claim_summary_ko, disposition, rationale_code,
                                    is_spot_override, signed_amendment_act_id, authority_act_id
                                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                                ON CONFLICT (dispute_id) DO NOTHING
                                """.trimIndent(),
                            ).use { ps ->
                                ps.setObject(1, deterministicId)
                                ps.setString(2, targetEntityId.value)
                                ps.setString(3, CanonicalJson.normalizeNfc(map["compartment_id"].toString()))
                                ps.setString(4, CanonicalJson.normalizeNfc(map["contract_id"].toString()))
                                ps.setString(5, CanonicalJson.normalizeNfc(map["party_id"].toString()))
                                val srcEv = (map["source_event_id"] as? String)?.let { UUID.fromString(it) }
                                if (srcEv != null) ps.setObject(6, srcEv) else ps.setNull(6, java.sql.Types.OTHER)
                                ps.setString(7, channel.name)
                                ps.setString(8, channel.originTaint.name)
                                ps.setLong(9, (map["signed_amount_minor"] as Number).toLong())
                                ps.setLong(10, (map["claimed_amount_minor"] as Number).toLong())
                                ps.setLong(11, (map["won_gap_minor"] as Number).toLong())
                                ps.setString(12, map["unit_code"].toString())
                                ps.setShort(13, (map["unit_scale"] as Number).toShort())
                                ps.setString(14, summary)
                                ps.setString(15, safeDisp.name)
                                ps.setString(16, (map["rationale_code"] as? String)?.let { CanonicalJson.normalizeNfc(it) })
                                ps.setBoolean(17, rawSpotOverride && signedActValid)
                                if (signedActValid) ps.setObject(18, signedAct) else ps.setNull(18, java.sql.Types.OTHER)
                                if (authActValid) ps.setObject(19, authAct) else ps.setNull(19, java.sql.Types.OTHER)
                                ps.executeUpdate()
                            }
                            if (inserted == 1) disputes++
                        }
                        "MEMORY_SOURCE_RECORD" -> {
                            @Suppress("UNCHECKED_CAST")
                            val meta = (map["metadata"] as? Map<String, Any?>) ?: emptyMap()
                            appendSourceRecordInTx(
                                conn,
                                MemorySourceRecordCommand(
                                    recordId = UUID.fromString(map["record_id"].toString()),
                                    entityId = targetEntityId,
                                    sourceKind = MemorySourceKind.valueOf(map["source_kind"].toString()),
                                    sourceEventId = (map["source_event_id"] as? String)?.let { UUID.fromString(it) },
                                    citedEventIds = toStringList(map["cited_event_ids"]).map { UUID.fromString(it) },
                                    parentRecordId = (map["parent_record_id"] as? String)?.let { UUID.fromString(it) },
                                    originTaint = OriginTaint.valueOf(map["origin_taint"].toString()),
                                    contractId = map["contract_id"] as? String,
                                    partyId = map["party_id"] as? String,
                                    threadId = map["deal_thread_id"] as? String,
                                    compartmentId = map["compartment_id"].toString(),
                                    derivedWallSet = toStringList(map["derived_wall_set"]),
                                    aiDiscoverable = map["ai_discoverable"] as? Boolean ?: true,
                                    securityFenceTags = toStringList(map["security_fence_tags"]),
                                    docStatus = MemoryDocStatus.valueOf(map["doc_status"].toString()),
                                    authorityRank = (map["authority_rank"] as Number).toShort(),
                                    occurredAtUtc = Instant.parse(map["occurred_at_utc"].toString()),
                                    validToKst = (map["valid_to_kst"] as? String)?.let { LocalDate.parse(it) },
                                    piiVaultRefs = toStringList(map["pii_vault_refs"]),
                                    fieldKeyRefs = toStringList(map["field_key_refs"]),
                                    blobKeyRefs = toStringList(map["blob_key_refs"]),
                                    bodyText = map["body_text"].toString(),
                                    metadata = meta,
                                ),
                            )
                            sources++
                        }
                        else -> throw Layer0Error("ERR_SW01_UNKNOWN_RECORD_KIND", "Unknown SW01 record_kind: ${map["record_kind"]}")
                    }
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return Sw01ImportReport(
            targetEntityId = targetEntityId.value,
            importedPlaybookCards = cards,
            importedGlossaryTerms = glossary,
            importedCard5tDisputes = disputes,
            importedSourceRecords = sources,
            verifiedContentSha256 = computedSha,
        )
    }

    internal data class PipaExclusionSet(
        val fieldKeyTokens: Set<String>,
        val personPiiTokens: Set<String>,
        val blobKeyTokens: Set<String>,
        val separatedStorageTokens: Set<String>,
        val redactedEventIds: Set<UUID>,
        val fieldKeyEventIds: Set<UUID>,
        val personPiiEventIds: Set<UUID>,
        val blobKeyEventIds: Set<UUID>,
        val separatedEventIds: Set<UUID>,
    ) {
        val allExcludedTokens: Set<String> = fieldKeyTokens + personPiiTokens + blobKeyTokens + separatedStorageTokens
    }

    internal fun collectPipaExcludedTokensInTx(conn: Connection, entityId: String): PipaExclusionSet {
        val fieldKeys = linkedSetOf<String>()
        val personPiis = linkedSetOf<String>()
        val blobKeys = linkedSetOf<String>()
        val separated = linkedSetOf<String>()
        val redactedEvents = linkedSetOf<UUID>()
        val fieldKeyEvents = linkedSetOf<UUID>()
        val personPiiEvents = linkedSetOf<UUID>()
        val blobKeyEvents = linkedSetOf<UUID>()
        val separatedEvents = linkedSetOf<UUID>()

        // CS-016: Exclude FIELD_KEY alongside PERSON_PII and BLOB_KEY deletion certificates.
        conn.prepareStatement(
            """
            SELECT target_kind, token_id
            FROM pii_vault.deletion_certificate
            WHERE entity_id = ? AND target_kind IN ('FIELD_KEY', 'PERSON_PII', 'BLOB_KEY')
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val tok = rs.getString("token_id")
                    when (rs.getString("target_kind")) {
                        "FIELD_KEY" -> fieldKeys.add(tok)
                        "PERSON_PII" -> personPiis.add(tok)
                        "BLOB_KEY" -> blobKeys.add(tok)
                    }
                }
            }
        }

        // PIPA §21 SEPARATED_STORAGE (분리보관) refs across both person_pii and dek.
        conn.prepareStatement(
            "SELECT pii_token_id FROM pii_vault.person_pii WHERE entity_id = ? AND vault_state = 'SEPARATED_STORAGE'",
        ).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs -> while (rs.next()) separated.add(rs.getString(1)) }
        }
        conn.prepareStatement(
            "SELECT key_token_id, key_kind, target_id FROM pii_vault.dek WHERE entity_id = ? AND vault_state = 'SEPARATED_STORAGE'",
        ).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    separated.add(rs.getString("key_token_id"))
                    if (rs.getString("key_kind") == "FIELD_KEY") {
                        (rs.getObject("target_id") as? UUID)?.let {
                            redactedEvents.add(it)
                            separatedEvents.add(it)
                        }
                    }
                }
            }
        }

        conn.prepareStatement(
            "SELECT target_ref FROM public.event WHERE entity_id = ? AND record_type = 'sys.field_redaction' AND target_ref IS NOT NULL",
        ).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val evId = rs.getObject(1) as UUID
                    redactedEvents.add(evId)
                    fieldKeyEvents.add(evId)
                }
            }
        }

        // Scan public.event.text_envelopes_json for shredded FIELD_KEY key_token_id or erased PERSON_PII pii_subject_tokens.
        val allExcluded = fieldKeys + personPiis + blobKeys + separated
        if (allExcluded.isNotEmpty()) {
            conn.prepareStatement(
                "SELECT event_id, text_envelopes_json::text FROM public.event WHERE entity_id = ? AND text_envelopes_json <> '{}'::jsonb",
            ).use { ps ->
                ps.setString(1, entityId)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        val evId = rs.getObject("event_id") as UUID
                        val tree = CanonicalJson.mapper.readTree(rs.getString("text_envelopes_json"))
                        if (tree.isObject) {
                            tree.elements().forEachRemaining { env ->
                                val keyTok = env.get("key_token_id")?.asText()
                                if (keyTok != null) {
                                    if (keyTok in fieldKeys) {
                                        redactedEvents.add(evId)
                                        fieldKeyEvents.add(evId)
                                    }
                                    if (keyTok in separated) {
                                        redactedEvents.add(evId)
                                        separatedEvents.add(evId)
                                    }
                                }
                                val subjArr = env.get("pii_subject_tokens")
                                if (subjArr != null && subjArr.isArray) {
                                    for (subjNode in subjArr) {
                                        val sTok = subjNode.asText()
                                        if (sTok in personPiis) {
                                            redactedEvents.add(evId)
                                            personPiiEvents.add(evId)
                                        }
                                        if (sTok in separated) {
                                            redactedEvents.add(evId)
                                            separatedEvents.add(evId)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        val allBlobExcluded = (blobKeys + separated).toTypedArray()
        val allPiiExcluded = (personPiis + separated).toTypedArray()
        if (allBlobExcluded.isNotEmpty() || allPiiExcluded.isNotEmpty()) {
            conn.prepareStatement(
                """
                SELECT linked_event_id, encryption_key_token_id, pii_vault_refs
                FROM public.evidence_object
                WHERE entity_id = ? AND linked_event_id IS NOT NULL
                  AND (encryption_key_token_id = ANY(?) OR pii_vault_refs && ?)
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId)
                ps.setArray(2, conn.createArrayOf("text", allBlobExcluded))
                ps.setArray(3, conn.createArrayOf("text", allPiiExcluded))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        val evId = rs.getObject("linked_event_id") as UUID
                        val encTok = rs.getString("encryption_key_token_id")
                        @Suppress("UNCHECKED_CAST")
                        val pRefs = (rs.getArray("pii_vault_refs")?.array as? Array<String>)?.toList() ?: emptyList()
                        redactedEvents.add(evId)
                        if (encTok in blobKeys) blobKeyEvents.add(evId)
                        if (encTok in separated || pRefs.any { it in separated }) separatedEvents.add(evId)
                        if (pRefs.any { it in personPiis }) personPiiEvents.add(evId)
                    }
                }
            }
        }

        return PipaExclusionSet(
            fieldKeyTokens = fieldKeys,
            personPiiTokens = personPiis,
            blobKeyTokens = blobKeys,
            separatedStorageTokens = separated,
            redactedEventIds = redactedEvents,
            fieldKeyEventIds = fieldKeyEvents,
            personPiiEventIds = personPiiEvents,
            blobKeyEventIds = blobKeyEvents,
            separatedEventIds = separatedEvents,
        )
    }

    internal fun isExcludedByPipa(
        piiVaultRefs: List<String>,
        fieldKeyRefs: List<String>,
        blobKeyRefs: List<String>,
        sourceEventId: UUID?,
        citedEventIds: List<UUID>,
        ex: PipaExclusionSet,
    ): Boolean {
        val allRefs = piiVaultRefs + fieldKeyRefs + blobKeyRefs
        if (allRefs.any { it in ex.allExcludedTokens }) return true
        if (sourceEventId != null && sourceEventId in ex.redactedEventIds) return true
        if (citedEventIds.any { it in ex.redactedEventIds }) return true
        return false
    }

    internal fun loadOpenCardInTx(conn: Connection, entityId: String, cardId: String): PlaybookCardRecord? {
        val sql = """
            SELECT row_id, card_id, entity_id, rule_code, title_ko, tier, lifecycle_state,
                   ratification_channel, precedent_domain, compartment_ids, workflow_types,
                   conflict_domain_tags, scope_filter_json::text, contract_bound, valid_from_kst,
                   valid_to_kst, regime_tag, review_by_date, retires_terms, taint_verified_clean,
                   structured_predicate::text, prose_rule_ko, write_gate_lane, created_by_seat_id,
                   source_approval_act_id, source_event_id, revoked_by_act_id, valid_from_seq, valid_to_seq
            FROM core_memory.b3b_playbook_card
            WHERE entity_id = ? AND card_id = ? AND valid_to_seq IS NULL
            LIMIT 1
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, cardId)
            ps.executeQuery().use { rs ->
                return if (rs.next()) mapPlaybookCard(rs) else null
            }
        }
    }

    internal fun listOpenCardsInTx(conn: Connection, entityId: String): List<PlaybookCardRecord> {
        val sql = """
            SELECT row_id, card_id, entity_id, rule_code, title_ko, tier, lifecycle_state,
                   ratification_channel, precedent_domain, compartment_ids, workflow_types,
                   conflict_domain_tags, scope_filter_json::text, contract_bound, valid_from_kst,
                   valid_to_kst, regime_tag, review_by_date, retires_terms, taint_verified_clean,
                   structured_predicate::text, prose_rule_ko, write_gate_lane, created_by_seat_id,
                   source_approval_act_id, source_event_id, revoked_by_act_id, valid_from_seq, valid_to_seq
            FROM core_memory.b3b_playbook_card
            WHERE entity_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq ASC
        """.trimIndent()
        val out = mutableListOf<PlaybookCardRecord>()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.executeQuery().use { rs ->
                while (rs.next()) out.add(mapPlaybookCard(rs))
            }
        }
        return out
    }

    private fun mapPlaybookCard(rs: java.sql.ResultSet): PlaybookCardRecord {
        @Suppress("UNCHECKED_CAST")
        val comps = (rs.getArray("compartment_ids")?.array as? Array<String>)?.toList() ?: emptyList()
        @Suppress("UNCHECKED_CAST")
        val wfs = (rs.getArray("workflow_types")?.array as? Array<String>)?.toList() ?: emptyList()
        @Suppress("UNCHECKED_CAST")
        val conflicts = (rs.getArray("conflict_domain_tags")?.array as? Array<String>)?.toList() ?: emptyList()
        @Suppress("UNCHECKED_CAST")
        val retires = (rs.getArray("retires_terms")?.array as? Array<String>)?.toList() ?: emptyList()
        @Suppress("UNCHECKED_CAST")
        val scope = CanonicalJson.mapper.readValue(rs.getString("scope_filter_json"), Map::class.java) as Map<String, Any?>
        val predRaw = rs.getString("structured_predicate")
        @Suppress("UNCHECKED_CAST")
        val pred = if (predRaw != null) CanonicalJson.mapper.readValue(predRaw, Map::class.java) as Map<String, Any?> else null
        return PlaybookCardRecord(
            rowId = rs.getObject("row_id") as UUID,
            cardId = rs.getString("card_id"),
            entityId = rs.getString("entity_id"),
            ruleCode = rs.getString("rule_code"),
            titleKo = rs.getString("title_ko"),
            tier = PlaybookTier.valueOf(rs.getString("tier")),
            lifecycleState = PlaybookLifecycleState.valueOf(rs.getString("lifecycle_state")),
            ratificationChannel = RatificationChannel.valueOf(rs.getString("ratification_channel")),
            precedentDomain = PrecedentDomain.valueOf(rs.getString("precedent_domain")),
            compartmentIds = comps,
            workflowTypes = wfs,
            conflictDomainTags = conflicts,
            scopeFilter = scope,
            contractBound = ContractBound.valueOf(rs.getString("contract_bound")),
            validFromKst = rs.getDate("valid_from_kst").toLocalDate(),
            validToKst = rs.getDate("valid_to_kst")?.toLocalDate(),
            regimeTag = rs.getString("regime_tag"),
            reviewByDate = rs.getDate("review_by_date")?.toLocalDate(),
            retiresTerms = retires,
            taintVerifiedClean = rs.getBoolean("taint_verified_clean"),
            structuredPredicate = pred,
            proseRuleKo = rs.getString("prose_rule_ko"),
            writeGateLane = WriteGateLane.valueOf(rs.getString("write_gate_lane")),
            createdBySeatId = rs.getString("created_by_seat_id"),
            sourceApprovalActId = rs.getObject("source_approval_act_id") as? UUID,
            sourceEventId = rs.getObject("source_event_id") as? UUID,
            revokedByActId = rs.getObject("revoked_by_act_id") as? UUID,
            validFromSeq = rs.getLong("valid_from_seq"),
            validToSeq = (rs.getObject("valid_to_seq") as? Number)?.toLong(),
        )
    }

    private fun revokeCardInBrainIfPresent(
        conn: Connection,
        entityId: String,
        cardId: String,
        newStatus: String = "REVOKED",
    ): Int {
        val brainExists = conn.prepareStatement("SELECT to_regclass('brain.memory_docs') IS NOT NULL").use { ps ->
            ps.executeQuery().use { rs -> rs.next(); rs.getBoolean(1) }
        }
        if (!brainExists) return 0
        val docIds = mutableListOf<UUID>()
        conn.prepareStatement(
            "UPDATE brain.memory_docs SET doc_status = ? WHERE entity_id = ? AND source_kind = 'PLAYBOOK_CARD' AND source_card_id = ? RETURNING doc_id",
        ).use { ps ->
            ps.setString(1, newStatus)
            ps.setString(2, entityId)
            ps.setString(3, cardId)
            ps.executeQuery().use { rs -> while (rs.next()) docIds.add(rs.getObject(1) as UUID) }
        }
        if (docIds.isEmpty()) return 0
        return conn.prepareStatement("DELETE FROM brain.memory_embeddings WHERE entity_id = ? AND doc_id = ANY(?)").use { ps ->
            ps.setString(1, entityId)
            ps.setArray(2, conn.createArrayOf("uuid", docIds.toTypedArray()))
            ps.executeUpdate()
        }
    }

    private fun findEventsCitingCard(conn: Connection, entityId: String, cardId: String): List<UUID> {
        val out = mutableListOf<UUID>()
        val escaped = ExactCodeTokenizer.escapeLikePattern(cardId)
        conn.prepareStatement(
            """
            SELECT event_id FROM public.event
            WHERE entity_id = ? AND context_provenance_json IS NOT NULL
              AND context_provenance_json::text LIKE ? ESCAPE '\'
            ORDER BY recorded_seq ASC
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, "%\"$escaped\"%")
            ps.executeQuery().use { rs -> while (rs.next()) out.add(rs.getObject(1) as UUID) }
        }
        return out
    }

    internal fun t3CommittedActExists(
        conn: Connection,
        entityId: String,
        actId: UUID,
        requiredLane: String? = null,
    ): Boolean {
        val sql = if (requiredLane != null) {
            "SELECT 1 FROM t3.sealed_act WHERE entity_id = ? AND act_id = ? AND outcome = 'COMMITTED' AND ui_lane_label = ?"
        } else {
            "SELECT 1 FROM t3.sealed_act WHERE entity_id = ? AND act_id = ? AND outcome = 'COMMITTED'"
        }
        return conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.setObject(2, actId)
            if (requiredLane != null) ps.setString(3, requiredLane)
            ps.executeQuery().use { rs -> rs.next() }
        }
    }

    private fun topologicalSortByParent(rows: List<MemorySourceRecordCommand>): List<MemorySourceRecordCommand> {
        val byId = rows.associateBy { it.recordId }
        val visited = hashSetOf<UUID>()
        val out = ArrayList<MemorySourceRecordCommand>(rows.size)
        fun visit(row: MemorySourceRecordCommand) {
            if (!visited.add(row.recordId)) return
            val parent = row.parentRecordId?.let { byId[it] }
            if (parent != null) visit(parent)
            out.add(row)
        }
        for (r in rows) visit(r)
        return out
    }

    private fun toStringList(value: Any?): List<String> = when (value) {
        is Iterable<*> -> value.mapNotNull { it?.toString() }
        is Array<*> -> value.mapNotNull { it?.toString() }
        else -> emptyList()
    }
}
