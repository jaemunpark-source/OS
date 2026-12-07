package kr.ai.os.approval

import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.PeriodId
import kr.ai.os.core.TaintEnvelope
import java.sql.Connection
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.util.TreeMap
import java.util.UUID

internal data class LockedChainHead(
    val entityId: String,
    val chainId: String,
    var timelineEpoch: Long,
    var policyEpoch: Long,
    var lastRecordedSeq: Long,
    var lastT3Seq: Long,
    var lastRecordedAt: Instant,
    var lastEntrySha256: String,
    var forkHalted: Boolean,
)

/**
 * Transactional Layer-0 `t3.sealed_act` + `public.event`/`ledger_leg` helper that keeps 100%
 * hash-chain, WYSIWYS, and ZK-leaf parity with `:core-layer0` `WriteGate.verifyEntityAudit()`.
 */
internal object T3AtomicHelper {
    fun lockChainHead(conn: Connection, entityId: String, chainId: String = "default"): LockedChainHead {
        conn.prepareStatement("SELECT pg_advisory_xact_lock(?)").use { ps ->
            ps.setLong(1, CanonicalJson.advisoryKeyInt64("ENTITY_CHAIN", "$entityId:$chainId"))
            ps.execute()
        }
        conn.prepareStatement(
            "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,?) ON CONFLICT (entity_id, chain_id) DO NOTHING",
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, chainId)
            ps.executeUpdate()
        }
        conn.prepareStatement(
            "SELECT * FROM t3.entity_chain_head WHERE entity_id = ? AND chain_id = ? FOR UPDATE",
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, chainId)
            ps.executeQuery().use { rs ->
                rs.next()
                val head = LockedChainHead(
                    entityId = rs.getString("entity_id"),
                    chainId = rs.getString("chain_id"),
                    timelineEpoch = rs.getLong("timeline_epoch"),
                    policyEpoch = rs.getLong("policy_epoch"),
                    lastRecordedSeq = rs.getLong("last_recorded_seq"),
                    lastT3Seq = rs.getLong("last_t3_seq"),
                    lastRecordedAt = rs.getTimestamp("last_recorded_at").toInstant(),
                    lastEntrySha256 = rs.getString("last_entry_sha256"),
                    forkHalted = rs.getBoolean("fork_halted"),
                )
                if (head.forkHalted) {
                    throw Layer0Error("ERR_CHAIN_FORK_HALTED", "Entity chain $entityId:$chainId is fork-halted")
                }
                return head
            }
        }
    }

    fun persistChainHead(conn: Connection, head: LockedChainHead) {
        conn.prepareStatement(
            """
            UPDATE t3.entity_chain_head
            SET timeline_epoch = ?, policy_epoch = ?, last_recorded_seq = ?, last_t3_seq = ?,
                last_recorded_at = ?, last_entry_sha256 = ?, fork_halted = ?
            WHERE entity_id = ? AND chain_id = ?
            """.trimIndent(),
        ).use { ps ->
            ps.setLong(1, head.timelineEpoch)
            ps.setLong(2, head.policyEpoch)
            ps.setLong(3, head.lastRecordedSeq)
            ps.setLong(4, head.lastT3Seq)
            ps.setTimestamp(5, Timestamp.from(head.lastRecordedAt))
            ps.setString(6, head.lastEntrySha256)
            ps.setBoolean(7, head.forkHalted)
            ps.setString(8, head.entityId)
            ps.setString(9, head.chainId)
            ps.executeUpdate()
        }
    }

    fun dbClockNow(conn: Connection): Instant =
        conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
            ps.executeQuery().use { rs ->
                rs.next()
                rs.getTimestamp(1).toInstant()
            }
        }

    fun clampMonotonicNow(requested: Instant?, dbNow: Instant, prevRecordedAt: Instant): Instant {
        val raw = requested ?: dbNow
        val trunc = Instant.ofEpochSecond(raw.epochSecond, (raw.nano / 1_000) * 1_000L)
        return if (trunc.isBefore(prevRecordedAt)) prevRecordedAt else trunc
    }

    fun assertPeriodProvisioned(conn: Connection, period: PeriodId) {
        conn.prepareStatement("SELECT public.fn_period_partitions_provisioned(?)").use { ps ->
            ps.setString(1, period.value)
            ps.executeQuery().use { rs ->
                rs.next()
                if (!rs.getBoolean(1)) {
                    throw Layer0Error(
                        "ERR_PERIOD_PARTITION_NOT_PROVISIONED",
                        "Attributed period '${period.value}' has no pre-provisioned partitions",
                    )
                }
            }
        }
    }

    data class VerifiedSeatInfo(
        val principalKeyId: String,
        val compartments: Set<String>,
        val holdingType: String,
        val seatCode: String,
        val roleTags: Set<String>,
        val parentEdgesJson: String,
    )

    fun verifyActiveHumanSeat(conn: Connection, entityId: EntityId, actor: ActorRef, effNow: Instant): Pair<String, Set<String>> {
        val info = verifyActiveHumanSeatInfo(conn, entityId, actor, effNow)
        return info.principalKeyId to info.compartments
    }

    fun verifyActiveHumanSeatInfo(conn: Connection, entityId: EntityId, actor: ActorRef, effNow: Instant): VerifiedSeatInfo {
        if (actor.actorKind != ActorKind.HUMAN) {
            throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "Only active human seats may perform binding approvals")
        }
        val seatId = actor.seatId?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Human actor missing seat_id")
        val personTok = actor.personTokenId?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Human actor missing person_token_id")

        var seatStatus = "MISSING"
        var compartments = emptySet<String>()
        var seatCode = ""
        var roleTags = emptySet<String>()
        var parentEdgesJson = "[]"
        conn.prepareStatement(
            """
            SELECT status, compartment_ids, seat_code, role_tags, parent_edges_json::text
            FROM public.t1_org_seat
            WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, seatId)
            ps.executeQuery().use { rs ->
                if (rs.next()) {
                    seatStatus = rs.getString("status")
                    @Suppress("UNCHECKED_CAST")
                    compartments = (rs.getArray("compartment_ids")?.array as? Array<String>)?.toSet() ?: emptySet()
                    seatCode = rs.getString("seat_code") ?: ""
                    @Suppress("UNCHECKED_CAST")
                    roleTags = (rs.getArray("role_tags")?.array as? Array<String>)?.toSet() ?: emptySet()
                    parentEdgesJson = rs.getString("parent_edges_json") ?: "[]"
                }
            }
        }
        if (seatStatus != "ACTIVE") {
            throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Seat '$seatId' status=$seatStatus")
        }

        conn.prepareStatement(
            """
            SELECT principal_key_id, holding_type, effective_from_utc, valid_to_utc
            FROM public.t1_seat_holding
            WHERE entity_id = ? AND seat_id = ? AND person_token_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, seatId)
            ps.setString(3, personTok)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "No active holding for $seatId/$personTok")
                }
                val dbPrincipal = rs.getString("principal_key_id")
                val holdingType = rs.getString("holding_type") ?: "PRIMARY"
                if (actor.principalKeyId != null && actor.principalKeyId != dbPrincipal) {
                    throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "principal_key_id mismatch on $seatId")
                }
                val effFrom = rs.getTimestamp("effective_from_utc").toInstant()
                val validTo = rs.getTimestamp("valid_to_utc")?.toInstant()
                if (effNow.isBefore(effFrom) || (validTo != null && effNow.isAfter(validTo))) {
                    throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Holding outside effective window on $seatId")
                }
                return VerifiedSeatInfo(
                    principalKeyId = dbPrincipal,
                    compartments = compartments,
                    holdingType = holdingType,
                    seatCode = seatCode,
                    roleTags = roleTags,
                    parentEdgesJson = parentEdgesJson,
                )
            }
        }
    }

    fun assertBalancedLegs(legs: List<LedgerLegInput>) {
        if (legs.isEmpty()) return
        val txnSums = linkedMapOf<String, Long>()
        val funcSums = linkedMapOf<String, Long>()
        for (leg in legs) {
            if (leg.resourceClass == "INVENTORY_LOT" && leg.bookId != "PHYSICAL") {
                throw Layer0Error("ERR_INVENTORY_MUST_USE_PHYSICAL_BOOK", "INVENTORY_LOT requires book_id='PHYSICAL'")
            }
            val tk = "${leg.bookId}|${leg.resourceClass}|${leg.itemId}|${leg.lotId}|${leg.amount.unitCode}|${leg.amount.unitScale}"
            txnSums[tk] = Math.addExact(txnSums[tk] ?: 0L, leg.amount.amountMinor)
            if (leg.resourceClass == "CURRENCY") {
                val fk = "${leg.bookId}|CURRENCY|${leg.functionalCurrency}"
                funcSums[fk] = Math.addExact(funcSums[fk] ?: 0L, leg.functionalAmount)
            }
        }
        txnSums.forEach { (k, sum) ->
            if (sum != 0L) throw Layer0Error("ERR_NON_ZERO_SUM_UNIT_LEGS", "Non-zero txn sum ($sum) for $k")
        }
        funcSums.forEach { (k, sum) ->
            if (sum != 0L) throw Layer0Error("ERR_NON_ZERO_SUM_UNIT_LEGS", "Non-zero functional sum ($sum) for $k")
        }
    }

    fun insertSealedAct(
        conn: Connection,
        head: LockedChainHead,
        actId: UUID = UUID.randomUUID(),
        bundleId: UUID = UUID.randomUUID(),
        bundleSha256: String,
        actKind: String,
        outcome: String,
        uiLaneLabel: String,
        committedIds: List<String>,
        stagedProposalId: UUID? = null,
        signatureScope: String? = null,
        authorityBasis: String? = null,
        signerSawText: String? = null,
        signerSawSha256: String? = null,
        highRiskAcksJson: String = "{}",
        actMetadataJson: String = "{}",
        actor: ActorRef,
        modelOrigin: String = "NONE",
        modelSnapshotId: String = "NONE",
        networkState: String = "ROOM1_ZERO_EGRESS",
        actPayloadSha256: String,
        b1RowHashesJson: String = "[]",
        effNow: Instant,
        bumpRecordedSeq: Boolean,
    ): Triple<UUID, Long?, Long> {
        val nextT3Seq = head.lastT3Seq + 1L
        val nextRecSeq = if (bumpRecordedSeq) head.lastRecordedSeq + 1L else null
        val epochUs = effNow.epochSecond * 1_000_000L + (effNow.nano / 1_000L)
        val entrySha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "core_schema_version" to 5,
                    "entity_id" to head.entityId,
                    "chain_id" to head.chainId,
                    "timeline_epoch" to head.timelineEpoch,
                    "t3_seq" to nextT3Seq,
                    "recorded_seq" to nextRecSeq,
                    "act_kind" to actKind,
                    "outcome" to outcome,
                    "bundle_id" to bundleId.toString(),
                    "bundle_sha256" to bundleSha256,
                    "act_payload_sha256" to actPayloadSha256,
                    "b1_row_hashes_json" to b1RowHashesJson,
                    "prev_entry_sha256" to head.lastEntrySha256,
                    "recorded_at_epoch_us" to epochUs,
                ),
            ),
        )
        val sql = """
            INSERT INTO t3.sealed_act (
                act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256,
                timeline_epoch, t3_seq, recorded_seq, act_kind, outcome,
                ui_lane_label, committed_ids, staged_proposal_id,
                signature_scope, authority_basis, signer_saw_text, signer_saw_sha256,
                high_risk_acks_json, act_metadata_json,
                actor_ref_json, principal_key_id, model_origin, model_snapshot_id, network_state,
                act_payload_sha256, b1_row_hashes_json, prev_entry_sha256, entry_sha256, recorded_at_utc
            ) VALUES (
                ?,5,?,?,?,?,
                ?,?,?,?,?,
                ?,?,?,
                ?,?,?,?,
                ?::jsonb,?::jsonb,
                ?::jsonb,?,?,?,?,
                ?,?::jsonb,?,?,?
            )
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setObject(1, actId)
            ps.setString(2, head.entityId)
            ps.setString(3, head.chainId)
            ps.setObject(4, bundleId)
            ps.setString(5, bundleSha256)
            ps.setLong(6, head.timelineEpoch)
            ps.setLong(7, nextT3Seq)
            if (nextRecSeq != null) ps.setLong(8, nextRecSeq) else ps.setNull(8, java.sql.Types.BIGINT)
            ps.setString(9, actKind)
            ps.setString(10, outcome)
            ps.setString(11, uiLaneLabel)
            ps.setArray(12, conn.createArrayOf("text", committedIds.toTypedArray()))
            if (stagedProposalId != null) ps.setObject(13, stagedProposalId) else ps.setNull(13, java.sql.Types.OTHER)
            ps.setString(14, signatureScope)
            ps.setString(15, authorityBasis)
            ps.setString(16, signerSawText)
            ps.setString(17, signerSawSha256)
            ps.setString(18, highRiskAcksJson)
            ps.setString(19, actMetadataJson)
            ps.setString(20, CanonicalJson.serialize(actor.toCanonicalMap()))
            ps.setString(21, actor.principalKeyId)
            ps.setString(22, modelOrigin)
            ps.setString(23, modelSnapshotId)
            ps.setString(24, networkState)
            ps.setString(25, actPayloadSha256)
            ps.setString(26, b1RowHashesJson)
            ps.setString(27, head.lastEntrySha256)
            ps.setString(28, entrySha)
            ps.setTimestamp(29, Timestamp.from(effNow))
            ps.executeUpdate()
        }
        head.lastT3Seq = nextT3Seq
        if (nextRecSeq != null) head.lastRecordedSeq = nextRecSeq
        head.lastRecordedAt = effNow
        head.lastEntrySha256 = entrySha
        return Triple(actId, nextRecSeq, nextT3Seq)
    }

    fun lookupRecordVersion(conn: Connection, entityId: String, recordType: String, recordId: UUID): Int =
        conn.prepareStatement(
            "SELECT version_no FROM public.record_head WHERE entity_id = ? AND record_type = ? AND record_id = ?",
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, recordType)
            ps.setObject(3, recordId)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getInt(1) else 0 }
        }

    fun insertEventAndLegs(
        conn: Connection,
        entityId: String,
        chainId: String = "default",
        recordedSeq: Long,
        recordedAt: Instant,
        occurredOn: LocalDate,
        attributedPeriod: String,
        bookId: String,
        packId: String,
        recordType: String,
        recordId: UUID,
        versionNo: Int,
        status: String,
        compartmentId: String,
        parentEventId: UUID? = null,
        causalRootEventId: UUID? = null,
        causalHopDepth: Short = 0,
        targetRef: UUID? = null,
        declinedOptionsJson: String = "[]",
        outcomeWatchJson: String? = null,
        interventionTag: String = "STANDARD",
        contextProvenanceJson: String? = null,
        payloadJson: String,
        textEnvelopesJson: String = "{}",
        contentSha256: String,
        actor: ActorRef,
        taint: TaintEnvelope = TaintEnvelope(),
        authorityActId: UUID,
        eventId: UUID,
        legs: List<LedgerLegInput> = emptyList(),
        legIds: List<UUID> = emptyList(),
    ) {
        val entObj = EntityId(entityId)
        val perObj = PeriodId(attributedPeriod)
        Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(conn, entObj, bookId, perObj)
        for (legBook in legs.map { it.bookId }.distinct()) {
            if (legBook != bookId) {
                Wr01ClosedPeriodGuard.assertPeriodOpenForWrite(conn, entObj, legBook, perObj)
            }
        }
        val evZk = CanonicalJson.computeEventZkLeaf(
            entityId = entityId,
            eventId = eventId,
            recordedSeq = recordedSeq,
            occurredOn = occurredOn,
            governingContractSignedOn = null,
            attributedPeriod = attributedPeriod,
            bookId = bookId,
            recordType = recordType,
            contentSha256 = contentSha256,
        )
        val insEv = """
            INSERT INTO public.event (
                event_id, core_schema_version, entity_id, chain_id, recorded_seq, recorded_at,
                occurred_on, attributed_period, book_id, pack_id, record_type, record_id,
                version_no, status, compartment_id, parent_event_id, causal_root_event_id, causal_hop_depth,
                target_ref, declined_options_json, outcome_watch_json, intervention_tag, context_provenance_json,
                payload_json, text_envelopes_json, content_sha256, zk_leaf_sha256,
                actor_ref, taint_envelope, authority_act_id
            ) VALUES (
                ?,5,?,?,?,?,
                ?,?,?,?,?,?,
                ?,?,?,?,?,?,
                ?,?::jsonb,?::jsonb,?,?::jsonb,
                ?::jsonb,?::jsonb,?,?,
                ?::jsonb,?::jsonb,?
            )
        """.trimIndent()
        conn.prepareStatement(insEv).use { ps ->
            ps.setObject(1, eventId)
            ps.setString(2, entityId)
            ps.setString(3, chainId)
            ps.setLong(4, recordedSeq)
            ps.setTimestamp(5, Timestamp.from(recordedAt))
            ps.setObject(6, occurredOn)
            ps.setString(7, attributedPeriod)
            ps.setString(8, bookId)
            ps.setString(9, packId)
            ps.setString(10, recordType)
            ps.setObject(11, recordId)
            ps.setInt(12, versionNo)
            ps.setString(13, status)
            ps.setString(14, compartmentId)
            if (parentEventId != null) ps.setObject(15, parentEventId) else ps.setNull(15, java.sql.Types.OTHER)
            if (causalRootEventId != null) ps.setObject(16, causalRootEventId) else ps.setNull(16, java.sql.Types.OTHER)
            ps.setShort(17, causalHopDepth)
            if (targetRef != null) ps.setObject(18, targetRef) else ps.setNull(18, java.sql.Types.OTHER)
            ps.setString(19, declinedOptionsJson)
            if (outcomeWatchJson != null) ps.setString(20, outcomeWatchJson) else ps.setNull(20, java.sql.Types.VARCHAR)
            ps.setString(21, interventionTag)
            if (contextProvenanceJson != null) ps.setString(22, contextProvenanceJson) else ps.setNull(22, java.sql.Types.VARCHAR)
            ps.setString(23, payloadJson)
            ps.setString(24, textEnvelopesJson)
            ps.setString(25, contentSha256)
            ps.setBytes(26, evZk)
            ps.setString(27, CanonicalJson.serialize(actor.toCanonicalMap()))
            ps.setString(28, CanonicalJson.serialize(taint.toCanonicalMap()))
            ps.setObject(29, authorityActId)
            ps.executeUpdate()
        }

        conn.prepareStatement(
            """
            INSERT INTO public.record_head (
                entity_id, record_type, record_id, head_event_id, head_attributed_period,
                version_no, status, compartment_id, content_sha256, payload_json, updated_at_seq
            ) VALUES (?,?,?,?,?,?,?,?,?,?::jsonb,?)
            ON CONFLICT (entity_id, record_type, record_id) DO UPDATE SET
                head_event_id = EXCLUDED.head_event_id,
                head_attributed_period = EXCLUDED.head_attributed_period,
                version_no = EXCLUDED.version_no,
                status = EXCLUDED.status,
                compartment_id = EXCLUDED.compartment_id,
                content_sha256 = EXCLUDED.content_sha256,
                payload_json = EXCLUDED.payload_json,
                updated_at_seq = EXCLUDED.updated_at_seq
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, recordType)
            ps.setObject(3, recordId)
            ps.setObject(4, eventId)
            ps.setString(5, attributedPeriod)
            ps.setInt(6, versionNo)
            ps.setString(7, status)
            ps.setString(8, compartmentId)
            ps.setString(9, contentSha256)
            ps.setString(10, payloadJson)
            ps.setLong(11, recordedSeq)
            ps.executeUpdate()
        }

        if (legs.isNotEmpty()) {
            val insLeg = """
                INSERT INTO public.ledger_leg (
                    leg_id, core_schema_version, entity_id, recorded_seq, occurred_on, attributed_period,
                    book_id, event_id, compartment_id, resource_class, item_id, lot_id,
                    account_or_bin_id, stock_status, unit_code, unit_scale, functional_currency,
                    txn_amount, functional_amount, party_id, order_or_project_id,
                    org_unit_id, cost_center_id, allow_negative_bin, is_external_custody,
                    is_cash_leg, anchor_ref_idx, zk_leaf_sha256, authority_act_id
                ) VALUES (
                    ?,5,?,?,?,?,
                    ?,?,?,?,?,?,
                    ?,?,?,?,?,
                    ?,?,?,?,
                    ?,?,?,?,
                    ?,?,?,?
                )
            """.trimIndent()
            conn.prepareStatement(insLeg).use { ps ->
                for (i in legs.indices) {
                    val l = legs[i]
                    val legZk = CanonicalJson.computeLegZkLeaf(
                        entityId = entityId,
                        legId = legIds[i],
                        eventId = eventId,
                        recordedSeq = recordedSeq,
                        occurredOn = occurredOn,
                        attributedPeriod = attributedPeriod,
                        bookId = l.bookId,
                        accountOrBinId = l.accountOrBinId,
                        unitCode = l.amount.unitCode,
                        unitScale = l.amount.unitScale,
                        txnAmount = l.amount.amountMinor,
                        functionalAmount = l.functionalAmount,
                        anchorRefIdx = l.anchorRefIdx,
                    )
                    ps.setObject(1, legIds[i])
                    ps.setString(2, entityId)
                    ps.setLong(3, recordedSeq)
                    ps.setObject(4, occurredOn)
                    ps.setString(5, attributedPeriod)
                    ps.setString(6, l.bookId)
                    ps.setObject(7, eventId)
                    ps.setString(8, l.compartmentId)
                    ps.setString(9, l.resourceClass)
                    ps.setString(10, l.itemId)
                    ps.setString(11, l.lotId)
                    ps.setString(12, l.accountOrBinId)
                    ps.setString(13, l.stockStatus)
                    ps.setString(14, l.amount.unitCode)
                    ps.setShort(15, l.amount.unitScale)
                    ps.setString(16, l.functionalCurrency)
                    ps.setLong(17, l.amount.amountMinor)
                    ps.setLong(18, l.functionalAmount)
                    ps.setString(19, l.partyId)
                    ps.setString(20, l.orderOrProjectId)
                    ps.setString(21, l.orgUnitId)
                    ps.setString(22, l.costCenterId)
                    ps.setBoolean(23, l.allowNegativeBin)
                    ps.setBoolean(24, l.isExternalCustody)
                    ps.setBoolean(25, l.isCashLeg)
                    val anc = l.anchorRefIdx
                    if (anc != null) ps.setShort(26, anc) else ps.setNull(26, java.sql.Types.SMALLINT)
                    ps.setBytes(27, legZk)
                    ps.setObject(28, authorityActId)
                    ps.addBatch()
                }
                ps.executeBatch()
            }

            updateDerivedBalances(conn, entityId, attributedPeriod, recordedSeq, legs)
        }
    }

    private fun updateDerivedBalances(
        conn: Connection,
        entityId: String,
        attributedPeriod: String,
        recordedSeq: Long,
        legs: List<LedgerLegInput>,
    ) {
        data class CurKey(
            val bookId: String,
            val rc: String,
            val itemId: String,
            val lotId: String,
            val acct: String,
            val st: String,
            val unit: String,
            val scale: Short,
            val funcCcy: String,
        ) : Comparable<CurKey> {
            override fun compareTo(other: CurKey): Int = compareValuesBy(
                this, other,
                { it.bookId }, { it.rc }, { it.itemId }, { it.lotId },
                { it.acct }, { it.st }, { it.unit }, { it.scale }, { it.funcCcy },
            )
        }
        data class Acc(var txn: Long = 0L, var func: Long = 0L, var allowNeg: Boolean = false)

        val curMap = TreeMap<CurKey, Acc>()
        for (l in legs) {
            val k = CurKey(l.bookId, l.resourceClass, l.itemId, l.lotId, l.accountOrBinId, l.stockStatus, l.amount.unitCode, l.amount.unitScale, l.functionalCurrency)
            val a = curMap.getOrPut(k) { Acc() }
            a.txn = Math.addExact(a.txn, l.amount.amountMinor)
            a.func = Math.addExact(a.func, l.functionalAmount)
            a.allowNeg = a.allowNeg || l.allowNegativeBin
        }
        conn.prepareStatement(
            """
            INSERT INTO public.balance_current (
                entity_id, book_id, resource_class, item_id, lot_id, account_or_bin_id, stock_status,
                unit_code, unit_scale, functional_currency, txn_balance, functional_balance,
                allow_negative_bin, updated_at_seq
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT (entity_id, book_id, resource_class, item_id, lot_id, account_or_bin_id, stock_status, unit_code, unit_scale, functional_currency)
            DO UPDATE SET
                txn_balance = balance_current.txn_balance + EXCLUDED.txn_balance,
                functional_balance = balance_current.functional_balance + EXCLUDED.functional_balance,
                updated_at_seq = EXCLUDED.updated_at_seq
            """.trimIndent(),
        ).use { ps ->
            for ((k, a) in curMap) {
                ps.setString(1, entityId)
                ps.setString(2, k.bookId)
                ps.setString(3, k.rc)
                ps.setString(4, k.itemId)
                ps.setString(5, k.lotId)
                ps.setString(6, k.acct)
                ps.setString(7, k.st)
                ps.setString(8, k.unit)
                ps.setShort(9, k.scale)
                ps.setString(10, k.funcCcy)
                ps.setLong(11, a.txn)
                ps.setLong(12, a.func)
                ps.setBoolean(13, a.allowNeg)
                ps.setLong(14, recordedSeq)
                ps.addBatch()
            }
            ps.executeBatch()
        }

        data class PerKey(val bookId: String, val rc: String, val acct: String, val unit: String, val scale: Short, val funcCcy: String) : Comparable<PerKey> {
            override fun compareTo(other: PerKey): Int = compareValuesBy(
                this, other, { it.bookId }, { it.rc }, { it.acct }, { it.unit }, { it.scale }, { it.funcCcy },
            )
        }
        val perMap = TreeMap<PerKey, Acc>()
        for (l in legs) {
            val k = PerKey(l.bookId, l.resourceClass, l.accountOrBinId, l.amount.unitCode, l.amount.unitScale, l.functionalCurrency)
            val a = perMap.getOrPut(k) { Acc() }
            a.txn = Math.addExact(a.txn, l.amount.amountMinor)
            a.func = Math.addExact(a.func, l.functionalAmount)
        }
        conn.prepareStatement(
            """
            INSERT INTO public.balance_period (
                entity_id, book_id, period_id, resource_class, account_or_bin_id,
                unit_code, unit_scale, functional_currency, txn_balance, functional_balance, updated_at_seq
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT (entity_id, book_id, period_id, resource_class, account_or_bin_id, unit_code, unit_scale, functional_currency)
            DO UPDATE SET
                txn_balance = balance_period.txn_balance + EXCLUDED.txn_balance,
                functional_balance = balance_period.functional_balance + EXCLUDED.functional_balance,
                updated_at_seq = EXCLUDED.updated_at_seq
            """.trimIndent(),
        ).use { ps ->
            for ((k, a) in perMap) {
                ps.setString(1, entityId)
                ps.setString(2, k.bookId)
                ps.setString(3, attributedPeriod)
                ps.setString(4, k.rc)
                ps.setString(5, k.acct)
                ps.setString(6, k.unit)
                ps.setShort(7, k.scale)
                ps.setString(8, k.funcCcy)
                ps.setLong(9, a.txn)
                ps.setLong(10, a.func)
                ps.setLong(11, recordedSeq)
                ps.addBatch()
            }
            ps.executeBatch()
        }
    }
}
