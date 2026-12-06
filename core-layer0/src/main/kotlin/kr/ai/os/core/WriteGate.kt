package kr.ai.os.core

import com.zaxxer.hikari.HikariDataSource
import java.sql.Connection
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.UUID

data class SubmitResult(
    val outcome: String,
    val t3ActId: UUID,
    val eventId: UUID?,
    val stagedProposalId: UUID?,
    val recordedSeq: Long?,
    val t3Seq: Long,
    val contentSha256: String?,
    val envelopes: Map<String, SealedEnvelope>,
    val outboxId: UUID?,
)

data class BatchItemDecision(
    val proposalId: UUID,
    val decision: String,
    val targetContentSha256: String,
    val saveAsPrecedent: Boolean = false,
)

data class BatchItemOutcome(
    val proposalId: UUID,
    val outcome: String,
    val finalStatus: String,
    val t3ActId: UUID?,
    val eventId: UUID?,
    val errorCode: String?,
)

data class SignBatchResult(
    val batchActId: UUID,
    val batchManifestSha256: String,
    val outcomes: List<BatchItemOutcome>,
)

data class OutboxClaimedItem(
    val outboxId: UUID,
    val entityId: String,
    val exportBatchKey: String,
    val targetChannel: String,
    val payloadSha256: String,
    val claimedBy: String,
    val dispatchAttempts: Int,
    val leaseExpiresAtUtc: Instant,
)

data class AuditVerificationReport(
    val entityId: String,
    val t3ActCount: Int,
    val t3ChainBreaks: Int,
    val missingB1EventRefs: Int,
    val wysiwysViolations: Int,
    val merkleBatchesChecked: Int,
    val merkleBreaks: Int,
    val zkLeafBreaks: Int,
    val trialBalanceDriftMinor: Long,
)

data class TrialBalanceExplain(
    val rowCount: Int,
    val netDriftMinor: Long,
    val planLines: List<String>,
    val usesIndexOnlyScan: Boolean,
    val heapFetches: Long,
    val executionTimeMs: Double,
)

class WriteGate(private val writerPool: HikariDataSource) {
    private val kstZone: ZoneId = ZoneId.of("Asia/Seoul")
    private val periodFmt: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM")

    private data class ChainHead(
        val entityId: String,
        val chainId: String,
        var timelineEpoch: Long,
        var policyEpoch: Long,
        var lastRecordedSeq: Long,
        var lastT3Seq: Long,
        var lastRecordedAt: Instant,
        var lastEntrySha256: String,
        var forkHalted: Boolean,
    ) {
        fun copyState(): ChainHead = copy()
    }

    private fun restoreHead(target: ChainHead, snap: ChainHead) {
        target.timelineEpoch = snap.timelineEpoch
        target.policyEpoch = snap.policyEpoch
        target.lastRecordedSeq = snap.lastRecordedSeq
        target.lastT3Seq = snap.lastT3Seq
        target.lastRecordedAt = snap.lastRecordedAt
        target.lastEntrySha256 = snap.lastEntrySha256
        target.forkHalted = snap.forkHalted
    }

    private fun lockChainHead(conn: Connection, entityId: String, chainId: String): ChainHead {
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
                return ChainHead(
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
            }
        }
    }

    private fun persistChainHead(conn: Connection, head: ChainHead) {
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

    private fun dbClockNow(conn: Connection): Instant {
        conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
            ps.executeQuery().use { rs ->
                rs.next()
                return rs.getTimestamp(1).toInstant()
            }
        }
    }

    private fun clampMonotonicNow(requested: Instant?, dbNow: Instant, prevRecordedAt: Instant): Instant {
        val raw = requested ?: dbNow
        val trunc = Instant.ofEpochSecond(raw.epochSecond, (raw.nano / 1_000) * 1_000L)
        return if (trunc.isBefore(prevRecordedAt)) prevRecordedAt else trunc
    }

    private fun assertPeriodProvisioned(conn: Connection, period: PeriodId) {
        conn.prepareStatement("SELECT fn_period_partitions_provisioned(?)").use { ps ->
            ps.setString(1, period.value)
            ps.executeQuery().use { rs ->
                rs.next()
                if (!rs.getBoolean(1)) {
                    throw Layer0Error(
                        "ERR_PERIOD_PARTITION_NOT_PROVISIONED",
                        "Attributed period '${period.value}' has no pre-provisioned partitions (hot-path DDL forbidden)",
                    )
                }
            }
        }
    }

    private fun assertBalancedLegs(legs: List<LedgerLegInput>) {
        if (legs.isEmpty()) return
        val txnSums = linkedMapOf<String, Long>()
        val funcSums = linkedMapOf<String, Long>()
        for (leg in legs) {
            if (leg.resourceClass == "INVENTORY_LOT" && leg.bookId != "PHYSICAL") {
                throw Layer0Error(
                    "ERR_INVENTORY_MUST_USE_PHYSICAL_BOOK",
                    "INVENTORY_LOT requires book_id='PHYSICAL', got '${leg.bookId}'",
                )
            }
            val txnKey = "${leg.bookId}|${leg.resourceClass}|${leg.itemId}|${leg.lotId}|${leg.amount.unitCode}|${leg.amount.unitScale}"
            txnSums[txnKey] = (txnSums[txnKey] ?: 0L) + leg.amount.amountMinor
            if (leg.resourceClass == "CURRENCY") {
                val funcKey = "${leg.bookId}|CURRENCY|${leg.functionalCurrency}"
                funcSums[funcKey] = (funcSums[funcKey] ?: 0L) + leg.functionalAmount
            }
        }
        for ((k, sum) in txnSums) {
            if (sum != 0L) throw Layer0Error("ERR_NON_ZERO_SUM_UNIT_LEGS", "Non-zero transaction leg sum ($sum) for $k")
        }
        for ((k, sum) in funcSums) {
            if (sum != 0L) throw Layer0Error("ERR_NON_ZERO_SUM_UNIT_LEGS", "Non-zero functional leg sum ($sum) for $k")
        }
    }

    private fun verifyActiveActor(conn: Connection, entityId: String, actor: ActorRef, effNow: Instant) {
        when (actor.actorKind) {
            ActorKind.SYSTEM_SCHEDULER, ActorKind.SYSTEM_ATTESTATION_VERIFIER, ActorKind.SYSTEM_NOTARY -> return
            ActorKind.HUMAN -> {
                val seatId = actor.seatId ?: throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Human actor missing seat_id")
                val personTok = actor.personTokenId ?: throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Human actor missing person_token_id")
                val seatStatus = querySeatStatus(conn, entityId, seatId)
                if (seatStatus != "ACTIVE") {
                    throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Seat '$seatId' status=$seatStatus")
                }
                val holdSql = """
                    SELECT principal_key_id, effective_from_utc, valid_to_utc
                    FROM t1_seat_holding
                    WHERE entity_id = ? AND seat_id = ? AND person_token_id = ? AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                """.trimIndent()
                conn.prepareStatement(holdSql).use { ps ->
                    ps.setString(1, entityId)
                    ps.setString(2, seatId)
                    ps.setString(3, personTok)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) {
                            throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "No active holding for $seatId/$personTok")
                        }
                        val dbPrincipal = rs.getString("principal_key_id")
                        if (actor.principalKeyId != null && actor.principalKeyId != dbPrincipal) {
                            throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "principal_key_id mismatch on $seatId")
                        }
                        val effFrom = rs.getTimestamp("effective_from_utc").toInstant()
                        val validTo = rs.getTimestamp("valid_to_utc")?.toInstant()
                        if (effNow.isBefore(effFrom) || (validTo != null && effNow.isAfter(validTo))) {
                            throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Holding outside effective window on $seatId")
                        }
                    }
                }
            }
            ActorKind.AGENT -> {
                val agentId = actor.agentId ?: throw Layer0Error("ERR_AGENT_INACTIVE", "Agent actor missing agent_id")
                val sql = """
                    SELECT status, sponsor_seat_id
                    FROM t1_agent_identity
                    WHERE entity_id = ? AND agent_id = ? AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                """.trimIndent()
                var sponsorSeat: String? = null
                conn.prepareStatement(sql).use { ps ->
                    ps.setString(1, entityId)
                    ps.setString(2, agentId)
                    ps.executeQuery().use { rs ->
                        if (!rs.next()) throw Layer0Error("ERR_AGENT_INACTIVE", "Unknown agent '$agentId'")
                        val st = rs.getString("status")
                        if (st != "ACTIVE") throw Layer0Error("ERR_AGENT_INACTIVE", "Agent '$agentId' status=$st")
                        sponsorSeat = rs.getString("sponsor_seat_id")
                    }
                }
                val sStatus = querySeatStatus(conn, entityId, sponsorSeat!!)
                if (sStatus != "ACTIVE") {
                    throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Sponsor seat '$sponsorSeat' status=$sStatus")
                }
            }
        }
    }

    private fun querySeatStatus(conn: Connection, entityId: String, seatId: String): String {
        conn.prepareStatement(
            "SELECT status FROM t1_org_seat WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL ORDER BY valid_from_seq DESC LIMIT 1",
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, seatId)
            ps.executeQuery().use { rs ->
                return if (rs.next()) rs.getString("status") else "MISSING"
            }
        }
    }

    private fun verifyModuleEntitlement(conn: Connection, entityId: String, moduleId: String, recordType: String) {
        if (recordType.startsWith("sys.")) return
        val sql = """
            SELECT activation_state, eval_passed, eval_rung
            FROM entitlement_module
            WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
        """.trimIndent()
        conn.prepareStatement(sql).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, moduleId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module '$moduleId' not provisioned")
                val st = rs.getString("activation_state")
                val passed = rs.getBoolean("eval_passed")
                val rung = rs.getString("eval_rung")
                if (st != "LIVE" || !passed) {
                    throw Layer0Error("ERR_MODULE_NOT_LIVE", "Module '$moduleId' state=$st eval_passed=$passed")
                }
                if (rung == "RUNG_1_READ") {
                    throw Layer0Error("ERR_RUNG1_READ_ONLY_MODULE", "Module '$moduleId' is read-only (RUNG_1_READ)")
                }
            }
        }
    }

    private fun computeEntrySha256(
        entityId: String,
        chainId: String,
        timelineEpoch: Long,
        t3Seq: Long,
        recordedSeq: Long?,
        actKind: String,
        outcome: String,
        bundleId: UUID,
        bundleSha256: String,
        actPayloadSha256: String,
        b1RowHashesJson: String,
        prevEntrySha256: String,
        recordedAtEpochMicros: Long,
    ): String {
        return CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "core_schema_version" to 5,
                    "entity_id" to entityId,
                    "chain_id" to chainId,
                    "timeline_epoch" to timelineEpoch,
                    "t3_seq" to t3Seq,
                    "recorded_seq" to recordedSeq,
                    "act_kind" to actKind,
                    "outcome" to outcome,
                    "bundle_id" to bundleId.toString(),
                    "bundle_sha256" to bundleSha256,
                    "act_payload_sha256" to actPayloadSha256,
                    "b1_row_hashes_json" to b1RowHashesJson,
                    "prev_entry_sha256" to prevEntrySha256,
                    "recorded_at_epoch_us" to recordedAtEpochMicros,
                ),
            ),
        )
    }

    private fun toEpochMicros(ts: Instant): Long = ts.epochSecond * 1_000_000L + (ts.nano / 1_000L)

    private fun insertSealedAct(
        conn: Connection,
        head: ChainHead,
        actId: UUID,
        bundleId: UUID,
        bundleSha256: String,
        actKind: String,
        outcome: String,
        uiLaneLabel: String,
        committedIds: List<String>,
        stagedProposalId: UUID?,
        signatureScope: String?,
        authorityBasis: String?,
        signerSawText: String?,
        signerSawSha256: String?,
        parentBatchActId: UUID?,
        actMetadataJson: String,
        actor: ActorRef,
        modelOrigin: String,
        modelSnapshotId: String,
        networkState: String,
        actPayloadSha256: String,
        b1RowHashesJson: String,
        effNow: Instant,
        bumpRecordedSeq: Boolean,
    ): Pair<Long?, Long> {
        val nextT3Seq = head.lastT3Seq + 1L
        val nextRecSeq = if (bumpRecordedSeq) head.lastRecordedSeq + 1L else null
        val entrySha = computeEntrySha256(
            entityId = head.entityId,
            chainId = head.chainId,
            timelineEpoch = head.timelineEpoch,
            t3Seq = nextT3Seq,
            recordedSeq = nextRecSeq,
            actKind = actKind,
            outcome = outcome,
            bundleId = bundleId,
            bundleSha256 = bundleSha256,
            actPayloadSha256 = actPayloadSha256,
            b1RowHashesJson = b1RowHashesJson,
            prevEntrySha256 = head.lastEntrySha256,
            recordedAtEpochMicros = toEpochMicros(effNow),
        )
        val sql = """
            INSERT INTO t3.sealed_act (
                act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256,
                timeline_epoch, t3_seq, recorded_seq, act_kind, outcome,
                ui_lane_label, committed_ids, staged_proposal_id,
                signature_scope, authority_basis, signer_saw_text, signer_saw_sha256,
                parent_batch_act_id, act_metadata_json,
                actor_ref_json, principal_key_id, model_origin, model_snapshot_id, network_state,
                act_payload_sha256, b1_row_hashes_json, prev_entry_sha256, entry_sha256, recorded_at_utc
            ) VALUES (
                ?,5,?,?,?,?,
                ?,?,?,?,?,
                ?,?,?,
                ?,?,?,?,
                ?,?::jsonb,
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
            if (parentBatchActId != null) ps.setObject(18, parentBatchActId) else ps.setNull(18, java.sql.Types.OTHER)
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
        return nextRecSeq to nextT3Seq
    }

    fun submit(bundle: SubmitBundle, preCommitHook: ((Connection, UUID) -> Unit)? = null): SubmitResult {
        if (bundle.paymentInitiationRequested) {
            throw Layer0Error("ERR_PAYMENT_INITIATION_FORBIDDEN", "Direct payment initiation is permanently forbidden")
        }
        CanonicalJson.assertNotBannedModel(bundle.modelOrigin, bundle.modelSnapshotId)
        CanonicalJson.assertNoFloats(bundle.payload)
        CanonicalJson.assertNoSurveillanceKeys(bundle.payload)
        CanonicalJson.assertStructuredPayloadOnly(bundle.payload)
        if (bundle.originSurface == OriginSurface.STAFF_WORKSPACE_R6 && !bundle.stageAsProposal) {
            throw Layer0Error("ERR_WORKSPACE_DIRECT_COMMIT_FORBIDDEN", "Staff Workspace R6 cannot commit directly")
        }
        if (bundle.actor.actorKind == ActorKind.AGENT && !bundle.stageAsProposal && bundle.uiLaneLabel in setOf("5C", "5D")) {
            throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "Agents may never hold binding commit authority")
        }
        val parsedEvidenceChannels = bundle.evidence.map { ev ->
            ev to SourceChannel.parseStrict(ev.sourceChannel, ev.claimedTaint)
        }
        assertBalancedLegs(bundle.legs)

        val bundleSha = CanonicalJson.sha256Tagged(
            CanonicalJson.serialize(
                mapOf(
                    "entity_id" to bundle.entityId.value,
                    "chain_id" to bundle.chainId,
                    "pack_id" to bundle.packId,
                    "module_id" to bundle.moduleId,
                    "record_type" to bundle.recordType,
                    "record_id" to bundle.recordId.toString(),
                    "occurred_on" to bundle.occurredOn.toString(),
                    "attributed_period" to bundle.attributedPeriod.value,
                    "book_id" to bundle.bookId,
                    "status" to bundle.status,
                    "stage" to bundle.stageAsProposal,
                    "payload" to bundle.payload,
                    "legs" to bundle.legs.map {
                        mapOf(
                            "book" to it.bookId,
                            "acct" to it.accountOrBinId,
                            "rc" to it.resourceClass,
                            "amt" to it.amount.amountMinor,
                            "unit" to it.amount.unitCode,
                            "scale" to it.amount.unitScale,
                            "func" to it.functionalAmount,
                        )
                    },
                ),
            ),
        )

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = lockChainHead(conn, bundle.entityId.value, bundle.chainId)
                if (head.forkHalted) {
                    throw Layer0Error("ERR_CHAIN_FORK_HALTED", "Entity chain ${bundle.entityId.value}:${bundle.chainId} is fork-halted")
                }

                // Folded t3.sealed_act idempotency check.
                conn.prepareStatement(
                    "SELECT act_id, bundle_sha256, recorded_seq, t3_seq, committed_ids, staged_proposal_id FROM t3.sealed_act WHERE entity_id = ? AND bundle_id = ?",
                ).use { ps ->
                    ps.setString(1, bundle.entityId.value)
                    ps.setObject(2, bundle.bundleId)
                    ps.executeQuery().use { rs ->
                        if (rs.next()) {
                            val existingSha = rs.getString("bundle_sha256")
                            if (existingSha != bundleSha) {
                                throw Layer0Error("ERR_IDEMPOTENCY_CONFLICT", "Bundle ${bundle.bundleId} payload mismatch on retry")
                            }
                            @Suppress("UNCHECKED_CAST")
                            val cIds = (rs.getArray("committed_ids").array as Array<String>).toList()
                            val evId = cIds.firstOrNull()?.let { runCatching { UUID.fromString(it) }.getOrNull() }
                            val recSeqObj = rs.getObject("recorded_seq") as? Number
                            val stPropId = rs.getObject("staged_proposal_id") as? UUID
                            conn.commit()
                            return SubmitResult(
                                outcome = "IDEMPOTENT_REPLAY",
                                t3ActId = rs.getObject("act_id") as UUID,
                                eventId = if (stPropId == null) evId else null,
                                stagedProposalId = stPropId,
                                recordedSeq = recSeqObj?.toLong(),
                                t3Seq = rs.getLong("t3_seq"),
                                contentSha256 = null,
                                envelopes = emptyMap(),
                                outboxId = null,
                            )
                        }
                    }
                }

                val effNow = clampMonotonicNow(bundle.nowUtc, dbClockNow(conn), head.lastRecordedAt)
                verifyActiveActor(conn, bundle.entityId.value, bundle.actor, effNow)
                verifyModuleEntitlement(conn, bundle.entityId.value, bundle.moduleId, bundle.recordType)
                if (!bundle.stageAsProposal) {
                    assertPeriodProvisioned(conn, bundle.attributedPeriod)
                }

                val actId = UUID.randomUUID()

                if (bundle.stageAsProposal) {
                    val proposalId = UUID.randomUUID()
                    val sealedEnvelopes = linkedMapOf<String, SealedEnvelope>()
                    for ((slot, plaintext) in bundle.freeTextSlots.toSortedMap()) {
                        sealedEnvelopes[slot] = PiiVault.sealTextSlot(
                            conn = conn,
                            entityId = bundle.entityId,
                            targetId = proposalId,
                            slotName = slot,
                            plaintext = plaintext,
                            piiSubjectTokens = bundle.piiSubjectTokens,
                        )
                    }
                    val stagePayload = mapOf(
                        "record_type" to bundle.recordType,
                        "record_id" to bundle.recordId.toString(),
                        "occurred_on" to bundle.occurredOn.toString(),
                        "attributed_period" to bundle.attributedPeriod.value,
                        "book_id" to bundle.bookId,
                        "compartment_id" to bundle.compartmentId,
                        "payload" to bundle.payload,
                        "staged_text_envelopes" to sealedEnvelopes.mapValues { it.value.toCanonicalMap() },
                        "legs" to bundle.legs.map {
                            mapOf(
                                "book_id" to it.bookId,
                                "compartment_id" to it.compartmentId,
                                "resource_class" to it.resourceClass,
                                "item_id" to it.itemId,
                                "lot_id" to it.lotId,
                                "account_or_bin_id" to it.accountOrBinId,
                                "stock_status" to it.stockStatus,
                                "unit_code" to it.amount.unitCode,
                                "unit_scale" to it.amount.unitScale.toInt(),
                                "functional_currency" to it.functionalCurrency,
                                "txn_amount" to it.amount.amountMinor,
                                "functional_amount" to it.functionalAmount,
                                "party_id" to it.partyId,
                            )
                        },
                    )
                    val stagePayloadJson = CanonicalJson.serialize(stagePayload)
                    val propContentSha = CanonicalJson.sha256Tagged(stagePayloadJson)
                    val (_, t3Seq) = insertSealedAct(
                        conn = conn,
                        head = head,
                        actId = actId,
                        bundleId = bundle.bundleId,
                        bundleSha256 = bundleSha,
                        actKind = "STAGE:${bundle.recordType}",
                        outcome = "STAGED",
                        uiLaneLabel = bundle.uiLaneLabel,
                        committedIds = listOf(proposalId.toString()),
                        stagedProposalId = proposalId,
                        signatureScope = null,
                        authorityBasis = "PROPOSAL_STAGE",
                        signerSawText = null,
                        signerSawSha256 = null,
                        parentBatchActId = null,
                        actMetadataJson = "{}",
                        actor = bundle.actor,
                        modelOrigin = bundle.modelOrigin,
                        modelSnapshotId = bundle.modelSnapshotId,
                        networkState = bundle.networkState,
                        actPayloadSha256 = propContentSha,
                        b1RowHashesJson = "[]",
                        effNow = effNow,
                        bumpRecordedSeq = false,
                    )

                    val expectedHeadEventId = lookupHeadEventId(conn, bundle.entityId.value, bundle.recordType, bundle.recordId)
                    val insProp = """
                        INSERT INTO staged_proposal (
                            proposal_id, entity_id, chain_id, base_recorded_seq,
                            primary_pack_id, record_type, record_id,
                            expected_version, expected_head_event_id, expected_record_type, expected_record_id,
                            proposer_actor_ref, proposer_person_token_id, proposer_principal_key_id,
                            bundle_payload_json, proposal_content_sha256, taint_envelope_json, approval_plan_json,
                            ui_lane_label, urgency_tier, batch_group_key, module_id, exposure_minor, currency_code,
                            requires_2fa, is_binding_external_contract, is_spot_override, is_unwind_card, is_sys_op,
                            has_c05_conflict, violation_flags, required_high_risk_acks,
                            status, created_at_utc, updated_at_utc
                        ) VALUES (
                            ?,?,?,?,
                            ?,?,?,
                            ?,?,?,?,
                            ?::jsonb,?,?,
                            ?::jsonb,?,?::jsonb,?::jsonb,
                            ?,?,?,?,?,?,
                            ?,?,?,?,?,
                            ?,?,?,
                            'PENDING_APPROVAL',?,?
                        )
                    """.trimIndent()
                    conn.prepareStatement(insProp).use { ps ->
                        ps.setObject(1, proposalId)
                        ps.setString(2, bundle.entityId.value)
                        ps.setString(3, bundle.chainId)
                        ps.setLong(4, head.lastRecordedSeq)
                        ps.setString(5, bundle.packId)
                        ps.setString(6, bundle.recordType)
                        ps.setObject(7, bundle.recordId)
                        if (bundle.expectedVersion != null) ps.setInt(8, bundle.expectedVersion) else ps.setNull(8, java.sql.Types.INTEGER)
                        if (expectedHeadEventId != null) ps.setObject(9, expectedHeadEventId) else ps.setNull(9, java.sql.Types.OTHER)
                        ps.setString(10, bundle.recordType)
                        ps.setObject(11, bundle.recordId)
                        ps.setString(12, CanonicalJson.serialize(bundle.actor.toCanonicalMap()))
                        ps.setString(13, bundle.actor.personTokenId)
                        ps.setString(14, bundle.actor.principalKeyId)
                        ps.setString(15, stagePayloadJson)
                        ps.setString(16, propContentSha)
                        ps.setString(17, CanonicalJson.serialize(bundle.taint.toCanonicalMap()))
                        ps.setString(18, """{"steps":[{"phase_rank":20,"role":"PRIMARY_APPROVER"}]}""")
                        ps.setString(19, bundle.uiLaneLabel)
                        ps.setString(20, "ROUTINE")
                        ps.setString(21, bundle.batchGroupKey)
                        ps.setString(22, bundle.moduleId)
                        ps.setLong(23, bundle.exposureMinor)
                        ps.setString(24, bundle.currencyCode)
                        ps.setBoolean(25, bundle.requires2fa)
                        ps.setBoolean(26, bundle.isBindingExternalContract)
                        ps.setBoolean(27, bundle.isSpotOverride)
                        ps.setBoolean(28, bundle.isUnwindCard)
                        ps.setBoolean(29, bundle.recordType.startsWith("sys."))
                        ps.setBoolean(30, bundle.hasC05Conflict)
                        ps.setArray(31, conn.createArrayOf("text", bundle.violationFlags.toTypedArray()))
                        ps.setArray(32, conn.createArrayOf("text", bundle.requiredHighRiskAcks.toTypedArray()))
                        ps.setTimestamp(33, Timestamp.from(effNow))
                        ps.setTimestamp(34, Timestamp.from(effNow))
                        ps.executeUpdate()
                    }
                    persistChainHead(conn, head)
                    conn.commit()
                    return SubmitResult(
                        outcome = "STAGED",
                        t3ActId = actId,
                        eventId = null,
                        stagedProposalId = proposalId,
                        recordedSeq = null,
                        t3Seq = t3Seq,
                        contentSha256 = propContentSha,
                        envelopes = sealedEnvelopes,
                        outboxId = null,
                    )
                }

                // Direct COMMIT path: pre-generate child IDs BEFORE single immutable INSERT into t3.sealed_act.
                val currentVersion = lookupRecordVersion(conn, bundle.entityId.value, bundle.recordType, bundle.recordId)
                if (bundle.expectedVersion != null && bundle.expectedVersion != currentVersion) {
                    throw Layer0Error("ERR_CAS_RECORD_HEAD_MUTATED", "Expected version ${bundle.expectedVersion}, actual $currentVersion")
                }
                val nextVersion = currentVersion + 1
                val eventId = UUID.randomUUID()
                val sealedEnvelopes = linkedMapOf<String, SealedEnvelope>()
                for ((slot, plaintext) in bundle.freeTextSlots.toSortedMap()) {
                    sealedEnvelopes[slot] = PiiVault.sealTextSlot(
                        conn = conn,
                        entityId = bundle.entityId,
                        targetId = eventId,
                        slotName = slot,
                        plaintext = plaintext,
                        piiSubjectTokens = bundle.piiSubjectTokens,
                    )
                }
                val payloadJson = CanonicalJson.serialize(bundle.payload)
                val envelopesJson = CanonicalJson.serialize(sealedEnvelopes.mapValues { it.value.toCanonicalMap() })
                val envelopeDescriptors = sealedEnvelopes.mapValues { (_, e) ->
                    mapOf("key_token_id" to e.keyTokenId, "ciphertext_sha256" to e.ciphertextSha256, "aad_ctx" to e.aadCtx)
                }
                val contentSha = CanonicalJson.sha256Tagged(
                    CanonicalJson.serialize(
                        mapOf(
                            "core_schema_version" to 5,
                            "record_type" to bundle.recordType,
                            "record_id" to bundle.recordId.toString(),
                            "version_no" to nextVersion,
                            "status" to bundle.status,
                            "payload_json" to bundle.payload,
                            "envelope_descriptors" to envelopeDescriptors,
                        ),
                    ),
                )
                val b1HashesJson = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to eventId.toString(), "sha256" to contentSha)))
                val legIds = bundle.legs.map { UUID.randomUUID() }
                val outboxId = if (bundle.queueOutboxExportKey != null) UUID.randomUUID() else null
                val committedIds = buildList {
                    add(eventId.toString())
                    legIds.forEach { add(it.toString()) }
                    if (outboxId != null) add(outboxId.toString())
                }

                val (recSeq, t3Seq) = insertSealedAct(
                    conn = conn,
                    head = head,
                    actId = actId,
                    bundleId = bundle.bundleId,
                    bundleSha256 = bundleSha,
                    actKind = "COMMIT:${bundle.recordType}",
                    outcome = "COMMITTED",
                    uiLaneLabel = bundle.uiLaneLabel,
                    committedIds = committedIds,
                    stagedProposalId = null,
                    signatureScope = null,
                    authorityBasis = "DIRECT_COMMIT",
                    signerSawText = null,
                    signerSawSha256 = null,
                    parentBatchActId = null,
                    actMetadataJson = "{}",
                    actor = bundle.actor,
                    modelOrigin = bundle.modelOrigin,
                    modelSnapshotId = bundle.modelSnapshotId,
                    networkState = bundle.networkState,
                    actPayloadSha256 = contentSha,
                    b1RowHashesJson = b1HashesJson,
                    effNow = effNow,
                    bumpRecordedSeq = true,
                )
                val seq = recSeq!!

                insertEventAndDerived(
                    conn = conn,
                    entityId = bundle.entityId.value,
                    chainId = bundle.chainId,
                    recordedSeq = seq,
                    recordedAt = effNow,
                    occurredOn = bundle.occurredOn,
                    governingContractSignedOn = bundle.governingContractSignedOn,
                    attributedPeriod = bundle.attributedPeriod.value,
                    bookId = bundle.bookId,
                    packId = bundle.packId,
                    recordType = bundle.recordType,
                    recordId = bundle.recordId,
                    versionNo = nextVersion,
                    status = bundle.status,
                    compartmentId = bundle.compartmentId,
                    targetRef = bundle.targetRef,
                    payloadJson = payloadJson,
                    textEnvelopesJson = envelopesJson,
                    contentSha256 = contentSha,
                    actor = bundle.actor,
                    taint = bundle.taint,
                    evidenceRefs = bundle.evidence.map { it.evidenceId },
                    authorityActId = actId,
                    eventId = eventId,
                    legs = bundle.legs,
                    legIds = legIds,
                )

                for ((ev, channel) in parsedEvidenceChannels) {
                    val insEvObj = """
                        INSERT INTO evidence_object (
                            evidence_id, entity_id, recorded_seq, compartment_id, linked_event_id, source_channel,
                            plaintext_sha256, ciphertext_sha256, storage_uri, origin_taint,
                            encryption_key_token_id, pii_vault_refs, authority_act_id
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """.trimIndent()
                    conn.prepareStatement(insEvObj).use { ps ->
                        ps.setObject(1, ev.evidenceId)
                        ps.setString(2, bundle.entityId.value)
                        ps.setLong(3, seq)
                        ps.setString(4, ev.compartmentId)
                        ps.setObject(5, eventId)
                        ps.setString(6, channel.name)
                        ps.setString(7, ev.plaintextSha256)
                        ps.setString(8, ev.ciphertextSha256)
                        ps.setString(9, ev.storageUri)
                        ps.setString(10, channel.originTaint.name)
                        ps.setString(11, ev.encryptionKeyTokenId)
                        ps.setArray(12, conn.createArrayOf("text", ev.piiVaultRefs.toTypedArray()))
                        ps.setObject(13, actId)
                        ps.executeUpdate()
                    }
                }

                if (outboxId != null) {
                    conn.prepareStatement(
                        """
                        INSERT INTO outbound_dispatch_outbox
                          (outbox_id, entity_id, export_batch_key, target_channel, linked_event_id, payload_sha256, status, created_at_utc, updated_at_utc)
                        VALUES (?,?,?,?,?,?,'QUEUED',?,?)
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, outboxId)
                        ps.setString(2, bundle.entityId.value)
                        ps.setString(3, bundle.queueOutboxExportKey!!)
                        ps.setString(4, bundle.queueOutboxChannel ?: "OUTBOUND_DEFAULT")
                        ps.setObject(5, eventId)
                        ps.setString(6, contentSha)
                        ps.setTimestamp(7, Timestamp.from(effNow))
                        ps.setTimestamp(8, Timestamp.from(effNow))
                        ps.executeUpdate()
                    }
                }

                persistChainHead(conn, head)
                preCommitHook?.invoke(conn, eventId)
                conn.commit()
                return SubmitResult(
                    outcome = "COMMITTED",
                    t3ActId = actId,
                    eventId = eventId,
                    stagedProposalId = null,
                    recordedSeq = seq,
                    t3Seq = t3Seq,
                    contentSha256 = contentSha,
                    envelopes = sealedEnvelopes,
                    outboxId = outboxId,
                )
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                if (e is Layer0Error) throw e
                if (e is SQLException && e.sqlState == "23503" && (e.message?.contains("key_ownership") == true)) {
                    throw Layer0Error("ERR_CROSS_TENANT_DEK_FORBIDDEN", "Foreign key blocked cross-tenant DEK reuse: ${e.message}")
                }
                throw e
            }
        }
    }

    private fun lookupRecordVersion(conn: Connection, entityId: String, recordType: String, recordId: UUID): Int {
        conn.prepareStatement(
            "SELECT version_no FROM record_head WHERE entity_id = ? AND record_type = ? AND record_id = ?",
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, recordType)
            ps.setObject(3, recordId)
            ps.executeQuery().use { rs ->
                return if (rs.next()) rs.getInt("version_no") else 0
            }
        }
    }

    private fun lookupHeadEventId(conn: Connection, entityId: String, recordType: String, recordId: UUID): UUID? {
        conn.prepareStatement(
            "SELECT head_event_id FROM record_head WHERE entity_id = ? AND record_type = ? AND record_id = ?",
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, recordType)
            ps.setObject(3, recordId)
            ps.executeQuery().use { rs ->
                return if (rs.next()) rs.getObject("head_event_id") as UUID else null
            }
        }
    }

    private fun insertEventAndDerived(
        conn: Connection,
        entityId: String,
        chainId: String,
        recordedSeq: Long,
        recordedAt: Instant,
        occurredOn: LocalDate,
        governingContractSignedOn: LocalDate? = null,
        attributedPeriod: String,
        bookId: String,
        packId: String,
        recordType: String,
        recordId: UUID,
        versionNo: Int,
        status: String,
        compartmentId: String,
        targetRef: UUID?,
        payloadJson: String,
        textEnvelopesJson: String,
        contentSha256: String,
        actor: ActorRef,
        taint: TaintEnvelope,
        evidenceRefs: List<UUID>,
        authorityActId: UUID,
        eventId: UUID,
        legs: List<LedgerLegInput>,
        legIds: List<UUID>,
    ) {
        val evZkLeaf = CanonicalJson.computeEventZkLeaf(
            entityId = entityId,
            eventId = eventId,
            recordedSeq = recordedSeq,
            occurredOn = occurredOn,
            governingContractSignedOn = governingContractSignedOn,
            attributedPeriod = attributedPeriod,
            bookId = bookId,
            recordType = recordType,
            contentSha256 = contentSha256,
        )
        val insEv = """
            INSERT INTO event (
                event_id, core_schema_version, entity_id, chain_id, recorded_seq, recorded_at,
                occurred_on, governing_contract_signed_on, attributed_period, book_id, pack_id, record_type, record_id,
                version_no, status, compartment_id, target_ref,
                payload_json, text_envelopes_json, content_sha256, zk_leaf_sha256,
                actor_ref, taint_envelope, evidence_refs, authority_act_id
            ) VALUES (
                ?,5,?,?,?,?,
                ?,?,?,?,?,?,?,
                ?,?,?,?,
                ?::jsonb,?::jsonb,?,?,
                ?::jsonb,?::jsonb,?,?
            )
        """.trimIndent()
        conn.prepareStatement(insEv).use { ps ->
            ps.setObject(1, eventId)
            ps.setString(2, entityId)
            ps.setString(3, chainId)
            ps.setLong(4, recordedSeq)
            ps.setTimestamp(5, Timestamp.from(recordedAt))
            ps.setObject(6, occurredOn)
            if (governingContractSignedOn != null) ps.setObject(7, governingContractSignedOn) else ps.setNull(7, java.sql.Types.DATE)
            ps.setString(8, attributedPeriod)
            ps.setString(9, bookId)
            ps.setString(10, packId)
            ps.setString(11, recordType)
            ps.setObject(12, recordId)
            ps.setInt(13, versionNo)
            ps.setString(14, status)
            ps.setString(15, compartmentId)
            if (targetRef != null) ps.setObject(16, targetRef) else ps.setNull(16, java.sql.Types.OTHER)
            ps.setString(17, payloadJson)
            ps.setString(18, textEnvelopesJson)
            ps.setString(19, contentSha256)
            ps.setBytes(20, evZkLeaf)
            ps.setString(21, CanonicalJson.serialize(actor.toCanonicalMap()))
            ps.setString(22, CanonicalJson.serialize(taint.toCanonicalMap()))
            ps.setArray(23, conn.createArrayOf("uuid", evidenceRefs.toTypedArray()))
            ps.setObject(24, authorityActId)
            ps.executeUpdate()
        }

        val upsertHead = """
            INSERT INTO record_head (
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
        """.trimIndent()
        conn.prepareStatement(upsertHead).use { ps ->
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
                INSERT INTO ledger_leg (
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
                    if (l.anchorRefIdx != null) ps.setShort(26, l.anchorRefIdx) else ps.setNull(26, java.sql.Types.SMALLINT)
                    ps.setBytes(27, legZk)
                    ps.setObject(28, authorityActId)
                    ps.addBatch()
                }
                ps.executeBatch()
            }

            data class BalCurKey(
                val bookId: String,
                val resourceClass: String,
                val itemId: String,
                val lotId: String,
                val accountOrBinId: String,
                val stockStatus: String,
                val unitCode: String,
                val unitScale: Short,
                val functionalCurrency: String,
            ) : Comparable<BalCurKey> {
                override fun compareTo(other: BalCurKey): Int =
                    compareValuesBy(
                        this, other,
                        { it.bookId }, { it.resourceClass }, { it.itemId }, { it.lotId },
                        { it.accountOrBinId }, { it.stockStatus }, { it.unitCode }, { it.unitScale }, { it.functionalCurrency },
                    )
            }
            data class BalAccum(var txn: Long = 0L, var func: Long = 0L, var allowNeg: Boolean = false)

            // Pre-aggregate per PK in sorted order so JDBC reWriteBatchedInserts never hits PG ON CONFLICT duplicate-row error.
            val curAgg = java.util.TreeMap<BalCurKey, BalAccum>()
            for (l in legs) {
                val k = BalCurKey(
                    l.bookId, l.resourceClass, l.itemId, l.lotId, l.accountOrBinId,
                    l.stockStatus, l.amount.unitCode, l.amount.unitScale, l.functionalCurrency,
                )
                val acc = curAgg.getOrPut(k) { BalAccum() }
                acc.txn += l.amount.amountMinor
                acc.func += l.functionalAmount
                acc.allowNeg = acc.allowNeg || l.allowNegativeBin
            }

            val upsertBal = """
                INSERT INTO balance_current (
                    entity_id, book_id, resource_class, item_id, lot_id, account_or_bin_id, stock_status,
                    unit_code, unit_scale, functional_currency, txn_balance, functional_balance,
                    allow_negative_bin, updated_at_seq
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT (entity_id, book_id, resource_class, item_id, lot_id, account_or_bin_id, stock_status, unit_code, unit_scale, functional_currency)
                DO UPDATE SET
                    txn_balance = balance_current.txn_balance + EXCLUDED.txn_balance,
                    functional_balance = balance_current.functional_balance + EXCLUDED.functional_balance,
                    updated_at_seq = EXCLUDED.updated_at_seq
            """.trimIndent()
            conn.prepareStatement(upsertBal).use { ps ->
                for ((k, acc) in curAgg) {
                    ps.setString(1, entityId)
                    ps.setString(2, k.bookId)
                    ps.setString(3, k.resourceClass)
                    ps.setString(4, k.itemId)
                    ps.setString(5, k.lotId)
                    ps.setString(6, k.accountOrBinId)
                    ps.setString(7, k.stockStatus)
                    ps.setString(8, k.unitCode)
                    ps.setShort(9, k.unitScale)
                    ps.setString(10, k.functionalCurrency)
                    ps.setLong(11, acc.txn)
                    ps.setLong(12, acc.func)
                    ps.setBoolean(13, acc.allowNeg)
                    ps.setLong(14, recordedSeq)
                    ps.addBatch()
                }
                ps.executeBatch()
            }

            data class BalPerKey(
                val bookId: String,
                val resourceClass: String,
                val accountOrBinId: String,
                val unitCode: String,
                val unitScale: Short,
                val functionalCurrency: String,
            ) : Comparable<BalPerKey> {
                override fun compareTo(other: BalPerKey): Int =
                    compareValuesBy(
                        this, other,
                        { it.bookId }, { it.resourceClass }, { it.accountOrBinId },
                        { it.unitCode }, { it.unitScale }, { it.functionalCurrency },
                    )
            }
            val perAgg = java.util.TreeMap<BalPerKey, BalAccum>()
            for (l in legs) {
                val k = BalPerKey(
                    l.bookId, l.resourceClass, l.accountOrBinId,
                    l.amount.unitCode, l.amount.unitScale, l.functionalCurrency,
                )
                val acc = perAgg.getOrPut(k) { BalAccum() }
                acc.txn += l.amount.amountMinor
                acc.func += l.functionalAmount
            }

            val upsertPeriodBal = """
                INSERT INTO balance_period (
                    entity_id, book_id, period_id, resource_class, account_or_bin_id,
                    unit_code, unit_scale, functional_currency, txn_balance, functional_balance, updated_at_seq
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT (entity_id, book_id, period_id, resource_class, account_or_bin_id, unit_code, unit_scale, functional_currency)
                DO UPDATE SET
                    txn_balance = balance_period.txn_balance + EXCLUDED.txn_balance,
                    functional_balance = balance_period.functional_balance + EXCLUDED.functional_balance,
                    updated_at_seq = EXCLUDED.updated_at_seq
            """.trimIndent()
            conn.prepareStatement(upsertPeriodBal).use { ps ->
                for ((k, acc) in perAgg) {
                    ps.setString(1, entityId)
                    ps.setString(2, k.bookId)
                    ps.setString(3, attributedPeriod)
                    ps.setString(4, k.resourceClass)
                    ps.setString(5, k.accountOrBinId)
                    ps.setString(6, k.unitCode)
                    ps.setShort(7, k.unitScale)
                    ps.setString(8, k.functionalCurrency)
                    ps.setLong(9, acc.txn)
                    ps.setLong(10, acc.func)
                    ps.setLong(11, recordedSeq)
                    ps.addBatch()
                }
                ps.executeBatch()
            }
        }
    }

    /**
     * Spec 4A v5.2 §4.1 `sign_batch()` with <=25 hard cap, homogeneous 5C guards, folded SIGN:BATCH_ROOT WYSIWYS,
     * and exact Two-Way CAS-Drift SAVEPOINT split (zero hot-path DDL).
     */
    fun signBatch(
        entityId: EntityId,
        itemDecisions: List<BatchItemDecision>,
        actor: ActorRef,
        originSurface: OriginSurface = OriginSurface.APPROVAL_DESK_R5,
        maxBatchSize: Int = 25,
        precedentOptIn: Map<String, Any?>? = null,
        chainId: String = "default",
        nowUtc: Instant? = null,
    ): SignBatchResult {
        if (originSurface != OriginSurface.APPROVAL_DESK_R5) {
            throw Layer0Error("ERR_WORKSPACE_SIGN_FORBIDDEN", "sign_batch requires APPROVAL_DESK_R5, got $originSurface")
        }
        if (actor.actorKind != ActorKind.HUMAN) {
            throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "Only active human seats may execute sign_batch")
        }
        if (precedentOptIn != null || itemDecisions.any { it.saveAsPrecedent }) {
            throw Layer0Error("ERR_PRECEDENT_FASTPATH_FORBIDDEN", "Precedent opt-in forbidden in sign_batch")
        }
        val effectiveCap = minOf(maxBatchSize, 25)
        if (itemDecisions.isEmpty() || itemDecisions.size > effectiveCap) {
            throw Layer0Error("ERR_BATCH_EXCEEDS_CAP", "Batch size ${itemDecisions.size} outside 1..$effectiveCap")
        }
        val uniqueIds = itemDecisions.map { it.proposalId }.toSet()
        if (uniqueIds.size != itemDecisions.size) {
            throw Layer0Error("ERR_BATCH_FORBIDDEN_ITEM", "Duplicate proposal_id in sign_batch")
        }

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                // Canonical lock order: entity chain head FIRST -> staged_proposal rows sorted by UUID SECOND.
                val head = lockChainHead(conn, entityId.value, chainId)
                if (head.forkHalted) {
                    throw Layer0Error("ERR_CHAIN_FORK_HALTED", "Entity chain fork-halted")
                }
                val effNow = clampMonotonicNow(nowUtc, dbClockNow(conn), head.lastRecordedAt)
                verifyActiveActor(conn, entityId.value, actor, effNow)

                val boundPrincipalKey = lookupActivePrincipalKey(conn, entityId.value, actor.seatId!!, actor.personTokenId!!)

                data class PropRow(
                    val proposalId: UUID,
                    val chainId: String,
                    val primaryPackId: String,
                    val recordType: String,
                    val recordId: UUID?,
                    val expectedVersion: Int?,
                    val expectedHeadEventId: UUID?,
                    val proposerPersonTokenId: String?,
                    val proposerPrincipalKeyId: String?,
                    val bundlePayloadJson: String,
                    val proposalContentSha256: String,
                    val taintEnvelopeJson: String,
                    val uiLaneLabel: String,
                    val batchGroupKey: String?,
                    val exposureMinor: Long,
                    val currencyCode: String,
                    val requires2fa: Boolean,
                    val isBindingExternalContract: Boolean,
                    val isSpotOverride: Boolean,
                    val isUnwindCard: Boolean,
                    val isSysOp: Boolean,
                    val hasC05Conflict: Boolean,
                    val violationFlags: List<String>,
                    val requiredHighRiskAcks: List<String>,
                    val status: String,
                )

                val byId = linkedMapOf<UUID, PropRow>()
                val lockSql = """
                    SELECT proposal_id, chain_id, primary_pack_id, record_type, record_id,
                           expected_version, expected_head_event_id,
                           proposer_person_token_id, proposer_principal_key_id,
                           bundle_payload_json::text, proposal_content_sha256, taint_envelope_json::text,
                           ui_lane_label, batch_group_key, exposure_minor, currency_code,
                           requires_2fa, is_binding_external_contract, is_spot_override, is_unwind_card,
                           is_sys_op, has_c05_conflict, violation_flags, required_high_risk_acks, status
                    FROM staged_proposal
                    WHERE entity_id = ? AND proposal_id = ANY(?)
                    ORDER BY proposal_id ASC
                    FOR UPDATE
                """.trimIndent()
                conn.prepareStatement(lockSql).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setArray(2, conn.createArrayOf("uuid", uniqueIds.sorted().toTypedArray()))
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            @Suppress("UNCHECKED_CAST")
                            val vFlags = (rs.getArray("violation_flags").array as Array<String>).toList()
                            @Suppress("UNCHECKED_CAST")
                            val acks = (rs.getArray("required_high_risk_acks").array as Array<String>).toList()
                            val pid = rs.getObject("proposal_id") as UUID
                            byId[pid] = PropRow(
                                proposalId = pid,
                                chainId = rs.getString("chain_id"),
                                primaryPackId = rs.getString("primary_pack_id"),
                                recordType = rs.getString("record_type"),
                                recordId = rs.getObject("record_id") as? UUID,
                                expectedVersion = (rs.getObject("expected_version") as? Number)?.toInt(),
                                expectedHeadEventId = rs.getObject("expected_head_event_id") as? UUID,
                                proposerPersonTokenId = rs.getString("proposer_person_token_id"),
                                proposerPrincipalKeyId = rs.getString("proposer_principal_key_id"),
                                bundlePayloadJson = rs.getString("bundle_payload_json"),
                                proposalContentSha256 = rs.getString("proposal_content_sha256"),
                                taintEnvelopeJson = rs.getString("taint_envelope_json"),
                                uiLaneLabel = rs.getString("ui_lane_label"),
                                batchGroupKey = rs.getString("batch_group_key"),
                                exposureMinor = rs.getLong("exposure_minor"),
                                currencyCode = rs.getString("currency_code"),
                                requires2fa = rs.getBoolean("requires_2fa"),
                                isBindingExternalContract = rs.getBoolean("is_binding_external_contract"),
                                isSpotOverride = rs.getBoolean("is_spot_override"),
                                isUnwindCard = rs.getBoolean("is_unwind_card"),
                                isSysOp = rs.getBoolean("is_sys_op"),
                                hasC05Conflict = rs.getBoolean("has_c05_conflict"),
                                violationFlags = vFlags,
                                requiredHighRiskAcks = acks,
                                status = rs.getString("status"),
                            )
                        }
                    }
                }
                if (byId.size != uniqueIds.size) {
                    throw Layer0Error("ERR_BATCH_FORBIDDEN_ITEM", "One or more staged proposals missing")
                }

                val first = byId[itemDecisions.first().proposalId]!!
                if (first.batchGroupKey.isNullOrBlank()) {
                    throw Layer0Error("ERR_BATCH_FORBIDDEN_ITEM", "Batch items require non-null batch_group_key")
                }
                val hKey = listOf(first.primaryPackId, first.recordType, first.currencyCode, first.batchGroupKey, first.chainId)
                if (first.chainId != chainId) {
                    throw Layer0Error("ERR_BATCH_NOT_HOMOGENEOUS", "Proposal chain_id '${first.chainId}' != '$chainId'")
                }

                var approvedExposureSum = 0L
                for (dec in itemDecisions) {
                    val sp = byId[dec.proposalId]!!
                    if (dec.decision !in setOf("APPROVE", "REJECT", "SKIP")) {
                        throw Layer0Error("ERR_BATCH_FORBIDDEN_ITEM", "Invalid decision '${dec.decision}'")
                    }
                    if (sp.status != "PENDING_APPROVAL") {
                        throw Layer0Error("ERR_BATCH_FORBIDDEN_ITEM", "Proposal ${sp.proposalId} status=${sp.status}")
                    }
                    if (sp.exposureMinor < 0L) {
                        throw Layer0Error("ERR_BATCH_FORBIDDEN_ITEM", "Negative exposure forbidden in sign_batch")
                    }
                    val curKey = listOf(sp.primaryPackId, sp.recordType, sp.currencyCode, sp.batchGroupKey, sp.chainId)
                    if (curKey != hKey) {
                        throw Layer0Error("ERR_BATCH_NOT_HOMOGENEOUS", "Heterogeneous item ${sp.proposalId}")
                    }
                    if (sp.uiLaneLabel != "5C" || sp.requires2fa || sp.isBindingExternalContract ||
                        sp.isSpotOverride || sp.isUnwindCard || sp.isSysOp || sp.hasC05Conflict ||
                        sp.violationFlags.isNotEmpty() || sp.requiredHighRiskAcks.isNotEmpty() ||
                        parseTaintEnvelope(sp.taintEnvelopeJson).origin == OriginTaint.EXTERNAL_UNTRUSTED
                    ) {
                        throw Layer0Error("ERR_BATCH_FORBIDDEN_ITEM", "Forbidden high-risk/untrusted/non-5C item ${sp.proposalId}")
                    }
                    if (dec.decision == "APPROVE") {
                        approvedExposureSum += sp.exposureMinor
                    }
                }

                var maxSingle = -1L
                var max24h = -1L
                conn.prepareStatement(
                    """
                    SELECT max_amount_minor, max_24h_amount_minor
                    FROM b3a_authority_matrix
                    WHERE entity_id = ? AND seat_id = ? AND pack_id = ? AND record_type = ? AND currency_code = ? AND valid_to_seq IS NULL
                    ORDER BY valid_from_seq DESC LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, actor.seatId!!)
                    ps.setString(3, first.primaryPackId)
                    ps.setString(4, first.recordType)
                    ps.setString(5, first.currencyCode)
                    ps.executeQuery().use { rs ->
                        if (rs.next()) {
                            maxSingle = rs.getLong("max_amount_minor")
                            max24h = rs.getLong("max_24h_amount_minor")
                        }
                    }
                }
                if (maxSingle < 0L || approvedExposureSum > maxSingle) {
                    throw Layer0Error("ERR_BATCH_EXCEEDS_CAP", "Batch exposure $approvedExposureSum exceeds single cap $maxSingle")
                }
                val prior24h = conn.prepareStatement(
                    """
                    SELECT COALESCE(SUM(exposure_minor), 0)
                    FROM staged_proposal
                    WHERE entity_id = ? AND primary_pack_id = ? AND record_type = ? AND currency_code = ?
                      AND status = 'APPROVED_COMMITTED' AND updated_at_utc >= ? AND updated_at_utc <= ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, first.primaryPackId)
                    ps.setString(3, first.recordType)
                    ps.setString(4, first.currencyCode)
                    ps.setTimestamp(5, Timestamp.from(effNow.minusSeconds(86_400)))
                    ps.setTimestamp(6, Timestamp.from(effNow))
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                if (prior24h + approvedExposureSum > max24h) {
                    throw Layer0Error("ERR_BATCH_EXCEEDS_CAP", "Rolling 24h exposure ${prior24h + approvedExposureSum} exceeds $max24h")
                }

                val batchDocText = CanonicalJson.serialize(
                    mapOf(
                        "schema" to "SignerSawBatchDoc_V1",
                        "entity_id" to entityId.value,
                        "pack_id" to first.primaryPackId,
                        "record_type" to first.recordType,
                        "currency_code" to first.currencyCode,
                        "approved_exposure_sum" to approvedExposureSum,
                        "items" to itemDecisions.map {
                            mapOf(
                                "proposal_id" to it.proposalId.toString(),
                                "decision" to it.decision,
                                "target_content_sha256" to it.targetContentSha256,
                                "exposure_minor" to byId[it.proposalId]!!.exposureMinor,
                            )
                        },
                    ),
                )
                val batchManifestSha = CanonicalJson.sha256Tagged(batchDocText)
                val batchActId = UUID.randomUUID()
                insertSealedAct(
                    conn = conn,
                    head = head,
                    actId = batchActId,
                    bundleId = UUID.randomUUID(),
                    bundleSha256 = batchManifestSha,
                    actKind = "SIGN:BATCH_ROOT",
                    outcome = "BATCH_SEALED",
                    uiLaneLabel = "5C",
                    committedIds = itemDecisions.map { it.proposalId.toString() },
                    stagedProposalId = null,
                    signatureScope = "BOUNDED_BATCH",
                    authorityBasis = "B3A_AUTHORITY_MATRIX",
                    signerSawText = batchDocText,
                    signerSawSha256 = batchManifestSha,
                    parentBatchActId = null,
                    actMetadataJson = CanonicalJson.serialize(mapOf("item_count" to itemDecisions.size)),
                    actor = actor,
                    modelOrigin = "NONE",
                    modelSnapshotId = "NONE",
                    networkState = "ROOM1_ZERO_EGRESS",
                    actPayloadSha256 = batchManifestSha,
                    b1RowHashesJson = "[]",
                    effNow = effNow,
                    bumpRecordedSeq = false,
                )

                val outcomes = mutableListOf<BatchItemOutcome>()
                for ((idx, dec) in itemDecisions.withIndex()) {
                    val sp = byId[dec.proposalId]!!
                    if (dec.decision == "SKIP") {
                        outcomes.add(BatchItemOutcome(sp.proposalId, "SKIPPED", "PENDING_APPROVAL", null, null, null))
                        continue
                    }
                    if (dec.decision == "REJECT") {
                        val rejActId = UUID.randomUUID()
                        val rejSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(mapOf("reject" to sp.proposalId.toString())))
                        insertSealedAct(
                            conn = conn, head = head, actId = rejActId, bundleId = UUID.randomUUID(),
                            bundleSha256 = rejSha, actKind = "SIGN:BATCH_ITEM_REJECT", outcome = "REJECTED",
                            uiLaneLabel = "5C", committedIds = emptyList(), stagedProposalId = sp.proposalId,
                            signatureScope = "BOUNDED_BATCH", authorityBasis = "B3A_AUTHORITY_MATRIX",
                            signerSawText = null, signerSawSha256 = batchManifestSha, parentBatchActId = batchActId,
                            actMetadataJson = "{}", actor = actor, modelOrigin = "NONE", modelSnapshotId = "NONE",
                            networkState = "ROOM1_ZERO_EGRESS", actPayloadSha256 = rejSha, b1RowHashesJson = "[]",
                            effNow = effNow, bumpRecordedSeq = false,
                        )
                        PiiVault.scrubStagedFieldKeysInTx(conn, entityId, sp.proposalId)
                        updateProposalStatus(conn, sp.proposalId, "REJECTED", effNow)
                        outcomes.add(BatchItemOutcome(sp.proposalId, "REJECTED", "REJECTED", rejActId, null, null))
                        continue
                    }

                    if (sp.proposerPersonTokenId == actor.personTokenId || sp.proposerPrincipalKeyId == boundPrincipalKey) {
                        val blkActId = UUID.randomUUID()
                        val blkSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(mapOf("maker_checker_block" to sp.proposalId.toString())))
                        insertSealedAct(
                            conn = conn, head = head, actId = blkActId, bundleId = UUID.randomUUID(),
                            bundleSha256 = blkSha, actKind = "SIGN:BATCH_ITEM_BLOCKED", outcome = "DENIED_MAKER_CHECKER",
                            uiLaneLabel = "5C", committedIds = emptyList(), stagedProposalId = sp.proposalId,
                            signatureScope = "BOUNDED_BATCH", authorityBasis = "MAKER_CHECKER_GUARD",
                            signerSawText = null, signerSawSha256 = batchManifestSha, parentBatchActId = batchActId,
                            actMetadataJson = "{}", actor = actor, modelOrigin = "NONE", modelSnapshotId = "NONE",
                            networkState = "ROOM1_ZERO_EGRESS", actPayloadSha256 = blkSha, b1RowHashesJson = "[]",
                            effNow = effNow, bumpRecordedSeq = false,
                        )
                        outcomes.add(BatchItemOutcome(sp.proposalId, "BLOCKED", "PENDING_APPROVAL", blkActId, null, "ERR_MAKER_CHECKER_VIOLATION"))
                        continue
                    }

                    val savepoint = conn.setSavepoint("sp_batch_item_$idx")
                    val headBeforeItem = head.copyState()
                    var recordHeadDrifted = false

                    if (sp.recordId != null && (sp.expectedVersion != null || sp.expectedHeadEventId != null)) {
                        conn.prepareStatement(
                            "SELECT version_no, head_event_id FROM record_head WHERE entity_id = ? AND record_type = ? AND record_id = ? FOR UPDATE",
                        ).use { ps ->
                            ps.setString(1, entityId.value)
                            ps.setString(2, sp.recordType)
                            ps.setObject(3, sp.recordId)
                            ps.executeQuery().use { rs ->
                                if (!rs.next()) {
                                    if ((sp.expectedVersion ?: 0) > 0 || sp.expectedHeadEventId != null) {
                                        recordHeadDrifted = true
                                    }
                                } else {
                                    val actualVer = rs.getInt("version_no")
                                    val actualEv = rs.getObject("head_event_id") as UUID
                                    if ((sp.expectedVersion != null && actualVer != sp.expectedVersion) ||
                                        (sp.expectedHeadEventId != null && actualEv != sp.expectedHeadEventId)
                                    ) {
                                        recordHeadDrifted = true
                                    }
                                }
                            }
                        }
                    }

                    if (recordHeadDrifted) {
                        conn.rollback(savepoint)
                        conn.releaseSavepoint(savepoint)
                        restoreHead(head, headBeforeItem)
                        val invActId = UUID.randomUUID()
                        val invSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(mapOf("cas_invalidated" to sp.proposalId.toString())))
                        insertSealedAct(
                            conn = conn, head = head, actId = invActId, bundleId = UUID.randomUUID(),
                            bundleSha256 = invSha, actKind = "SIGN:BATCH_CAS_INVALIDATED", outcome = "DENIED_CAS_RECORD_HEAD_MUTATED",
                            uiLaneLabel = "5C", committedIds = emptyList(), stagedProposalId = sp.proposalId,
                            signatureScope = "BOUNDED_BATCH", authorityBasis = "CAS_GUARD",
                            signerSawText = null, signerSawSha256 = batchManifestSha, parentBatchActId = batchActId,
                            actMetadataJson = "{}", actor = actor, modelOrigin = "NONE", modelSnapshotId = "NONE",
                            networkState = "ROOM1_ZERO_EGRESS", actPayloadSha256 = invSha, b1RowHashesJson = "[]",
                            effNow = effNow, bumpRecordedSeq = false,
                        )
                        PiiVault.scrubStagedFieldKeysInTx(conn, entityId, sp.proposalId)
                        updateProposalStatus(conn, sp.proposalId, "SUPERSEDED_INVALIDATED", effNow)
                        outcomes.add(
                            BatchItemOutcome(sp.proposalId, "CAS_INVALIDATED", "SUPERSEDED_INVALIDATED", invActId, null, "ERR_CAS_RECORD_HEAD_MUTATED"),
                        )
                        continue
                    }

                    if (dec.targetContentSha256 != sp.proposalContentSha256) {
                        conn.rollback(savepoint)
                        conn.releaseSavepoint(savepoint)
                        restoreHead(head, headBeforeItem)
                        val staleActId = UUID.randomUUID()
                        val staleSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(mapOf("stale_ui" to sp.proposalId.toString())))
                        insertSealedAct(
                            conn = conn, head = head, actId = staleActId, bundleId = UUID.randomUUID(),
                            bundleSha256 = staleSha, actKind = "SIGN:BATCH_STALE_UI_RETRY", outcome = "DENIED_STALE_UI_HASH",
                            uiLaneLabel = "5C", committedIds = emptyList(), stagedProposalId = sp.proposalId,
                            signatureScope = "BOUNDED_BATCH", authorityBasis = "WYSIWYS_GUARD",
                            signerSawText = null, signerSawSha256 = batchManifestSha, parentBatchActId = batchActId,
                            actMetadataJson = "{}", actor = actor, modelOrigin = "NONE", modelSnapshotId = "NONE",
                            networkState = "ROOM1_ZERO_EGRESS", actPayloadSha256 = staleSha, b1RowHashesJson = "[]",
                            effNow = effNow, bumpRecordedSeq = false,
                        )
                        outcomes.add(
                            BatchItemOutcome(sp.proposalId, "STALE_UI_RETRY", "PENDING_APPROVAL", staleActId, null, "ERR_WYSIWYS_MISMATCH"),
                        )
                        continue
                    }

                    val rootNode = CanonicalJson.mapper.readTree(sp.bundlePayloadJson)
                    val attributedPeriod = PeriodId(
                        rootNode.get("attributed_period")?.asText()
                            ?: periodFmt.format(effNow.atZone(kstZone).toLocalDate()),
                    )
                    assertPeriodProvisioned(conn, attributedPeriod)
                    val occurredOn = LocalDate.parse(
                        rootNode.get("occurred_on")?.asText() ?: effNow.atZone(kstZone).toLocalDate().toString(),
                    )
                    val bookId = rootNode.get("book_id")?.asText() ?: "STATUTORY"
                    val compartmentId = rootNode.get("compartment_id")?.asText() ?: "DEFAULT"
                    val recId = sp.recordId ?: UUID.randomUUID()
                    val preservedTaint = parseTaintEnvelope(sp.taintEnvelopeJson)
                    val nextVer = lookupRecordVersion(conn, entityId.value, sp.recordType, recId) + 1
                    val itemEventId = UUID.randomUUID()
                    val itemActId = UUID.randomUUID()
                    val parsedLegs = parseStagedLegs(rootNode.get("legs"))
                    assertBalancedLegs(parsedLegs)
                    val legIds = parsedLegs.map { UUID.randomUUID() }
                    val payloadNode = rootNode.get("payload")
                    val payloadJson = if (payloadNode != null) CanonicalJson.mapper.writeValueAsString(payloadNode) else "{}"
                    val envelopesNode = rootNode.get("staged_text_envelopes")
                    val envelopesJson = if (envelopesNode != null) CanonicalJson.mapper.writeValueAsString(envelopesNode) else "{}"
                    val itemContentSha = CanonicalJson.sha256Tagged(sp.proposalContentSha256 + ":$itemEventId:$nextVer")
                    val itemB1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to itemEventId.toString(), "sha256" to itemContentSha)))
                    val itemCommittedIds = listOf(itemEventId.toString()) + legIds.map { it.toString() }

                    val (itemRecSeq, _) = insertSealedAct(
                        conn = conn, head = head, actId = itemActId, bundleId = UUID.randomUUID(),
                        bundleSha256 = sp.proposalContentSha256, actKind = "SIGN:BATCH_ITEM_APPROVE", outcome = "COMMITTED",
                        uiLaneLabel = "5C", committedIds = itemCommittedIds, stagedProposalId = sp.proposalId,
                        signatureScope = "BOUNDED_BATCH", authorityBasis = "B3A_AUTHORITY_MATRIX",
                        signerSawText = null, signerSawSha256 = batchManifestSha, parentBatchActId = batchActId,
                        actMetadataJson = "{}", actor = actor, modelOrigin = "NONE", modelSnapshotId = "NONE",
                        networkState = "ROOM1_ZERO_EGRESS", actPayloadSha256 = itemContentSha, b1RowHashesJson = itemB1Hashes,
                        effNow = effNow, bumpRecordedSeq = true,
                    )
                    insertEventAndDerived(
                        conn = conn,
                        entityId = entityId.value,
                        chainId = sp.chainId,
                        recordedSeq = itemRecSeq!!,
                        recordedAt = effNow,
                        occurredOn = occurredOn,
                        attributedPeriod = attributedPeriod.value,
                        bookId = bookId,
                        packId = sp.primaryPackId,
                        recordType = sp.recordType,
                        recordId = recId,
                        versionNo = nextVer,
                        status = "APPROVED_COMMITTED",
                        compartmentId = compartmentId,
                        targetRef = null,
                        payloadJson = payloadJson,
                        textEnvelopesJson = envelopesJson,
                        contentSha256 = itemContentSha,
                        actor = actor,
                        taint = preservedTaint,
                        evidenceRefs = emptyList(),
                        authorityActId = itemActId,
                        eventId = itemEventId,
                        legs = parsedLegs,
                        legIds = legIds,
                    )
                    PiiVault.rebindStagedFieldKeysInTx(conn, entityId, sp.proposalId, itemEventId)
                    updateProposalStatus(conn, sp.proposalId, "APPROVED_COMMITTED", effNow)
                    conn.releaseSavepoint(savepoint)
                    outcomes.add(BatchItemOutcome(sp.proposalId, "COMMITTED", "APPROVED_COMMITTED", itemActId, itemEventId, null))
                }

                persistChainHead(conn, head)
                conn.commit()
                return SignBatchResult(batchActId, batchManifestSha, outcomes)
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    private fun parseTaintEnvelope(json: String): TaintEnvelope {
        val node = CanonicalJson.mapper.readTree(json)
        val origin = OriginTaint.valueOf(node.get("origin")?.asText() ?: OriginTaint.INTERNAL_TRUSTED.name)
        val verified = node.get("verified")?.asBoolean() ?: false
        val fenceTags = node.get("fence_tags")?.map { it.asText() } ?: emptyList()
        val overlayIds = node.get("overlay_ids")?.map { it.asText() } ?: emptyList()
        val cw = node.get("crosswalk_state")?.asInt() ?: 1
        return TaintEnvelope(origin, verified, fenceTags, overlayIds, cw)
    }

    private fun parseStagedLegs(node: com.fasterxml.jackson.databind.JsonNode?): List<LedgerLegInput> {
        if (node == null || !node.isArray) return emptyList()
        return node.map { l ->
            LedgerLegInput(
                bookId = l.get("book_id")?.asText() ?: "STATUTORY",
                compartmentId = l.get("compartment_id")?.asText() ?: "DEFAULT",
                resourceClass = l.get("resource_class")?.asText() ?: "CURRENCY",
                itemId = l.get("item_id")?.asText() ?: "",
                lotId = l.get("lot_id")?.asText() ?: "",
                accountOrBinId = l.get("account_or_bin_id").asText(),
                stockStatus = l.get("stock_status")?.asText() ?: "N_A",
                amount = MinorAmount(
                    amountMinor = l.get("txn_amount").asLong(),
                    unitCode = l.get("unit_code")?.asText() ?: "KRW",
                    unitScale = (l.get("unit_scale")?.asInt() ?: 0).toShort(),
                ),
                functionalCurrency = l.get("functional_currency")?.asText() ?: "KRW",
                functionalAmount = l.get("functional_amount").asLong(),
                partyId = l.get("party_id")?.takeIf { !it.isNull }?.asText(),
            )
        }
    }

    private fun lookupActivePrincipalKey(conn: Connection, entityId: String, seatId: String, personTokenId: String): String {
        conn.prepareStatement(
            """
            SELECT principal_key_id FROM t1_seat_holding
            WHERE entity_id = ? AND seat_id = ? AND person_token_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId)
            ps.setString(2, seatId)
            ps.setString(3, personTokenId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) throw Layer0Error("ERR_SIGNER_NOT_SEATED", "Signer $seatId/$personTokenId has no active holding")
                return rs.getString("principal_key_id")
            }
        }
    }

    private fun updateProposalStatus(conn: Connection, proposalId: UUID, newStatus: String, effNow: Instant) {
        conn.prepareStatement("UPDATE staged_proposal SET status = ?, updated_at_utc = ? WHERE proposal_id = ?").use { ps ->
            ps.setString(1, newStatus)
            ps.setTimestamp(2, Timestamp.from(effNow))
            ps.setObject(3, proposalId)
            ps.executeUpdate()
        }
    }

    /**
     * Mid-flight temporal seat handover (blocks >60s retroactive backdating).
     */
    fun handoverSeat(
        entityId: EntityId,
        seatId: String,
        newPersonTokenId: String,
        newPrincipalKeyId: String,
        effectiveFromUtc: Instant,
        actor: ActorRef,
        attributedPeriod: PeriodId,
        chainId: String = "default",
    ): UUID {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = lockChainHead(conn, entityId.value, chainId)
                val dbNow = dbClockNow(conn)
                if (effectiveFromUtc.isBefore(dbNow.minusSeconds(60))) {
                    throw Layer0Error(
                        "ERR_RETROACTIVE_AUTHORITY_FORBIDDEN",
                        "Cannot backdate seat holding >60s behind DB clock ($effectiveFromUtc < $dbNow)",
                    )
                }
                val effNow = clampMonotonicNow(null, dbNow, head.lastRecordedAt)
                if (querySeatStatus(conn, entityId.value, seatId) != "ACTIVE") {
                    throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Cannot hand over inactive/abolished seat $seatId")
                }
                assertPeriodProvisioned(conn, attributedPeriod)

                val actId = UUID.randomUUID()
                val eventId = UUID.randomUUID()
                val payload = mapOf("seat_id" to seatId, "new_person_token_id" to newPersonTokenId)
                val payloadSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(payload))
                val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to eventId.toString(), "sha256" to payloadSha)))
                val (recSeq, _) = insertSealedAct(
                    conn = conn, head = head, actId = actId, bundleId = UUID.randomUUID(),
                    bundleSha256 = payloadSha, actKind = "SYS:ORG_SEAT_HANDOVER", outcome = "COMMITTED",
                    uiLaneLabel = "5D", committedIds = listOf(eventId.toString()), stagedProposalId = null,
                    signatureScope = null, authorityBasis = "SYS_HANDOVER",
                    signerSawText = null, signerSawSha256 = null, parentBatchActId = null,
                    actMetadataJson = "{}", actor = actor, modelOrigin = "NONE", modelSnapshotId = "NONE",
                    networkState = "ROOM1_ZERO_EGRESS", actPayloadSha256 = payloadSha, b1RowHashesJson = b1Hashes,
                    effNow = effNow, bumpRecordedSeq = true,
                )
                val seq = recSeq!!

                conn.prepareStatement(
                    "UPDATE t1_seat_holding SET valid_to_seq = ? WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL",
                ).use { ps ->
                    ps.setLong(1, seq)
                    ps.setString(2, entityId.value)
                    ps.setString(3, seatId)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "UPDATE t1_delegation SET valid_to_seq = ? WHERE entity_id = ? AND (from_seat_id = ? OR to_seat_id = ?) AND valid_to_seq IS NULL",
                ).use { ps ->
                    ps.setLong(1, seq)
                    ps.setString(2, entityId.value)
                    ps.setString(3, seatId)
                    ps.setString(4, seatId)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    """
                    INSERT INTO t1_seat_holding
                      (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq)
                    VALUES (?,?,?,?,?,?,'PRIMARY',?,?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, "hold_${UUID.randomUUID().toString().take(8)}")
                    ps.setString(3, entityId.value)
                    ps.setString(4, seatId)
                    ps.setString(5, newPersonTokenId)
                    ps.setString(6, newPrincipalKeyId)
                    ps.setTimestamp(7, Timestamp.from(effectiveFromUtc))
                    ps.setLong(8, seq)
                    ps.executeUpdate()
                }

                insertEventAndDerived(
                    conn = conn, entityId = entityId.value, chainId = chainId, recordedSeq = seq,
                    recordedAt = effNow, occurredOn = effNow.atZone(kstZone).toLocalDate(),
                    attributedPeriod = attributedPeriod.value, bookId = "STATUTORY", packId = "sys.core",
                    recordType = "sys.org_seat_handover", recordId = UUID.randomUUID(), versionNo = 1,
                    status = "COMMITTED", compartmentId = "GOV", targetRef = null,
                    payloadJson = CanonicalJson.serialize(payload), textEnvelopesJson = "{}",
                    contentSha256 = payloadSha, actor = actor, taint = TaintEnvelope(),
                    evidenceRefs = emptyList(), authorityActId = actId, eventId = eventId,
                    legs = emptyList(), legIds = emptyList(),
                )
                head.policyEpoch += 1L
                persistChainHead(conn, head)
                conn.commit()
                return actId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * Abolishes a seat atomically, closing active holdings, revoking delegations, and suspending sponsored agents.
     */
    fun abolishSeat(
        entityId: EntityId,
        seatId: String,
        actor: ActorRef,
        attributedPeriod: PeriodId,
        chainId: String = "default",
    ): UUID {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = lockChainHead(conn, entityId.value, chainId)
                val effNow = clampMonotonicNow(null, dbClockNow(conn), head.lastRecordedAt)
                assertPeriodProvisioned(conn, attributedPeriod)

                val actId = UUID.randomUUID()
                val eventId = UUID.randomUUID()
                val payload = mapOf("seat_id" to seatId, "status" to "ABOLISHED")
                val payloadSha = CanonicalJson.sha256Tagged(CanonicalJson.serialize(payload))
                val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to eventId.toString(), "sha256" to payloadSha)))
                val (recSeq, _) = insertSealedAct(
                    conn = conn, head = head, actId = actId, bundleId = UUID.randomUUID(),
                    bundleSha256 = payloadSha, actKind = "SYS:ORG_SEAT_ABOLISH", outcome = "COMMITTED",
                    uiLaneLabel = "5D", committedIds = listOf(eventId.toString()), stagedProposalId = null,
                    signatureScope = null, authorityBasis = "SYS_ABOLISH",
                    signerSawText = null, signerSawSha256 = null, parentBatchActId = null,
                    actMetadataJson = "{}", actor = actor, modelOrigin = "NONE", modelSnapshotId = "NONE",
                    networkState = "ROOM1_ZERO_EGRESS", actPayloadSha256 = payloadSha, b1RowHashesJson = b1Hashes,
                    effNow = effNow, bumpRecordedSeq = true,
                )
                val seq = recSeq!!

                var seatCode = seatId
                var seatKind = "INDIVIDUAL_SEAT"
                conn.prepareStatement(
                    "SELECT seat_code, seat_kind FROM t1_org_seat WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, seatId)
                    ps.executeQuery().use { rs ->
                        if (rs.next()) {
                            seatCode = rs.getString("seat_code")
                            seatKind = rs.getString("seat_kind")
                        }
                    }
                }
                conn.prepareStatement(
                    "UPDATE t1_org_seat SET valid_to_seq = ? WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL",
                ).use { ps ->
                    ps.setLong(1, seq)
                    ps.setString(2, entityId.value)
                    ps.setString(3, seatId)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    """
                    INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, status, valid_from_seq)
                    VALUES (?,?,?,?,?,'ABOLISHED',?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, seatId)
                    ps.setString(3, entityId.value)
                    ps.setString(4, seatCode)
                    ps.setString(5, seatKind)
                    ps.setLong(6, seq)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "UPDATE t1_seat_holding SET valid_to_seq = ? WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL",
                ).use { ps ->
                    ps.setLong(1, seq)
                    ps.setString(2, entityId.value)
                    ps.setString(3, seatId)
                    ps.executeUpdate()
                }
                conn.prepareStatement(
                    "UPDATE t1_delegation SET valid_to_seq = ? WHERE entity_id = ? AND (from_seat_id = ? OR to_seat_id = ?) AND valid_to_seq IS NULL",
                ).use { ps ->
                    ps.setLong(1, seq)
                    ps.setString(2, entityId.value)
                    ps.setString(3, seatId)
                    ps.setString(4, seatId)
                    ps.executeUpdate()
                }
                val activeAgents = mutableListOf<Triple<String, String, Boolean>>()
                conn.prepareStatement(
                    "SELECT agent_id, module_id, max_auto_commit FROM t1_agent_identity WHERE entity_id = ? AND sponsor_seat_id = ? AND valid_to_seq IS NULL",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, seatId)
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            activeAgents.add(Triple(rs.getString(1), rs.getString(2), rs.getBoolean(3)))
                        }
                    }
                }
                conn.prepareStatement(
                    "UPDATE t1_agent_identity SET valid_to_seq = ? WHERE entity_id = ? AND sponsor_seat_id = ? AND valid_to_seq IS NULL",
                ).use { ps ->
                    ps.setLong(1, seq)
                    ps.setString(2, entityId.value)
                    ps.setString(3, seatId)
                    ps.executeUpdate()
                }
                for ((agId, modId, autoCom) in activeAgents) {
                    conn.prepareStatement(
                        """
                        INSERT INTO t1_agent_identity (row_id, agent_id, entity_id, module_id, sponsor_seat_id, max_auto_commit, status, valid_from_seq)
                        VALUES (?,?,?,?,?,?,'SUSPENDED_SEAT_CHANGE',?)
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, agId)
                        ps.setString(3, entityId.value)
                        ps.setString(4, modId)
                        ps.setString(5, seatId)
                        ps.setBoolean(6, autoCom)
                        ps.setLong(7, seq)
                        ps.executeUpdate()
                    }
                }
                insertEventAndDerived(
                    conn = conn, entityId = entityId.value, chainId = chainId, recordedSeq = seq,
                    recordedAt = effNow, occurredOn = effNow.atZone(kstZone).toLocalDate(),
                    attributedPeriod = attributedPeriod.value, bookId = "STATUTORY", packId = "sys.core",
                    recordType = "sys.org_seat_abolish", recordId = UUID.randomUUID(), versionNo = 1,
                    status = "ABOLISHED", compartmentId = "GOV", targetRef = null,
                    payloadJson = CanonicalJson.serialize(payload), textEnvelopesJson = "{}",
                    contentSha256 = payloadSha, actor = actor, taint = TaintEnvelope(),
                    evidenceRefs = emptyList(), authorityActId = actId, eventId = eventId,
                    legs = emptyList(), legIds = emptyList(),
                )
                head.policyEpoch += 1L
                persistChainHead(conn, head)
                conn.commit()
                return actId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    private fun executeErasure(
        entityId: EntityId,
        actor: ActorRef,
        attributedPeriod: PeriodId,
        chainId: String,
        actKind: String,
        recordType: String,
        recordId: UUID,
        targetRef: UUID?,
        payload: Map<String, Any?>,
        vaultErasure: (Connection, UUID) -> UUID,
    ): Pair<UUID, UUID> {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = lockChainHead(conn, entityId.value, chainId)
                val effNow = clampMonotonicNow(null, dbClockNow(conn), head.lastRecordedAt)
                verifyActiveActor(conn, entityId.value, actor, effNow)
                assertPeriodProvisioned(conn, attributedPeriod)

                val actId = UUID.randomUUID()
                val evId = UUID.randomUUID()
                val payloadJson = CanonicalJson.serialize(payload)
                val payloadSha = CanonicalJson.sha256Tagged(payloadJson)
                val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to evId.toString(), "sha256" to payloadSha)))
                val (recSeq, _) = insertSealedAct(
                    conn = conn, head = head, actId = actId, bundleId = UUID.randomUUID(),
                    bundleSha256 = payloadSha, actKind = actKind, outcome = "COMMITTED",
                    uiLaneLabel = "5D", committedIds = listOf(evId.toString()), stagedProposalId = null,
                    signatureScope = null, authorityBasis = "STATUTORY_ERASURE",
                    signerSawText = null, signerSawSha256 = null, parentBatchActId = null,
                    actMetadataJson = "{}", actor = actor, modelOrigin = "NONE", modelSnapshotId = "NONE",
                    networkState = "ROOM1_ZERO_EGRESS", actPayloadSha256 = payloadSha, b1RowHashesJson = b1Hashes,
                    effNow = effNow, bumpRecordedSeq = true,
                )
                val certId = vaultErasure(conn, actId)
                insertEventAndDerived(
                    conn = conn, entityId = entityId.value, chainId = chainId, recordedSeq = recSeq!!,
                    recordedAt = effNow, occurredOn = effNow.atZone(kstZone).toLocalDate(),
                    attributedPeriod = attributedPeriod.value, bookId = "STATUTORY", packId = "sys.core",
                    recordType = recordType, recordId = recordId,
                    versionNo = lookupRecordVersion(conn, entityId.value, recordType, recordId) + 1,
                    status = "REDACTED", compartmentId = "PRIVACY", targetRef = targetRef,
                    payloadJson = payloadJson, textEnvelopesJson = "{}",
                    contentSha256 = payloadSha, actor = actor, taint = TaintEnvelope(),
                    evidenceRefs = emptyList(), authorityActId = actId, eventId = evId,
                    legs = emptyList(), legIds = emptyList(),
                )
                persistChainHead(conn, head)
                conn.commit()
                return actId to certId
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /** Lawful FIELD_KEY crypto-shredding inside WriteGate commit tx. */
    fun redactFieldSlot(
        entityId: EntityId,
        targetEventId: UUID,
        slotName: String,
        legalBasis: String,
        actor: ActorRef,
        attributedPeriod: PeriodId,
        chainId: String = "default",
    ): Pair<UUID, UUID> = executeErasure(
        entityId = entityId,
        actor = actor,
        attributedPeriod = attributedPeriod,
        chainId = chainId,
        actKind = "SYS:FIELD_REDACTION",
        recordType = "sys.field_redaction",
        recordId = targetEventId,
        targetRef = targetEventId,
        payload = mapOf(
            "target_kind" to "FIELD_KEY",
            "target_event_id" to targetEventId.toString(),
            "slot_name" to slotName,
            "legal_basis" to legalBasis,
        ),
    ) { conn, actId ->
        PiiVault.shredFieldKeyInTx(
            conn = conn,
            entityId = entityId,
            eventId = targetEventId,
            slotName = slotName,
            legalBasis = legalBasis,
            deletedByActor = actor.actorId,
            authorityActId = actId,
        ).first
    }

    /** Lawful PERSON_PII erasure inside WriteGate commit tx. */
    fun erasePersonPii(
        entityId: EntityId,
        piiTokenId: String,
        legalBasis: String,
        actor: ActorRef,
        attributedPeriod: PeriodId,
        chainId: String = "default",
    ): Pair<UUID, UUID> = executeErasure(
        entityId = entityId,
        actor = actor,
        attributedPeriod = attributedPeriod,
        chainId = chainId,
        actKind = "SYS:PERSON_PII_ERASURE",
        recordType = "sys.person_pii_erasure",
        recordId = UUID.nameUUIDFromBytes(piiTokenId.toByteArray()),
        targetRef = null,
        payload = mapOf(
            "target_kind" to "PERSON_PII",
            "pii_token_id" to piiTokenId,
            "legal_basis" to legalBasis,
        ),
    ) { conn, actId ->
        PiiVault.erasePersonPiiInTx(
            conn = conn,
            entityId = entityId,
            piiTokenId = piiTokenId,
            legalBasis = legalBasis,
            deletedByActor = actor.actorId,
            authorityActId = actId,
        )
    }

    /** Lawful BLOB_KEY crypto-shredding inside WriteGate commit tx. */
    fun shredBlobKey(
        entityId: EntityId,
        keyTokenId: String,
        legalBasis: String,
        actor: ActorRef,
        attributedPeriod: PeriodId,
        chainId: String = "default",
    ): Pair<UUID, UUID> = executeErasure(
        entityId = entityId,
        actor = actor,
        attributedPeriod = attributedPeriod,
        chainId = chainId,
        actKind = "SYS:BLOB_KEY_SHRED",
        recordType = "sys.blob_key_shred",
        recordId = UUID.nameUUIDFromBytes(keyTokenId.toByteArray()),
        targetRef = null,
        payload = mapOf(
            "target_kind" to "BLOB_KEY",
            "key_token_id" to keyTokenId,
            "legal_basis" to legalBasis,
        ),
    ) { conn, actId ->
        PiiVault.shredBlobKeyInTx(
            conn = conn,
            entityId = entityId,
            keyTokenId = keyTokenId,
            legalBasis = legalBasis,
            deletedByActor = actor.actorId,
            authorityActId = actId,
        )
    }

    fun sealReadAccessHour(entityId: EntityId, hourBucket: String, chainId: String = "default"): HourBatchMerkleResult {
        if (!Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}$").matches(hourBucket)) {
            throw Layer0Error("ERR_INVALID_HOUR_BUCKET", "Invalid sealed hour bucket '$hourBucket' (expected yyyy-MM-ddTHH)")
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = lockChainHead(conn, entityId.value, chainId)
                val effNow = clampMonotonicNow(null, dbClockNow(conn), head.lastRecordedAt)
                val merkle = PiiVault.computeHourBatchMerkle(conn, entityId, hourBucket)
                if (merkle.tamperedRows > 0) {
                    throw Layer0Error("ERR_READ_LOG_TAMPER_DETECTED", "Tampered read_access_log rows=${merkle.tamperedRows}")
                }
                val meta = mapOf(
                    "hour_bucket" to merkle.hourBucket,
                    "log_count" to merkle.logCount,
                    "merkle_root_sha256" to merkle.merkleRootSha256,
                )
                val metaJson = CanonicalJson.serialize(meta)
                val metaSha = CanonicalJson.sha256Tagged(metaJson)
                insertSealedAct(
                    conn = conn, head = head, actId = UUID.randomUUID(), bundleId = UUID.randomUUID(),
                    bundleSha256 = metaSha, actKind = "SYS:READ_ACCESS_MERKLE_SEAL", outcome = "SEALED",
                    uiLaneLabel = "DIRECT", committedIds = emptyList(), stagedProposalId = null,
                    signatureScope = null, authorityBasis = "SYSTEM_NOTARY",
                    signerSawText = null, signerSawSha256 = null, parentBatchActId = null,
                    actMetadataJson = metaJson,
                    actor = ActorRef(ActorKind.SYSTEM_NOTARY, "system:notary"),
                    modelOrigin = "NONE", modelSnapshotId = "NONE", networkState = "ROOM1_ZERO_EGRESS",
                    actPayloadSha256 = metaSha, b1RowHashesJson = "[]", effNow = effNow, bumpRecordedSeq = false,
                )
                persistChainHead(conn, head)
                conn.commit()
                return merkle
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    fun outboxClaim(entityId: EntityId, workerId: String, leaseTtlSeconds: Long = 30L): OutboxClaimedItem? {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val sql = """
                    WITH candidate AS (
                        SELECT outbox_id
                        FROM outbound_dispatch_outbox
                        WHERE entity_id = ?
                          AND (
                            status = 'QUEUED'
                            OR (status = 'DISPATCHING' AND claim_lease_expires_at_utc <= clock_timestamp())
                          )
                        ORDER BY created_at_utc ASC
                        FOR UPDATE SKIP LOCKED
                        LIMIT 1
                    )
                    UPDATE outbound_dispatch_outbox o
                    SET status = 'DISPATCHING',
                        claimed_by = ?,
                        claim_lease_expires_at_utc = clock_timestamp() + (? * INTERVAL '1 second'),
                        dispatch_attempts = o.dispatch_attempts + 1,
                        updated_at_utc = clock_timestamp()
                    FROM candidate c
                    WHERE o.outbox_id = c.outbox_id
                    RETURNING o.outbox_id, o.entity_id, o.export_batch_key, o.target_channel,
                              o.payload_sha256, o.claimed_by, o.dispatch_attempts, o.claim_lease_expires_at_utc
                """.trimIndent()
                val claimed = conn.prepareStatement(sql).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, workerId)
                    ps.setLong(3, leaseTtlSeconds)
                    ps.executeQuery().use { rs ->
                        if (rs.next()) {
                            OutboxClaimedItem(
                                outboxId = rs.getObject("outbox_id") as UUID,
                                entityId = rs.getString("entity_id"),
                                exportBatchKey = rs.getString("export_batch_key"),
                                targetChannel = rs.getString("target_channel"),
                                payloadSha256 = rs.getString("payload_sha256"),
                                claimedBy = rs.getString("claimed_by"),
                                dispatchAttempts = rs.getInt("dispatch_attempts"),
                                leaseExpiresAtUtc = rs.getTimestamp("claim_lease_expires_at_utc").toInstant(),
                            )
                        } else {
                            null
                        }
                    }
                }
                conn.commit()
                return claimed
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    fun outboxFinalize(
        outboxId: UUID,
        workerId: String,
        dispatchAttempts: Int,
        finalStatus: String,
        vendorReceipt: Map<String, Any?>,
    ) {
        if (finalStatus !in setOf("DISPATCHED", "SENT", "FAILED", "HALTED", "CANCELLED")) {
            throw Layer0Error("ERR_INVALID_OUTBOX_STATUS", "Invalid final status: $finalStatus")
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val curStatus = conn.prepareStatement("SELECT status FROM outbound_dispatch_outbox WHERE outbox_id = ? FOR UPDATE").use { ps ->
                    ps.setObject(1, outboxId)
                    ps.executeQuery().use { rs -> if (rs.next()) rs.getString("status") else null }
                }
                if (curStatus == "HOLD_UNWIND") {
                    throw Layer0Error("ERR_OUTBOX_HOLD_UNWIND_FROZEN", "Outbox $outboxId frozen by HOLD_UNWIND")
                }
                val updated = conn.prepareStatement(
                    """
                    UPDATE outbound_dispatch_outbox
                    SET status = ?, vendor_receipt_json = ?::jsonb, updated_at_utc = clock_timestamp()
                    WHERE outbox_id = ? AND claimed_by = ? AND dispatch_attempts = ? AND status = 'DISPATCHING'
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, finalStatus)
                    ps.setString(2, CanonicalJson.serialize(vendorReceipt))
                    ps.setObject(3, outboxId)
                    ps.setString(4, workerId)
                    ps.setInt(5, dispatchAttempts)
                    ps.executeUpdate()
                }
                if (updated != 1) {
                    throw Layer0Error(
                        "ERR_OUTBOX_LEASE_FENCE_LOST",
                        "Stale lease or mismatch finalizing $outboxId (worker=$workerId, attempt=$dispatchAttempts, status=$curStatus)",
                    )
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    fun outboxHoldUnwind(outboxId: UUID): Boolean {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val updated = conn.prepareStatement(
                    """
                    UPDATE outbound_dispatch_outbox
                    SET status = 'HOLD_UNWIND', updated_at_utc = clock_timestamp()
                    WHERE outbox_id = ? AND status IN ('QUEUED', 'DISPATCHING')
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, outboxId)
                    ps.executeUpdate()
                }
                conn.commit()
                return updated == 1
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    fun explainMonthlyTrialBalance(
        entityId: EntityId,
        period: PeriodId,
        bookId: String = "STATUTORY",
        functionalCurrency: String = "KRW",
    ): TrialBalanceExplain {
        val tbSql = """
            SELECT account_or_bin_id, unit_code, unit_scale,
                   SUM(functional_amount) AS net_func, SUM(txn_amount) AS net_txn
            FROM ledger_leg
            WHERE entity_id = ? AND book_id = ? AND resource_class = 'CURRENCY'
              AND attributed_period = ? AND functional_currency = ?
            GROUP BY account_or_bin_id, unit_code, unit_scale
            ORDER BY account_or_bin_id
        """.trimIndent()
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            var rowCount = 0
            var netDrift = 0L
            conn.prepareStatement(tbSql).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, bookId)
                ps.setString(3, period.value)
                ps.setString(4, functionalCurrency)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        rowCount++
                        netDrift += rs.getLong("net_func")
                    }
                }
            }
            val planLines = mutableListOf<String>()
            conn.prepareStatement("EXPLAIN (ANALYZE, BUFFERS) $tbSql").use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, bookId)
                ps.setString(3, period.value)
                ps.setString(4, functionalCurrency)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        planLines.add(rs.getString(1))
                    }
                }
            }
            val joined = planLines.joinToString("\n")
            val indexOnly = joined.contains("Index Only Scan")
            val heapFetches = Regex("Heap Fetches:\\s*(\\d+)").findAll(joined).sumOf { it.groupValues[1].toLong() }
            val execMs = Regex("Execution Time:\\s*([0-9.]+)\\s*ms").find(joined)?.groupValues?.get(1)?.toDouble() ?: -1.0
            return TrialBalanceExplain(rowCount, netDrift, planLines, indexOnly, heapFetches, execMs)
        }
    }

    fun verifyEntityAudit(entityId: EntityId, chainId: String = "default"): AuditVerificationReport {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val actsSql = """
                SELECT act_id, timeline_epoch, t3_seq, recorded_seq, act_kind, outcome,
                       bundle_id, bundle_sha256, act_payload_sha256, b1_row_hashes_json::text,
                       committed_ids, prev_entry_sha256, entry_sha256, recorded_at_utc,
                       signature_scope, signer_saw_text, signer_saw_sha256, parent_batch_act_id,
                       act_metadata_json::text
                FROM t3.sealed_act
                WHERE entity_id = ? AND chain_id = ?
                ORDER BY t3_seq ASC
            """.trimIndent()
            var count = 0
            var chainBreaks = 0
            var missingB1Refs = 0
            var wysiwysViolations = 0
            var merkleChecked = 0
            var merkleBreaks = 0
            var zkLeafBreaks = 0
            var expectedPrev = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            val sealedBuckets = mutableListOf<Pair<String, String>>()
            val expectedEventIds = mutableListOf<UUID>()

            conn.prepareStatement(actsSql).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, chainId)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        count++
                        val prev = rs.getString("prev_entry_sha256")
                        val storedEntry = rs.getString("entry_sha256")
                        val recSeq = (rs.getObject("recorded_seq") as? Number)?.toLong()
                        val actKind = rs.getString("act_kind")
                        val b1JsonRaw = rs.getString("b1_row_hashes_json")
                        val b1Canon = CanonicalJson.serialize(CanonicalJson.mapper.readValue(b1JsonRaw, Any::class.java))
                        val recomp = computeEntrySha256(
                            entityId = entityId.value,
                            chainId = chainId,
                            timelineEpoch = rs.getLong("timeline_epoch"),
                            t3Seq = rs.getLong("t3_seq"),
                            recordedSeq = recSeq,
                            actKind = actKind,
                            outcome = rs.getString("outcome"),
                            bundleId = rs.getObject("bundle_id") as UUID,
                            bundleSha256 = rs.getString("bundle_sha256"),
                            actPayloadSha256 = rs.getString("act_payload_sha256"),
                            b1RowHashesJson = b1Canon,
                            prevEntrySha256 = prev,
                            recordedAtEpochMicros = toEpochMicros(rs.getTimestamp("recorded_at_utc").toInstant()),
                        )
                        if (prev != expectedPrev || recomp != storedEntry) chainBreaks++
                        expectedPrev = storedEntry

                        if (rs.getString("outcome") == "COMMITTED") {
                            @Suppress("UNCHECKED_CAST")
                            val cIds = (rs.getArray("committed_ids").array as Array<String>)
                            cIds.firstOrNull()?.let { firstId ->
                                runCatching { UUID.fromString(firstId) }.getOrNull()?.let { expectedEventIds.add(it) }
                            }
                        }

                        val sigScope = rs.getString("signature_scope")
                        val sawText = rs.getString("signer_saw_text")
                        val sawSha = rs.getString("signer_saw_sha256")
                        val parentId = rs.getObject("parent_batch_act_id")
                        if (actKind == "SIGN:BATCH_ROOT" && (sawText == null || sawSha == null || CanonicalJson.sha256Tagged(sawText) != sawSha)) {
                            wysiwysViolations++
                        }
                        if (sigScope == "BOUNDED_BATCH" && actKind != "SIGN:BATCH_ROOT" && (parentId == null || sawSha == null)) {
                            wysiwysViolations++
                        }
                        if (actKind == "SYS:READ_ACCESS_MERKLE_SEAL") {
                            val meta = CanonicalJson.mapper.readTree(rs.getString("act_metadata_json"))
                            sealedBuckets.add(meta.get("hour_bucket").asText() to meta.get("merkle_root_sha256").asText())
                        }
                    }
                }
            }

            if (expectedEventIds.isNotEmpty()) {
                val foundEvents = conn.prepareStatement(
                    "SELECT COUNT(*) FROM event WHERE entity_id = ? AND event_id = ANY(?)",
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setArray(2, conn.createArrayOf("uuid", expectedEventIds.toTypedArray()))
                    ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
                }
                missingB1Refs = expectedEventIds.size - foundEvents
            }

            conn.prepareStatement(
                """
                SELECT event_id, recorded_seq, occurred_on, governing_contract_signed_on,
                       attributed_period, book_id, record_type, content_sha256, zk_leaf_sha256
                FROM event WHERE entity_id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        val exp = CanonicalJson.computeEventZkLeaf(
                            entityId = entityId.value,
                            eventId = rs.getObject("event_id") as UUID,
                            recordedSeq = rs.getLong("recorded_seq"),
                            occurredOn = rs.getObject("occurred_on", LocalDate::class.java),
                            governingContractSignedOn = rs.getObject("governing_contract_signed_on", LocalDate::class.java),
                            attributedPeriod = rs.getString("attributed_period"),
                            bookId = rs.getString("book_id"),
                            recordType = rs.getString("record_type"),
                            contentSha256 = rs.getString("content_sha256"),
                        )
                        if (!exp.contentEquals(rs.getBytes("zk_leaf_sha256"))) zkLeafBreaks++
                    }
                }
            }

            conn.prepareStatement(
                """
                SELECT leg_id, event_id, recorded_seq, occurred_on, attributed_period, book_id,
                       account_or_bin_id, unit_code, unit_scale, txn_amount, functional_amount,
                       anchor_ref_idx, zk_leaf_sha256
                FROM ledger_leg WHERE entity_id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        val anc = (rs.getObject("anchor_ref_idx") as? Number)?.toShort()
                        val exp = CanonicalJson.computeLegZkLeaf(
                            entityId = entityId.value,
                            legId = rs.getObject("leg_id") as UUID,
                            eventId = rs.getObject("event_id") as UUID,
                            recordedSeq = rs.getLong("recorded_seq"),
                            occurredOn = rs.getObject("occurred_on", LocalDate::class.java),
                            attributedPeriod = rs.getString("attributed_period"),
                            bookId = rs.getString("book_id"),
                            accountOrBinId = rs.getString("account_or_bin_id"),
                            unitCode = rs.getString("unit_code"),
                            unitScale = rs.getShort("unit_scale"),
                            txnAmount = rs.getLong("txn_amount"),
                            functionalAmount = rs.getLong("functional_amount"),
                            anchorRefIdx = anc,
                        )
                        if (!exp.contentEquals(rs.getBytes("zk_leaf_sha256"))) zkLeafBreaks++
                    }
                }
            }

            for ((bucket, expectedRoot) in sealedBuckets) {
                merkleChecked++
                val recomp = PiiVault.computeHourBatchMerkle(conn, entityId, bucket)
                if (recomp.tamperedRows > 0 || recomp.merkleRootSha256 != expectedRoot) merkleBreaks++
            }

            val tbDrift = conn.prepareStatement(
                "SELECT COALESCE(SUM(functional_amount), 0) FROM ledger_leg WHERE entity_id = ? AND resource_class = 'CURRENCY'",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }

            return AuditVerificationReport(
                entityId = entityId.value,
                t3ActCount = count,
                t3ChainBreaks = chainBreaks,
                missingB1EventRefs = missingB1Refs,
                wysiwysViolations = wysiwysViolations,
                merkleBatchesChecked = merkleChecked,
                merkleBreaks = merkleBreaks,
                zkLeafBreaks = zkLeafBreaks,
                trialBalanceDriftMinor = tbDrift,
            )
        }
    }
}
