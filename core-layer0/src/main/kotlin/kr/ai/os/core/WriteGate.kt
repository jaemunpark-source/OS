package kr.ai.os.core

import com.zaxxer.hikari.HikariDataSource
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Proxy
import java.sql.Array as SqlArray
import java.sql.Connection
import java.sql.PreparedStatement
import java.sql.ResultSet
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

data class StagedProposalSnapshot(
    val proposalId: UUID,
    val primaryPackId: String,
    val moduleId: String?,
    val recordType: String,
    val recordId: UUID?,
    val urgencyTier: String,
    val exposureMinor: Long,
    val currencyCode: String,
    val uiLaneLabel: String,
    val bundlePayloadJson: String,
    val taintOrigin: OriginTaint,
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

data class VerifiedSeatInfo(
    val seatId: String,
    val seatCode: String,
    val holdingType: String,
    val principalKeyId: String,
    val compartments: Set<String>,
    val roleTags: Set<String>,
)

data class SealedActReceipt(
    val actId: UUID,
    val recordedSeq: Long?,
    val t3Seq: Long,
)

data class CommittedEventReceipt(
    val actId: UUID,
    val eventId: UUID,
    val recordedSeq: Long,
    val t3Seq: Long,
    val contentSha256: String,
    val legIds: List<UUID>,
    val allocIds: List<UUID> = emptyList(),
)

data class SettlementAllocInput(
    val settlingLegPeriod: String,
    val settlingLegId: UUID,
    val settledLegPeriod: String,
    val settledLegId: UUID,
    val unitCode: String,
    val unitScale: Short,
    val functionalCurrency: String = "KRW",
    val allocatedTxnAmount: Long,
    val allocatedFunctionalAmount: Long,
    val realizedFxGainLossMinor: Long = 0L,
    val isCashSettlement: Boolean = false,
    val isReversal: Boolean = false,
)

class WriteGate(private val writerPool: HikariDataSource) {
    private val kstZone: ZoneId = ZoneId.of("Asia/Seoul")
    private val periodFmt: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM")

    private class EarlyCommitThrow(val error: Layer0Error) : RuntimeException(error.message, error)

    companion object {
        fun assertBalancedLegs(legs: List<LedgerLegInput>) {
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
                    if (leg.amount.unitCode == leg.functionalCurrency &&
                        leg.amount.unitScale == 0.toShort() &&
                        leg.amount.amountMinor != leg.functionalAmount
                    ) {
                        throw Layer0Error(
                            "ERR_FUNCTIONAL_AMOUNT_MISMATCH",
                            "Same-currency leg (${leg.amount.unitCode}, scale=0) must have amountMinor (${leg.amount.amountMinor}) == functionalAmount (${leg.functionalAmount})",
                        )
                    }
                    if (leg.amount.amountMinor != 0L && leg.functionalAmount == 0L) {
                        throw Layer0Error(
                            "ERR_FUNCTIONAL_AMOUNT_ZERO",
                            "Non-zero currency leg (amountMinor=${leg.amount.amountMinor}, unit=${leg.amount.unitCode}) cannot have functionalAmount=0",
                        )
                    }
                    if (leg.amount.amountMinor != 0L && (leg.amount.amountMinor > 0L) != (leg.functionalAmount > 0L)) {
                        throw Layer0Error(
                            "ERR_FUNCTIONAL_AMOUNT_SIGN_MISMATCH",
                            "CURRENCY leg txn amount (${leg.amount.amountMinor}) and functionalAmount (${leg.functionalAmount}) must share sign",
                        )
                    }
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

        fun verifyActiveHumanSeatInfo(
            conn: Connection,
            entityId: EntityId,
            actor: ActorRef,
            nowUtc: Instant,
        ): VerifiedSeatInfo {
            if (actor.actorKind != ActorKind.HUMAN) {
                throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "Human authority required (actorKind=${actor.actorKind})")
            }
            val seatId = actor.seatId?.takeIf { it.isNotBlank() }
                ?: throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Missing seat_id on human actor")
            val personTok = actor.personTokenId?.takeIf { it.isNotBlank() }
                ?: throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Missing person_token_id on human actor")
            val aiPrefix = Regex("^(AI_|AGENT_)", RegexOption.IGNORE_CASE)
            if (aiPrefix.containsMatchIn(actor.actorId) || aiPrefix.containsMatchIn(seatId) || aiPrefix.containsMatchIn(personTok)) {
                throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "AI-prefixed signer rejected")
            }

            val seatRow = conn.prepareStatement(
                """
                SELECT status, seat_code, compartment_ids, role_tags
                FROM public.t1_org_seat
                WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, seatId)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Seat '$seatId' not found")
                    if (rs.getString("status") != "ACTIVE") {
                        throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Seat '$seatId' status=${rs.getString("status")}")
                    }
                    @Suppress("UNCHECKED_CAST")
                    val comps = (rs.getArray("compartment_ids")?.array as? Array<String>)?.toSet() ?: emptySet()
                    @Suppress("UNCHECKED_CAST")
                    val roles = (rs.getArray("role_tags")?.array as? Array<String>)?.toSet() ?: emptySet()
                    Triple(rs.getString("seat_code"), comps, roles)
                }
            }
            val (seatCode, compartments, roleTags) = seatRow

            val holdRow = conn.prepareStatement(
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
                    val holdingType = rs.getString("holding_type")
                    if (actor.principalKeyId != null && actor.principalKeyId != dbPrincipal) {
                        throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "principal_key_id mismatch for $seatId")
                    }
                    val effFrom = rs.getTimestamp("effective_from_utc").toInstant()
                    val validTo = rs.getTimestamp("valid_to_utc")?.toInstant()
                    if (nowUtc.isBefore(effFrom) || (validTo != null && nowUtc.isAfter(validTo))) {
                        throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Holding outside effective window for $seatId")
                    }
                    dbPrincipal to holdingType
                }
            }
            val (dbPrincipal, holdingType) = holdRow

            val credActive = conn.prepareStatement(
                """
                SELECT status
                FROM public.t1_person_credential
                WHERE entity_id = ? AND person_token_id = ? AND principal_key_id = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, personTok)
                ps.setString(3, dbPrincipal)
                ps.executeQuery().use { rs -> if (rs.next()) rs.getString("status") == "ACTIVE" else false }
            }
            if (!credActive) {
                throw Layer0Error("ERR_ACTOR_NOT_SEATED_OR_EXPIRED", "Credential $personTok/$dbPrincipal is inactive or revoked")
            }
            return VerifiedSeatInfo(
                seatId = seatId,
                seatCode = seatCode,
                holdingType = holdingType,
                principalKeyId = dbPrincipal,
                compartments = compartments,
                roleTags = roleTags,
            )
        }

        fun verifyActiveHumanSeat(
            conn: Connection,
            entityId: EntityId,
            actor: ActorRef,
            nowUtc: Instant,
        ): Pair<String, Set<String>> {
            val info = verifyActiveHumanSeatInfo(conn, entityId, actor, nowUtc)
            return info.principalKeyId to info.compartments
        }
    }

    inner class WriteGateTx internal constructor(
        private val conn: Connection,
        private val head: ChainHead,
        val effNow: Instant,
    ) {
        private val executor: ModuleTxExecutor by lazy {
            SafeModuleTxExecutor(conn, EntityId(head.entityId), effNow)
        }

        fun moduleExecutor(): ModuleTxExecutor = executor

        fun <T> queryReadOnly(
            sql: String,
            binder: (PreparedStatement) -> Unit = {},
            mapper: (ResultSet) -> T,
        ): T = executor.queryReadOnly(sql, binder, mapper)

        fun currentRecordedSeq(): Long = head.lastRecordedSeq

        fun peekNextRecordedSeq(): Long = head.lastRecordedSeq + 1L

        fun bumpPolicyEpoch() {
            head.policyEpoch += 1L
        }

        fun verifyActiveActor(actor: ActorRef) {
            verifyActiveActor(conn, head.entityId, actor, effNow)
        }

        fun verifyActiveHumanSeatInfo(actor: ActorRef): VerifiedSeatInfo =
            WriteGate.verifyActiveHumanSeatInfo(conn, EntityId(head.entityId), actor, effNow)

        fun verifyActiveHumanSeat(actor: ActorRef): Pair<String, Set<String>> =
            WriteGate.verifyActiveHumanSeat(conn, EntityId(head.entityId), actor, effNow)

        fun assertPeriodProvisioned(period: PeriodId) {
            assertPeriodProvisioned(conn, period)
        }

        fun lookupRecordVersion(recordType: String, recordId: UUID): Int =
            lookupRecordVersion(conn, head.entityId, recordType, recordId)

        fun sealAct(
            bundleSha256: String,
            actKind: String,
            outcome: String,
            uiLaneLabel: String,
            committedIds: List<String> = emptyList(),
            stagedProposalId: UUID? = null,
            signatureScope: String? = null,
            authorityBasis: String? = null,
            signerSawText: String? = null,
            signerSawSha256: String? = null,
            highRiskAcksJson: String = "{}",
            parentBatchActId: UUID? = null,
            actMetadataJson: String = "{}",
            actor: ActorRef,
            modelOrigin: String = "NONE",
            modelSnapshotId: String = "NONE",
            networkState: String = "ROOM1_ZERO_EGRESS",
            actPayloadSha256: String,
            b1RowHashesJson: String = "[]",
            bumpRecordedSeq: Boolean = false,
            actTimestampUtc: Instant = effNow,
        ): SealedActReceipt {
            val actId = UUID.randomUUID()
            val actTs = clampMonotonicNow(actTimestampUtc, effNow, head.lastRecordedAt)
            val (recSeq, t3Seq) = insertSealedAct(
                conn = conn,
                head = head,
                actId = actId,
                bundleId = UUID.randomUUID(),
                bundleSha256 = bundleSha256,
                actKind = actKind,
                outcome = outcome,
                uiLaneLabel = uiLaneLabel,
                committedIds = committedIds,
                stagedProposalId = stagedProposalId,
                signatureScope = signatureScope,
                authorityBasis = authorityBasis,
                signerSawText = signerSawText,
                signerSawSha256 = signerSawSha256,
                highRiskAcksJson = highRiskAcksJson,
                parentBatchActId = parentBatchActId,
                actMetadataJson = actMetadataJson,
                actor = actor,
                modelOrigin = modelOrigin,
                modelSnapshotId = modelSnapshotId,
                networkState = networkState,
                actPayloadSha256 = actPayloadSha256,
                b1RowHashesJson = b1RowHashesJson,
                effNow = actTs,
                bumpRecordedSeq = bumpRecordedSeq,
            )
            return SealedActReceipt(actId = actId, recordedSeq = recSeq, t3Seq = t3Seq)
        }

        fun commitEventWithAct(
            bundleSha256: String? = null,
            actKind: String,
            outcome: String = "COMMITTED",
            uiLaneLabel: String,
            stagedProposalId: UUID? = null,
            signatureScope: String? = null,
            authorityBasis: String? = null,
            signerSawText: String? = null,
            signerSawSha256: String? = null,
            highRiskAcksJson: String = "{}",
            parentBatchActId: UUID? = null,
            actMetadataJson: String = "{}",
            actor: ActorRef,
            modelOrigin: String = "NONE",
            modelSnapshotId: String = "NONE",
            networkState: String = "ROOM1_ZERO_EGRESS",
            occurredOn: LocalDate,
            governingContractSignedOn: LocalDate? = null,
            attributedPeriod: PeriodId,
            bookId: String = "STATUTORY",
            packId: String,
            recordType: String,
            recordId: UUID,
            versionNo: Int? = null,
            status: String,
            compartmentId: String,
            parentEventId: UUID? = null,
            causalRootEventId: UUID? = null,
            causalHopDepth: Int = 0,
            targetRef: UUID? = null,
            violationFlags: List<String> = emptyList(),
            declinedOptionsJson: String = "[]",
            outcomeWatchJson: String? = null,
            interventionTag: String = "STANDARD",
            contextProvenanceJson: String? = null,
            payloadJson: String,
            textEnvelopesJson: String = "{}",
            taint: TaintEnvelope = TaintEnvelope(),
            evidenceRefs: List<UUID> = emptyList(),
            eventId: UUID = UUID.randomUUID(),
            legs: List<LedgerLegInput> = emptyList(),
            settlementAllocs: List<SettlementAllocInput> = emptyList(),
            actTimestampUtc: Instant = effNow,
        ): CommittedEventReceipt {
            assertBalancedLegs(legs)
            val actTs = clampMonotonicNow(actTimestampUtc, effNow, head.lastRecordedAt)
            val nextSeq = head.lastRecordedSeq + 1L
            val nextVer = versionNo ?: (lookupRecordVersion(recordType, recordId) + 1)
            val actId = UUID.randomUUID()
            val legIds = legs.map { UUID.randomUUID() }
            val allocIds = settlementAllocs.map { UUID.randomUUID() }

            val payloadPlain = CoreSealHash.canonicalizeJsonText(payloadJson)
            @Suppress("UNCHECKED_CAST")
            val envPlain = (CoreSealHash.canonicalizeJsonText(textEnvelopesJson) as? Map<String, Map<String, Any?>>) ?: emptyMap()
            val contentSha = CoreSealHash.computeEventContentSha256(
                coreSchemaVersion = 5,
                recordType = recordType,
                recordId = recordId.toString(),
                versionNo = nextVer,
                status = status,
                payload = payloadPlain,
                textEnvelopes = envPlain,
            )

            val b1Entries = mutableListOf<Map<String, Any>>()
            b1Entries.add(
                mapOf(
                    "table" to "event",
                    "id" to eventId.toString(),
                    "sha256" to computeEventRowHashForInsert(
                        eventId = eventId,
                        entityId = head.entityId,
                        chainId = head.chainId,
                        recordedSeq = nextSeq,
                        recordedAt = actTs,
                        occurredOn = occurredOn,
                        governingContractSignedOn = governingContractSignedOn,
                        attributedPeriod = attributedPeriod.value,
                        bookId = bookId,
                        packId = packId,
                        recordType = recordType,
                        recordId = recordId,
                        versionNo = nextVer,
                        status = status,
                        compartmentId = compartmentId,
                        parentEventId = parentEventId,
                        causalRootEventId = causalRootEventId,
                        causalHopDepth = causalHopDepth,
                        targetRef = targetRef,
                        violationFlags = violationFlags,
                        declinedOptionsJson = declinedOptionsJson,
                        outcomeWatchJson = outcomeWatchJson,
                        interventionTag = interventionTag,
                        contextProvenanceJson = contextProvenanceJson,
                        payloadPlain = payloadPlain,
                        envelopesPlain = envPlain,
                        contentSha256 = contentSha,
                        actor = actor,
                        taint = taint,
                        evidenceRefs = evidenceRefs,
                        authorityActId = actId,
                    ),
                ),
            )
            for (i in legs.indices) {
                b1Entries.add(
                    mapOf(
                        "table" to "ledger_leg",
                        "id" to legIds[i].toString(),
                        "sha256" to computeLedgerLegRowHashForInsert(
                            legId = legIds[i],
                            entityId = head.entityId,
                            recordedSeq = nextSeq,
                            occurredOn = occurredOn,
                            attributedPeriod = attributedPeriod.value,
                            eventId = eventId,
                            leg = legs[i],
                            authorityActId = actId,
                        ),
                    ),
                )
            }
            for (i in settlementAllocs.indices) {
                val al = settlementAllocs[i]
                b1Entries.add(
                    mapOf(
                        "table" to "leg_settlement_alloc",
                        "id" to allocIds[i].toString(),
                        "sha256" to CoreSealHash.computeSettlementAllocRowHash(
                            mapOf(
                                "alloc_id" to allocIds[i].toString(),
                                "entity_id" to head.entityId,
                                "recorded_seq" to nextSeq,
                                "occurred_on" to occurredOn.toString(),
                                "attributed_period" to attributedPeriod.value,
                                "event_id" to eventId.toString(),
                                "settling_leg_period" to al.settlingLegPeriod,
                                "settling_leg_id" to al.settlingLegId.toString(),
                                "settled_leg_period" to al.settledLegPeriod,
                                "settled_leg_id" to al.settledLegId.toString(),
                                "unit_code" to al.unitCode,
                                "unit_scale" to al.unitScale.toInt(),
                                "functional_currency" to al.functionalCurrency,
                                "allocated_txn_amount" to al.allocatedTxnAmount,
                                "allocated_functional_amount" to al.allocatedFunctionalAmount,
                                "realized_fx_gain_loss_minor" to al.realizedFxGainLossMinor,
                                "is_cash_settlement" to al.isCashSettlement,
                                "is_reversal" to al.isReversal,
                                "authority_act_id" to actId.toString(),
                            ),
                        ),
                    ),
                )
            }
            val b1HashesJson = CanonicalJson.serialize(b1Entries)
            val committedIds = listOf(eventId.toString()) + legIds.map { it.toString() }

            val (recSeq, t3Seq) = insertSealedAct(
                conn = conn,
                head = head,
                actId = actId,
                bundleId = UUID.randomUUID(),
                bundleSha256 = bundleSha256 ?: contentSha,
                actKind = actKind,
                outcome = outcome,
                uiLaneLabel = uiLaneLabel,
                committedIds = committedIds,
                stagedProposalId = stagedProposalId,
                signatureScope = signatureScope,
                authorityBasis = authorityBasis,
                signerSawText = signerSawText,
                signerSawSha256 = signerSawSha256,
                highRiskAcksJson = highRiskAcksJson,
                parentBatchActId = parentBatchActId,
                actMetadataJson = actMetadataJson,
                actor = actor,
                modelOrigin = modelOrigin,
                modelSnapshotId = modelSnapshotId,
                networkState = networkState,
                actPayloadSha256 = contentSha,
                b1RowHashesJson = b1HashesJson,
                effNow = actTs,
                bumpRecordedSeq = true,
            )
            val seq = recSeq!!
            insertEventAndDerived(
                conn = conn,
                entityId = head.entityId,
                chainId = head.chainId,
                recordedSeq = seq,
                recordedAt = actTs,
                occurredOn = occurredOn,
                governingContractSignedOn = governingContractSignedOn,
                attributedPeriod = attributedPeriod.value,
                bookId = bookId,
                packId = packId,
                recordType = recordType,
                recordId = recordId,
                versionNo = nextVer,
                status = status,
                compartmentId = compartmentId,
                parentEventId = parentEventId,
                causalRootEventId = causalRootEventId,
                causalHopDepth = causalHopDepth,
                targetRef = targetRef,
                violationFlags = violationFlags,
                declinedOptionsJson = declinedOptionsJson,
                outcomeWatchJson = outcomeWatchJson,
                interventionTag = interventionTag,
                contextProvenanceJson = contextProvenanceJson,
                payloadJson = payloadJson,
                textEnvelopesJson = textEnvelopesJson,
                contentSha256 = contentSha,
                actor = actor,
                taint = taint,
                evidenceRefs = evidenceRefs,
                authorityActId = actId,
                eventId = eventId,
                legs = legs,
                legIds = legIds,
            )
            if (settlementAllocs.isNotEmpty()) {
                conn.prepareStatement(
                    """
                    INSERT INTO public.leg_settlement_alloc (
                        alloc_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                        settling_leg_period, settling_leg_id, settled_leg_period, settled_leg_id,
                        unit_code, unit_scale, functional_currency,
                        allocated_txn_amount, allocated_functional_amount, realized_fx_gain_loss_minor,
                        is_cash_settlement, is_reversal, authority_act_id
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """.trimIndent(),
                ).use { ps ->
                    for (i in settlementAllocs.indices) {
                        val al = settlementAllocs[i]
                        ps.setObject(1, allocIds[i])
                        ps.setString(2, head.entityId)
                        ps.setLong(3, seq)
                        ps.setObject(4, occurredOn)
                        ps.setString(5, attributedPeriod.value)
                        ps.setObject(6, eventId)
                        ps.setString(7, al.settlingLegPeriod)
                        ps.setObject(8, al.settlingLegId)
                        ps.setString(9, al.settledLegPeriod)
                        ps.setObject(10, al.settledLegId)
                        ps.setString(11, al.unitCode)
                        ps.setShort(12, al.unitScale)
                        ps.setString(13, al.functionalCurrency)
                        ps.setLong(14, al.allocatedTxnAmount)
                        ps.setLong(15, al.allocatedFunctionalAmount)
                        ps.setLong(16, al.realizedFxGainLossMinor)
                        ps.setBoolean(17, al.isCashSettlement)
                        ps.setBoolean(18, al.isReversal)
                        ps.setObject(19, actId)
                        ps.addBatch()
                    }
                    ps.executeBatch()
                }
            }
            return CommittedEventReceipt(
                actId = actId,
                eventId = eventId,
                recordedSeq = seq,
                t3Seq = t3Seq,
                contentSha256 = contentSha,
                legIds = legIds,
                allocIds = allocIds,
            )
        }

        fun commitEarlyAndThrow(error: Layer0Error): Nothing {
            persistChainHead(conn, head)
            conn.commit()
            throw EarlyCommitThrow(error)
        }

        fun markProposalApprovedCommitted(proposalId: UUID): Int =
            conn.prepareStatement(
                "UPDATE public.staged_proposal SET status = 'APPROVED_COMMITTED', updated_at_utc = ? WHERE entity_id = ? AND proposal_id = ?",
            ).use { ps ->
                ps.setTimestamp(1, Timestamp.from(effNow))
                ps.setString(2, head.entityId)
                ps.setObject(3, proposalId)
                ps.executeUpdate()
            }

        fun holdOpenProposalsForUnwind(linkedEventIds: List<UUID>): List<UUID> {
            if (linkedEventIds.isEmpty()) return emptyList()
            val held = mutableListOf<UUID>()
            conn.prepareStatement(
                """
                UPDATE public.staged_proposal
                SET status = 'HELD_BY_UNWIND', updated_at_utc = ?
                WHERE entity_id = ? AND linked_event_id = ANY(?) AND status IN ('PENDING_APPROVAL', 'HELD')
                RETURNING proposal_id
                """.trimIndent(),
            ).use { ps ->
                ps.setTimestamp(1, Timestamp.from(effNow))
                ps.setString(2, head.entityId)
                ps.setArray(3, conn.createArrayOf("uuid", linkedEventIds.toTypedArray()))
                ps.executeQuery().use { rs ->
                    while (rs.next()) held.add(rs.getObject(1) as UUID)
                }
            }
            return held
        }

        fun invalidateProposalCas(proposalId: UUID): Int {
            PiiVault.scrubStagedFieldKeysInTx(conn, EntityId(head.entityId), proposalId)
            return conn.prepareStatement(
                "UPDATE public.staged_proposal SET status = 'SUPERSEDED_INVALIDATED', updated_at_utc = ? WHERE entity_id = ? AND proposal_id = ?",
            ).use { ps ->
                ps.setTimestamp(1, Timestamp.from(effNow))
                ps.setString(2, head.entityId)
                ps.setObject(3, proposalId)
                ps.executeUpdate()
            }
        }

        fun rebindStagedFieldKeys(proposalId: UUID, eventId: UUID) {
            PiiVault.rebindStagedFieldKeysInTx(conn, EntityId(head.entityId), proposalId, eventId)
        }

        fun scrubStagedFieldKeys(proposalId: UUID) {
            PiiVault.scrubStagedFieldKeysInTx(conn, EntityId(head.entityId), proposalId)
        }

        fun registerLifetimeQuotaPolicy(
            counterNamespace: String,
            scopeKey: String,
            limitMinor: Long,
            unitCode: String,
            unitScale: Short,
            breachAction: String = "BLOCK",
            parentScopeKey: String? = null,
            validToUtc: Instant? = null,
            validFromSeq: Long = head.lastRecordedSeq,
            windowKind: String = "LIFETIME",
        ): UUID {
            val rowId = UUID.randomUUID()
            conn.prepareStatement(
                """
                INSERT INTO public.quota_policy (
                    row_id, entity_id, counter_namespace, scope_key, window_kind,
                    limit_minor, unit_code, unit_scale, breach_action, parent_scope_key,
                    valid_to_utc, valid_from_seq
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, rowId)
                ps.setString(2, head.entityId)
                ps.setString(3, counterNamespace)
                ps.setString(4, scopeKey)
                ps.setString(5, windowKind)
                ps.setLong(6, limitMinor)
                ps.setString(7, unitCode)
                ps.setShort(8, unitScale)
                ps.setString(9, breachAction)
                if (parentScopeKey != null) ps.setString(10, parentScopeKey) else ps.setNull(10, java.sql.Types.VARCHAR)
                if (validToUtc != null) ps.setTimestamp(11, Timestamp.from(validToUtc)) else ps.setNull(11, java.sql.Types.TIMESTAMP_WITH_TIMEZONE)
                ps.setLong(12, validFromSeq)
                ps.executeUpdate()
            }
            return rowId
        }

        fun consumeLifetimeQuotaTranche(
            counterNamespace: String,
            scopeKey: String,
            windowBucket: String = "LIFETIME",
            unitCode: String,
            unitScale: Short,
            deltaMinor: Long,
            recordedSeq: Long,
            authorityActId: UUID,
        ): UUID {
            if (deltaMinor <= 0L) {
                throw Layer0Error("ERR_INVALID_AMOUNT", "Quota consumption deltaMinor must be > 0, got $deltaMinor")
            }
            val entryId = UUID.randomUUID()
            conn.prepareStatement(
                """
                INSERT INTO public.quota_ledger_entry (
                    q_entry_id, entity_id, counter_namespace, scope_key, unit_code, unit_scale,
                    delta_minor, entry_kind, recorded_at, recorded_seq, authority_act_id
                ) VALUES (?,?,?,?,?,?,?,'CONSUME',?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, entryId)
                ps.setString(2, head.entityId)
                ps.setString(3, counterNamespace)
                ps.setString(4, scopeKey)
                ps.setString(5, unitCode)
                ps.setShort(6, unitScale)
                ps.setLong(7, deltaMinor)
                ps.setTimestamp(8, Timestamp.from(effNow))
                ps.setLong(9, recordedSeq)
                ps.setObject(10, authorityActId)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.quota_counter (
                    entity_id, counter_namespace, scope_key, window_bucket, unit_code, unit_scale,
                    committed_minor, reserved_minor, tx_count, updated_at_seq
                ) VALUES (?,?,?,?,?,?,?,0,1,?)
                ON CONFLICT (entity_id, counter_namespace, scope_key, window_bucket, unit_code, unit_scale) DO UPDATE SET
                    committed_minor = quota_counter.committed_minor + EXCLUDED.committed_minor,
                    tx_count = quota_counter.tx_count + 1,
                    updated_at_seq = EXCLUDED.updated_at_seq
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, head.entityId)
                ps.setString(2, counterNamespace)
                ps.setString(3, scopeKey)
                ps.setString(4, windowBucket)
                ps.setString(5, unitCode)
                ps.setShort(6, unitScale)
                ps.setLong(7, deltaMinor)
                ps.setLong(8, recordedSeq)
                ps.executeUpdate()
            }
            return entryId
        }

        fun recordLane5bVelocityUsage(
            scopeKey: String,
            unitCode: String,
            unitScale: Short,
            deltaMinor: Long,
            recordedSeq: Long,
            authorityActId: UUID,
            windowBucket: String = effNow.atZone(kstZone).toLocalDate().toString(),
        ): UUID = consumeLifetimeQuotaTranche(
            counterNamespace = "LANE_5B_VELOCITY",
            scopeKey = scopeKey,
            windowBucket = windowBucket,
            unitCode = unitCode,
            unitScale = unitScale,
            deltaMinor = deltaMinor,
            recordedSeq = recordedSeq,
            authorityActId = authorityActId,
        )

        fun outboxHoldUnwindInTx(outboxIds: List<UUID>): Int {
            if (outboxIds.isEmpty()) return 0
            return conn.prepareStatement(
                """
                UPDATE public.outbound_dispatch_outbox
                SET status = 'HOLD_UNWIND', updated_at_utc = ?
                WHERE entity_id = ? AND outbox_id = ANY(?) AND status IN ('QUEUED', 'DISPATCHING')
                """.trimIndent(),
            ).use { ps ->
                ps.setTimestamp(1, Timestamp.from(effNow))
                ps.setString(2, head.entityId)
                ps.setArray(3, conn.createArrayOf("uuid", outboxIds.toTypedArray()))
                ps.executeUpdate()
            }
        }

        fun inspectAndHoldOutboxForUnwind(eventIds: List<UUID>): Pair<List<UUID>, List<UUID>> {
            if (eventIds.isEmpty()) return emptyList<UUID>() to emptyList()
            val heldOutboxIds = mutableListOf<UUID>()
            val dispatchedOutboxIds = mutableListOf<UUID>()
            conn.prepareStatement(
                """
                SELECT outbox_id, status
                FROM public.outbound_dispatch_outbox
                WHERE entity_id = ? AND linked_event_id = ANY(?)
                FOR UPDATE
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, head.entityId)
                ps.setArray(2, conn.createArrayOf("uuid", eventIds.toTypedArray()))
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        val oid = rs.getObject("outbox_id") as UUID
                        val st = rs.getString("status")
                        if (st in setOf("QUEUED", "DISPATCHING")) {
                            heldOutboxIds.add(oid)
                        } else if (st in setOf("DISPATCHED", "SENT")) {
                            dispatchedOutboxIds.add(oid)
                        }
                    }
                }
            }
            if (heldOutboxIds.isNotEmpty()) {
                outboxHoldUnwindInTx(heldOutboxIds)
            }
            return heldOutboxIds to dispatchedOutboxIds
        }

        fun appendEntitlementModuleVersion(
            previousRowId: UUID,
            moduleId: String,
            packId: String,
            subledgerDomain: String,
            ownerSeatId: String,
            activationState: String,
            oracleClass: String,
            evalRung: String,
            autonomyPolicyClass: String,
            graduatedActionSpecs: List<String>,
            graduationEvidenceJson: String?,
            evalPassed: Boolean,
            ledgerModeCompatibility: String,
            effectiveSeq: Long,
        ): UUID {
            conn.prepareStatement(
                "UPDATE public.entitlement_module SET valid_to_seq = ? WHERE entity_id = ? AND row_id = ? AND valid_to_seq IS NULL",
            ).use { ps ->
                ps.setLong(1, effectiveSeq)
                ps.setString(2, head.entityId)
                ps.setObject(3, previousRowId)
                ps.executeUpdate()
            }
            val newRowId = UUID.randomUUID()
            conn.prepareStatement(
                """
                INSERT INTO public.entitlement_module (
                    row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                    activation_state, oracle_class, eval_rung, autonomy_policy_class,
                    graduated_action_specs, graduation_evidence_json, eval_passed,
                    ledger_mode_compatibility, valid_from_seq
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?::jsonb,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, newRowId)
                ps.setString(2, head.entityId)
                ps.setString(3, moduleId)
                ps.setString(4, packId)
                ps.setString(5, subledgerDomain)
                ps.setString(6, ownerSeatId)
                ps.setString(7, activationState)
                ps.setString(8, oracleClass)
                ps.setString(9, evalRung)
                ps.setString(10, autonomyPolicyClass)
                ps.setArray(11, conn.createArrayOf("text", graduatedActionSpecs.toTypedArray()))
                if (graduationEvidenceJson != null) ps.setString(12, graduationEvidenceJson) else ps.setNull(12, java.sql.Types.VARCHAR)
                ps.setBoolean(13, evalPassed)
                ps.setString(14, ledgerModeCompatibility)
                ps.setLong(15, effectiveSeq)
                ps.executeUpdate()
            }
            return newRowId
        }

        fun closeActiveBlanketMandates(moduleId: String, closeSeq: Long): Int =
            conn.prepareStatement(
                "UPDATE public.b3a_blanket_mandate SET valid_to_seq = ? WHERE entity_id = ? AND module_id = ? AND valid_to_seq IS NULL",
            ).use { ps ->
                ps.setLong(1, closeSeq)
                ps.setString(2, head.entityId)
                ps.setString(3, moduleId)
                ps.executeUpdate()
            }

        fun transitionPeriodRow(
            bookId: String,
            period: PeriodId,
            startOn: LocalDate,
            endOn: LocalDate,
            targetState: String,
            actor: ActorRef,
            packId: String,
            compartmentId: String,
        ): UUID {
            data class ActivePeriodRow(
                val rowId: UUID,
                val startOn: LocalDate,
                val endOn: LocalDate,
                val state: String,
                val closedAtSeq: Long?,
                val validFromSeq: Long,
            )

            val prevRow = conn.prepareStatement(
                """
                SELECT row_id, start_on, end_on, state, closed_at_seq, valid_from_seq
                FROM public.period
                WHERE entity_id = ? AND book_id = ? AND period_id = ? AND valid_to_seq IS NULL
                FOR UPDATE
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, head.entityId)
                ps.setString(2, bookId)
                ps.setString(3, period.value)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) {
                        null
                    } else {
                        ActivePeriodRow(
                            rowId = rs.getObject("row_id") as UUID,
                            startOn = rs.getObject("start_on", LocalDate::class.java),
                            endOn = rs.getObject("end_on", LocalDate::class.java),
                            state = rs.getString("state"),
                            closedAtSeq = (rs.getObject("closed_at_seq") as? Number)?.toLong(),
                            validFromSeq = rs.getLong("valid_from_seq"),
                        )
                    }
                }
            }

            if (prevRow != null) {
                val closeSeq = peekNextRecordedSeq()
                conn.prepareStatement(
                    "UPDATE public.period SET valid_to_seq = ? WHERE entity_id = ? AND row_id = ? AND valid_to_seq IS NULL",
                ).use { ps ->
                    ps.setLong(1, closeSeq)
                    ps.setString(2, head.entityId)
                    ps.setObject(3, prevRow.rowId)
                    ps.executeUpdate()
                }
                val closePayload = CanonicalJson.serialize(
                    mapOf(
                        "row_id" to prevRow.rowId.toString(),
                        "book_id" to bookId,
                        "period_id" to period.value,
                        "start_on" to prevRow.startOn.toString(),
                        "end_on" to prevRow.endOn.toString(),
                        "state" to prevRow.state,
                        "closed_at_seq" to prevRow.closedAtSeq,
                        "valid_from_seq" to prevRow.validFromSeq,
                        "valid_to_seq" to closeSeq,
                    ),
                )
                commitEventWithAct(
                    actKind = "COMMIT:sys.period_transition",
                    outcome = "COMMITTED",
                    uiLaneLabel = "5D",
                    authorityBasis = "STATUTORY_GOVERNANCE",
                    actor = actor,
                    occurredOn = endOn,
                    attributedPeriod = period,
                    bookId = bookId,
                    packId = packId,
                    recordType = "sys.period_transition",
                    recordId = prevRow.rowId,
                    status = "COMMITTED",
                    compartmentId = compartmentId,
                    payloadJson = closePayload,
                )
            }

            val newRowId = UUID.randomUUID()
            val newSeq = peekNextRecordedSeq()
            val closedAtSeq = if (targetState in setOf("CLOSED_CORRECTION_WINDOW", "FILED_LOCKED")) newSeq else null
            conn.prepareStatement(
                """
                INSERT INTO public.period
                    (row_id, entity_id, book_id, period_id, start_on, end_on, state, closed_at_seq, valid_from_seq)
                VALUES (?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, newRowId)
                ps.setString(2, head.entityId)
                ps.setString(3, bookId)
                ps.setString(4, period.value)
                ps.setObject(5, startOn)
                ps.setObject(6, endOn)
                ps.setString(7, targetState)
                if (closedAtSeq != null) ps.setLong(8, closedAtSeq) else ps.setNull(8, java.sql.Types.BIGINT)
                ps.setLong(9, newSeq)
                ps.executeUpdate()
            }
            val newPayload = CanonicalJson.serialize(
                mapOf(
                    "row_id" to newRowId.toString(),
                    "book_id" to bookId,
                    "period_id" to period.value,
                    "start_on" to startOn.toString(),
                    "end_on" to endOn.toString(),
                    "state" to targetState,
                    "closed_at_seq" to closedAtSeq,
                    "valid_from_seq" to newSeq,
                    "valid_to_seq" to null,
                ),
            )
            return commitEventWithAct(
                actKind = "COMMIT:sys.period_transition",
                outcome = "COMMITTED",
                uiLaneLabel = "5D",
                authorityBasis = "STATUTORY_GOVERNANCE",
                actor = actor,
                occurredOn = endOn,
                attributedPeriod = period,
                bookId = bookId,
                packId = packId,
                recordType = "sys.period_transition",
                recordId = newRowId,
                status = "COMMITTED",
                compartmentId = compartmentId,
                payloadJson = newPayload,
            ).actId
        }

        fun insertRecordLink(
            recordedSeq: Long,
            occurredOn: LocalDate,
            attributedPeriod: PeriodId,
            eventId: UUID,
            fromRecordType: String,
            fromRecordId: UUID,
            toRecordType: String,
            toRecordId: UUID,
            linkKind: String,
            compartmentId: String,
            authorityActId: UUID,
            allocatedQtyMinor: Long? = null,
            unitCode: String? = null,
            unitScale: Short? = null,
            isReversal: Boolean = false,
            reversalOfLinkId: UUID? = null,
        ): UUID {
            val linkId = UUID.randomUUID()
            conn.prepareStatement(
                """
                INSERT INTO public.record_link (
                    link_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                    from_record_type, from_record_id, to_record_type, to_record_id, link_kind,
                    allocated_qty_minor, unit_code, unit_scale, is_reversal, reversal_of_link_id,
                    compartment_id, authority_act_id
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, linkId)
                ps.setString(2, head.entityId)
                ps.setLong(3, recordedSeq)
                ps.setObject(4, occurredOn)
                ps.setString(5, attributedPeriod.value)
                ps.setObject(6, eventId)
                ps.setString(7, fromRecordType)
                ps.setObject(8, fromRecordId)
                ps.setString(9, toRecordType)
                ps.setObject(10, toRecordId)
                ps.setString(11, linkKind)
                if (allocatedQtyMinor != null) ps.setLong(12, allocatedQtyMinor) else ps.setNull(12, java.sql.Types.BIGINT)
                if (unitCode != null) ps.setString(13, unitCode) else ps.setNull(13, java.sql.Types.VARCHAR)
                if (unitScale != null) ps.setShort(14, unitScale) else ps.setNull(14, java.sql.Types.SMALLINT)
                ps.setBoolean(15, isReversal)
                if (reversalOfLinkId != null) ps.setObject(16, reversalOfLinkId) else ps.setNull(16, java.sql.Types.OTHER)
                ps.setString(17, compartmentId)
                ps.setObject(18, authorityActId)
                ps.executeUpdate()
            }
            return linkId
        }

        fun insertSettlementAlloc(
            recordedSeq: Long,
            occurredOn: LocalDate,
            attributedPeriod: PeriodId,
            eventId: UUID,
            alloc: SettlementAllocInput,
            authorityActId: UUID,
        ): UUID {
            val allocId = UUID.randomUUID()
            conn.prepareStatement(
                """
                INSERT INTO public.leg_settlement_alloc (
                    alloc_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
                    settling_leg_period, settling_leg_id, settled_leg_period, settled_leg_id,
                    unit_code, unit_scale, functional_currency,
                    allocated_txn_amount, allocated_functional_amount, realized_fx_gain_loss_minor,
                    is_cash_settlement, is_reversal, authority_act_id
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, allocId)
                ps.setString(2, head.entityId)
                ps.setLong(3, recordedSeq)
                ps.setObject(4, occurredOn)
                ps.setString(5, attributedPeriod.value)
                ps.setObject(6, eventId)
                ps.setString(7, alloc.settlingLegPeriod)
                ps.setObject(8, alloc.settlingLegId)
                ps.setString(9, alloc.settledLegPeriod)
                ps.setObject(10, alloc.settledLegId)
                ps.setString(11, alloc.unitCode)
                ps.setShort(12, alloc.unitScale)
                ps.setString(13, alloc.functionalCurrency)
                ps.setLong(14, alloc.allocatedTxnAmount)
                ps.setLong(15, alloc.allocatedFunctionalAmount)
                ps.setLong(16, alloc.realizedFxGainLossMinor)
                ps.setBoolean(17, alloc.isCashSettlement)
                ps.setBoolean(18, alloc.isReversal)
                ps.setObject(19, authorityActId)
                ps.executeUpdate()
            }
            return allocId
        }

        fun upsertMirrorSyncWatermarkUtc(
            subledgerDomain: String,
            requestedSyncedThroughUtc: Instant,
            maxStalenessSeconds: Int = 7200,
        ): Instant {
            val clampedSyncedThrough = if (requestedSyncedThroughUtc.isAfter(effNow)) effNow else requestedSyncedThroughUtc
            conn.prepareStatement(
                """
                INSERT INTO public.mirror_sync_watermark (entity_id, subledger_domain, synced_through_ts, max_staleness_seconds)
                VALUES (?,?,?,?)
                ON CONFLICT (entity_id, subledger_domain) DO UPDATE SET
                    synced_through_ts = EXCLUDED.synced_through_ts,
                    max_staleness_seconds = EXCLUDED.max_staleness_seconds
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, head.entityId)
                ps.setString(2, subledgerDomain)
                ps.setTimestamp(3, Timestamp.from(clampedSyncedThrough))
                ps.setInt(4, maxStalenessSeconds)
                ps.executeUpdate()
            }
            return clampedSyncedThrough
        }

        fun revokeSeatCredentialsInTx(
            targetSeatId: String,
            effectiveSeq: Long = head.lastRecordedSeq,
        ): List<Pair<String, String>> {
            val activeHolders = linkedSetOf<Pair<String, String>>()
            conn.prepareStatement(
                """
                SELECT person_token_id, principal_key_id
                FROM public.t1_seat_holding
                WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL
                FOR UPDATE
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, head.entityId)
                ps.setString(2, targetSeatId)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        activeHolders.add(rs.getString(1) to rs.getString(2))
                    }
                }
            }
            val revoked = mutableListOf<Pair<String, String>>()
            for ((personTok, principalKey) in activeHolders) {
                val activeCreds = mutableListOf<Triple<UUID, String, String>>()
                conn.prepareStatement(
                    """
                    SELECT row_id, hw_key_id, key_alg
                    FROM public.t1_person_credential
                    WHERE entity_id = ? AND person_token_id = ? AND principal_key_id = ?
                      AND valid_to_seq IS NULL AND status = 'ACTIVE'
                    FOR UPDATE
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, head.entityId)
                    ps.setString(2, personTok)
                    ps.setString(3, principalKey)
                    ps.executeQuery().use { rs ->
                        while (rs.next()) {
                            activeCreds.add(Triple(rs.getObject(1) as UUID, rs.getString(2), rs.getString(3)))
                        }
                    }
                }
                for ((credRowId, hwKeyId, keyAlg) in activeCreds) {
                    conn.prepareStatement(
                        "UPDATE public.t1_person_credential SET valid_to_seq = ? WHERE entity_id = ? AND row_id = ? AND valid_to_seq IS NULL",
                    ).use { ps ->
                        ps.setLong(1, effectiveSeq)
                        ps.setString(2, head.entityId)
                        ps.setObject(3, credRowId)
                        ps.executeUpdate()
                    }
                    conn.prepareStatement(
                        """
                        INSERT INTO public.t1_person_credential
                            (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, key_alg, status, valid_from_seq)
                        VALUES (?,?,?,?,?,?,'REVOKED',?)
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setObject(1, UUID.randomUUID())
                        ps.setString(2, head.entityId)
                        ps.setString(3, personTok)
                        ps.setString(4, principalKey)
                        ps.setString(5, hwKeyId)
                        ps.setString(6, keyAlg)
                        ps.setLong(7, effectiveSeq)
                        ps.executeUpdate()
                    }
                }
                revoked.add(personTok to principalKey)
            }
            head.policyEpoch += 1L
            return revoked
        }

        fun handoverSeatInTx(
            seatId: String,
            newPersonTokenId: String,
            newPrincipalKeyId: String,
            effectiveFromUtc: Instant,
            actor: ActorRef,
            attributedPeriod: PeriodId,
        ): UUID {
            val normPerson = CanonicalJson.normalizeNfc(newPersonTokenId).trim()
            val normPrincipal = CanonicalJson.normalizeNfc(newPrincipalKeyId).trim()
            if (normPerson.isEmpty() || normPrincipal.isEmpty() ||
                normPerson.startsWith("AI_", ignoreCase = true) || normPerson.startsWith("AGENT_", ignoreCase = true) ||
                normPrincipal.startsWith("AI_", ignoreCase = true) || normPrincipal.startsWith("AGENT_", ignoreCase = true)
            ) {
                throw Layer0Error(
                    "ERR_HANDOVER_CREDENTIAL_INACTIVE",
                    "Seat handover requires a concrete human (newPersonTokenId, newPrincipalKeyId)",
                )
            }
            val dbNow = dbClockNow(conn)
            if (effectiveFromUtc.isBefore(dbNow.minusSeconds(60))) {
                throw Layer0Error(
                    "ERR_RETROACTIVE_AUTHORITY_FORBIDDEN",
                    "Cannot backdate seat holding >60s behind DB clock ($effectiveFromUtc < $dbNow)",
                )
            }
            if (querySeatStatus(conn, head.entityId, seatId) != "ACTIVE") {
                throw Layer0Error("ERR_SEAT_ABOLISHED_OR_INACTIVE", "Cannot hand over inactive/abolished seat $seatId")
            }
            val targetCredActive = conn.prepareStatement(
                """
                SELECT status
                FROM public.t1_person_credential
                WHERE entity_id = ? AND person_token_id = ? AND principal_key_id = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC
                LIMIT 1
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, head.entityId)
                ps.setString(2, normPerson)
                ps.setString(3, normPrincipal)
                ps.executeQuery().use { rs -> rs.next() && rs.getString("status") == "ACTIVE" }
            }
            if (!targetCredActive) {
                throw Layer0Error(
                    "ERR_HANDOVER_CREDENTIAL_INACTIVE",
                    "Target handover principal ($normPerson/$normPrincipal) lacks an ACTIVE public.t1_person_credential for entity '${head.entityId}'",
                )
            }
            assertPeriodProvisioned(conn, attributedPeriod)

            val payloadJson = CanonicalJson.serialize(
                mapOf(
                    "seat_id" to seatId,
                    "new_person_token_id" to normPerson,
                    "new_principal_key_id" to normPrincipal,
                ),
            )
            val recId = UUID.randomUUID()
            val receipt = commitEventWithAct(
                actKind = "SYS:ORG_SEAT_HANDOVER",
                outcome = "COMMITTED",
                uiLaneLabel = "5D",
                authorityBasis = "SYS_HANDOVER",
                actor = actor,
                occurredOn = effNow.atZone(kstZone).toLocalDate(),
                attributedPeriod = attributedPeriod,
                bookId = "STATUTORY",
                packId = "sys.core",
                recordType = "sys.org_seat_handover",
                recordId = recId,
                versionNo = 1,
                status = "COMMITTED",
                compartmentId = "GOV",
                payloadJson = payloadJson,
            )
            val seq = receipt.recordedSeq

            conn.prepareStatement(
                "UPDATE public.t1_seat_holding SET valid_to_seq = ? WHERE entity_id = ? AND seat_id = ? AND valid_to_seq IS NULL",
            ).use { ps ->
                ps.setLong(1, seq)
                ps.setString(2, head.entityId)
                ps.setString(3, seatId)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                "UPDATE public.t1_delegation SET valid_to_seq = ? WHERE entity_id = ? AND (from_seat_id = ? OR to_seat_id = ?) AND valid_to_seq IS NULL",
            ).use { ps ->
                ps.setLong(1, seq)
                ps.setString(2, head.entityId)
                ps.setString(3, seatId)
                ps.setString(4, seatId)
                ps.executeUpdate()
            }
            conn.prepareStatement(
                """
                INSERT INTO public.t1_seat_holding
                    (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, holding_type, effective_from_utc, valid_from_seq)
                VALUES (?,?,?,?,?,?,'PRIMARY',?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.randomUUID())
                ps.setString(2, "hold_${UUID.randomUUID().toString().take(8)}")
                ps.setString(3, head.entityId)
                ps.setString(4, seatId)
                ps.setString(5, normPerson)
                ps.setString(6, normPrincipal)
                ps.setTimestamp(7, Timestamp.from(CoreSealHash.truncateToMicros(effectiveFromUtc)))
                ps.setLong(8, seq)
                ps.executeUpdate()
            }
            head.policyEpoch += 1L
            return receipt.actId
        }
    }

    private class SafeModuleTxExecutor(
        private val conn: Connection,
        override val entityId: EntityId,
        override val effNow: Instant,
    ) : ModuleTxExecutor {
        private enum class TokKind { WORD, QUOTED_IDENT, STRING_LITERAL, SEMICOLON, DOT, PUNCT }
        private data class SqlTok(val kind: TokKind, val lower: String)

        companion object {
            private const val READ_ONLY_SANDBOX_ROLE = "l0_module_readonly"
            private val SCHEMA_NAME_RX = Regex("^[a-z][a-z0-9_]*$")
            private val FORBIDDEN_MODULE_SCHEMAS = setOf(
                "public",
                "t3",
                "pii_vault",
                "pg_catalog",
                "information_schema",
                "pg_toast",
                "audit_ro",
            )
            private val GLOBAL_FORBIDDEN_WORDS = setOf(
                "create", "alter", "drop", "truncate", "grant", "revoke",
                "copy", "call", "execute", "prepare", "deallocate", "reset",
                "listen", "notify", "vacuum", "analyze", "security", "lock",
                "uescape", "discard", "cluster", "reindex", "reassign",
                "refresh", "checkpoint",
            )
            private val GLOBAL_FORBIDDEN_IDENTIFIERS = setOf(
                "set_config",
                "pg_catalog",
                "pg_advisory_lock",
                "pg_advisory_lock_shared",
                "pg_advisory_xact_lock",
                "pg_advisory_xact_lock_shared",
                "pg_try_advisory_lock",
                "pg_try_advisory_lock_shared",
                "pg_try_advisory_xact_lock",
                "pg_try_advisory_xact_lock_shared",
                "pg_advisory_unlock",
                "pg_advisory_unlock_shared",
                "pg_advisory_unlock_all",
                "pg_terminate_backend",
                "pg_cancel_backend",
                "pg_reload_conf",
                "pg_rotate_logfile",
                "pg_read_file",
                "pg_read_binary_file",
                "pg_ls_dir",
                "pg_stat_file",
                "pg_notify",
                "pg_sleep",
                "pg_sleep_for",
                "pg_sleep_until",
                "pg_export_snapshot",
                "pg_logical_emit_message",
                "pg_import_system_collations",
                "query_to_xml",
                "query_to_xmlschema",
                "query_to_xml_and_xmlschema",
                "table_to_xml",
                "table_to_xmlschema",
                "table_to_xml_and_xmlschema",
                "schema_to_xml",
                "schema_to_xmlschema",
                "schema_to_xml_and_xmlschema",
                "database_to_xml",
                "database_to_xmlschema",
                "database_to_xml_and_xmlschema",
                "cursor_to_xml",
                "cursor_to_xmlschema",
                "ts_stat",
                "ts_rewrite",
                "lo_create",
                "lo_creat",
                "lo_open",
                "lo_write",
                "lo_put",
                "lo_unlink",
                "lo_from_bytea",
                "lo_truncate",
                "lo_truncate64",
                "lo_import",
                "lo_export",
                "lo_get",
                "loread",
                "lowrite",
                "lo_lseek",
                "lo_lseek64",
                "lo_tell",
                "lo_tell64",
                "lo_close",
                "dblink",
                "dblink_exec",
                "dblink_connect",
                "dblink_send_query",
                "fn_ensure_period_partitions",
            )
            private val READ_ONLY_FORBIDDEN_IDENTIFIERS = setOf(
                "setval",
                "nextval",
                "currval",
                "lastval",
            )
            private val SET_CONTROL_TARGETS = setOf(
                "role", "local", "session", "transaction", "constraints",
                "search_path", "authorization", "session_authorization",
                "time", "names", "seed", "xml",
            )
            private val READ_ONLY_FORBIDDEN_WORDS = setOf(
                "insert", "update", "delete", "merge", "into", "set", "do",
            )

            private fun isGlobalForbiddenIdentifier(lower: String): Boolean =
                lower in GLOBAL_FORBIDDEN_IDENTIFIERS ||
                    lower.endsWith("_to_xml") ||
                    lower.endsWith("_to_xmlschema") ||
                    lower.endsWith("_to_xml_and_xmlschema") ||
                    lower.startsWith("lo_") ||
                    lower.startsWith("dblink") ||
                    lower.startsWith("pg_advisory_") ||
                    lower.startsWith("pg_try_advisory_")

            private fun isIdentStart(c: Char): Boolean = c in 'a'..'z' || c in 'A'..'Z' || c == '_'
            private fun isIdentPart(c: Char): Boolean = isIdentStart(c) || c in '0'..'9' || c == '$'

            private fun tokenizePgSql(sql: String): List<SqlTok> {
                if (sql.indexOf('\u0000') >= 0) {
                    throw Layer0Error("ERR_READ_ONLY_QUERY_VIOLATION", "NUL byte is forbidden inside ModuleTxExecutor SQL")
                }
                val tokens = mutableListOf<SqlTok>()
                val n = sql.length
                var i = 0
                while (i < n) {
                    val c = sql[i]
                    when {
                        c.isWhitespace() -> i++
                        i + 1 < n && c == '-' && sql[i + 1] == '-' -> {
                            i += 2
                            while (i < n && sql[i] != '\n' && sql[i] != '\r') i++
                        }
                        i + 1 < n && c == '/' && sql[i + 1] == '*' -> {
                            var depth = 1
                            i += 2
                            while (i < n && depth > 0) {
                                if (i + 1 < n && sql[i] == '/' && sql[i + 1] == '*') {
                                    depth++
                                    i += 2
                                } else if (i + 1 < n && sql[i] == '*' && sql[i + 1] == '/') {
                                    depth--
                                    i += 2
                                } else {
                                    i++
                                }
                            }
                            if (depth != 0) {
                                throw Layer0Error("ERR_UNCLOSED_SQL_COMMENT", "Unclosed SQL block comment inside ModuleTxExecutor")
                            }
                        }
                        c == '$' -> {
                            var j = i + 1
                            if (j < n && sql[j] == '$') {
                                throw Layer0Error("ERR_DOLLAR_QUOTED_SQL_FORBIDDEN", "Dollar-quoted SQL strings are forbidden inside ModuleTxExecutor")
                            }
                            if (j < n && isIdentStart(sql[j])) {
                                j++
                                while (j < n && (sql[j] in 'a'..'z' || sql[j] in 'A'..'Z' || sql[j] in '0'..'9' || sql[j] == '_')) j++
                                if (j < n && sql[j] == '$') {
                                    throw Layer0Error("ERR_DOLLAR_QUOTED_SQL_FORBIDDEN", "Dollar-quoted SQL strings are forbidden inside ModuleTxExecutor")
                                }
                            }
                            throw Layer0Error("ERR_DOLLAR_QUOTED_SQL_FORBIDDEN", "Raw '$' token is forbidden inside ModuleTxExecutor")
                        }
                        (c == 'u' || c == 'U') && i + 2 < n && sql[i + 1] == '&' && (sql[i + 2] == '\'' || sql[i + 2] == '"') -> {
                            throw Layer0Error(
                                "ERR_UNICODE_SQL_ESCAPE_FORBIDDEN",
                                "PostgreSQL Unicode escape strings/identifiers (U&'...' / U&\"...\") are forbidden inside ModuleTxExecutor",
                            )
                        }
                        (c == 'e' || c == 'E') && i + 1 < n && sql[i + 1] == '\'' -> {
                            i += 2
                            var closed = false
                            while (i < n) {
                                val ch = sql[i]
                                if (ch == '\\') {
                                    if (i + 1 >= n) break
                                    i += 2
                                } else if (ch == '\'') {
                                    if (i + 1 < n && sql[i + 1] == '\'') {
                                        i += 2
                                    } else {
                                        i++
                                        closed = true
                                        break
                                    }
                                } else {
                                    i++
                                }
                            }
                            if (!closed) {
                                throw Layer0Error("ERR_UNCLOSED_SQL_STRING", "Unclosed PostgreSQL C-escape string literal")
                            }
                            tokens.add(SqlTok(TokKind.STRING_LITERAL, ""))
                        }
                        (c == 'b' || c == 'B' || c == 'x' || c == 'X' || c == 'n' || c == 'N') && i + 1 < n && sql[i + 1] == '\'' -> {
                            i += 2
                            var closed = false
                            while (i < n) {
                                if (sql[i] == '\'') {
                                    if (i + 1 < n && sql[i + 1] == '\'') {
                                        i += 2
                                    } else {
                                        i++
                                        closed = true
                                        break
                                    }
                                } else {
                                    i++
                                }
                            }
                            if (!closed) {
                                throw Layer0Error("ERR_UNCLOSED_SQL_STRING", "Unclosed typed SQL string literal")
                            }
                            tokens.add(SqlTok(TokKind.STRING_LITERAL, ""))
                        }
                        c == '\'' -> {
                            i++
                            var closed = false
                            while (i < n) {
                                if (sql[i] == '\'') {
                                    if (i + 1 < n && sql[i + 1] == '\'') {
                                        i += 2
                                    } else {
                                        i++
                                        closed = true
                                        break
                                    }
                                } else {
                                    i++
                                }
                            }
                            if (!closed) {
                                throw Layer0Error("ERR_UNCLOSED_SQL_STRING", "Unclosed SQL string literal")
                            }
                            tokens.add(SqlTok(TokKind.STRING_LITERAL, ""))
                        }
                        c == '"' -> {
                            i++
                            val sb = StringBuilder()
                            var closed = false
                            while (i < n) {
                                if (sql[i] == '"') {
                                    if (i + 1 < n && sql[i + 1] == '"') {
                                        sb.append('"')
                                        i += 2
                                    } else {
                                        i++
                                        closed = true
                                        break
                                    }
                                } else {
                                    sb.append(sql[i])
                                    i++
                                }
                            }
                            if (!closed) {
                                throw Layer0Error("ERR_UNCLOSED_SQL_IDENT", "Unclosed SQL quoted identifier")
                            }
                            tokens.add(SqlTok(TokKind.QUOTED_IDENT, sb.toString().lowercase()))
                        }
                        isIdentStart(c) -> {
                            val start = i
                            i++
                            while (i < n && isIdentPart(sql[i])) i++
                            val word = sql.substring(start, i)
                            if (word.contains('$')) {
                                throw Layer0Error("ERR_DOLLAR_QUOTED_SQL_FORBIDDEN", "Dollar sign inside SQL identifier is forbidden")
                            }
                            tokens.add(SqlTok(TokKind.WORD, word.lowercase()))
                        }
                        c == ';' -> {
                            tokens.add(SqlTok(TokKind.SEMICOLON, ";"))
                            i++
                        }
                        c == '.' -> {
                            tokens.add(SqlTok(TokKind.DOT, "."))
                            i++
                        }
                        else -> {
                            tokens.add(SqlTok(TokKind.PUNCT, c.toString()))
                            i++
                        }
                    }
                }
                return tokens
            }

            private fun stripSingleTrailingSemicolonAndValidate(tokens: List<SqlTok>): List<SqlTok> {
                val trimmed = if (tokens.isNotEmpty() && tokens.last().kind == TokKind.SEMICOLON) {
                    tokens.dropLast(1)
                } else {
                    tokens
                }
                if (trimmed.isEmpty()) {
                    throw Layer0Error("ERR_READ_ONLY_QUERY_VIOLATION", "Empty SQL statement is forbidden inside ModuleTxExecutor")
                }
                if (trimmed.any { it.kind == TokKind.SEMICOLON }) {
                    throw Layer0Error("ERR_MULTI_STATEMENT_SQL_FORBIDDEN", "Multiple SQL statements are forbidden inside ModuleTxExecutor")
                }
                return trimmed
            }

            private fun assertNoGlobalForbiddenTokens(tokens: List<SqlTok>, errorCode: String) {
                for (i in tokens.indices) {
                    val tok = tokens[i]
                    if (tok.kind == TokKind.WORD || tok.kind == TokKind.QUOTED_IDENT) {
                        if (isGlobalForbiddenIdentifier(tok.lower)) {
                            throw Layer0Error(errorCode, "Forbidden SQL identifier '${tok.lower}' inside ModuleTxExecutor")
                        }
                    }
                    if (tok.kind == TokKind.WORD && tok.lower in GLOBAL_FORBIDDEN_WORDS) {
                        throw Layer0Error(errorCode, "Forbidden SQL keyword '${tok.lower}' inside ModuleTxExecutor")
                    }
                    if (tok.kind == TokKind.WORD && tok.lower == "set") {
                        val nextWord = tokens.getOrNull(i + 1)?.takeIf { it.kind == TokKind.WORD }?.lower
                        val prevWord = tokens.getOrNull(i - 1)?.takeIf { it.kind == TokKind.WORD }?.lower
                        if (i == 0 || nextWord in SET_CONTROL_TARGETS || prevWord in setOf("local", "session", "transaction")) {
                            throw Layer0Error(errorCode, "Forbidden SET control statement inside ModuleTxExecutor")
                        }
                    }
                }
            }

            private fun validateAllowedModuleSchema(allowedSchema: String): String {
                val normSchema = allowedSchema.trim().lowercase()
                if (!SCHEMA_NAME_RX.matches(normSchema) || normSchema in FORBIDDEN_MODULE_SCHEMAS) {
                    throw Layer0Error(
                        "ERR_CORE_SCHEMA_WRITE_FORBIDDEN",
                        "Schema '$allowedSchema' is reserved for :core-layer0 typed WriteGate APIs",
                    )
                }
                return normSchema
            }

            private fun assertReadOnlySql(sql: String) {
                val tokens = stripSingleTrailingSemicolonAndValidate(tokenizePgSql(sql))
                val first = tokens.first()
                if (first.kind != TokKind.WORD || (first.lower != "select" && first.lower != "with")) {
                    throw Layer0Error("ERR_READ_ONLY_QUERY_VIOLATION", "queryReadOnly accepts SELECT/WITH queries only")
                }
                assertNoGlobalForbiddenTokens(tokens, "ERR_READ_ONLY_QUERY_VIOLATION")
                for (i in tokens.indices) {
                    val tok = tokens[i]
                    if ((tok.kind == TokKind.WORD || tok.kind == TokKind.QUOTED_IDENT) && tok.lower in READ_ONLY_FORBIDDEN_IDENTIFIERS) {
                        throw Layer0Error(
                            "ERR_READ_ONLY_QUERY_VIOLATION",
                            "Forbidden SQL identifier '${tok.lower}' inside queryReadOnly",
                        )
                    }
                    if (tok.kind == TokKind.WORD && tok.lower in READ_ONLY_FORBIDDEN_WORDS) {
                        throw Layer0Error(
                            "ERR_READ_ONLY_QUERY_VIOLATION",
                            "Forbidden SQL keyword '${tok.lower}' inside queryReadOnly",
                        )
                    }
                    if (tok.kind == TokKind.WORD && tok.lower == "for") {
                        val n1 = tokens.getOrNull(i + 1)?.takeIf { it.kind == TokKind.WORD }?.lower
                        if (n1 in setOf("update", "no", "share", "key")) {
                            throw Layer0Error(
                                "ERR_READ_ONLY_QUERY_VIOLATION",
                                "Row-locking clause 'FOR $n1' is forbidden inside queryReadOnly; use queryModuleOwnedForUpdate for module tables",
                            )
                        }
                    }
                }
            }

            private fun assertModuleOwnedForUpdateSql(allowedSchema: String, sql: String): String {
                val normSchema = validateAllowedModuleSchema(allowedSchema)
                val tokens = stripSingleTrailingSemicolonAndValidate(tokenizePgSql(sql))
                val first = tokens.first()
                if (first.kind != TokKind.WORD || (first.lower != "select" && first.lower != "with")) {
                    throw Layer0Error("ERR_READ_ONLY_QUERY_VIOLATION", "queryModuleOwnedForUpdate accepts SELECT/WITH queries only")
                }
                assertNoGlobalForbiddenTokens(tokens, "ERR_READ_ONLY_QUERY_VIOLATION")
                for (i in tokens.indices) {
                    val tok = tokens[i]
                    if ((tok.kind == TokKind.WORD || tok.kind == TokKind.QUOTED_IDENT) && tok.lower in READ_ONLY_FORBIDDEN_IDENTIFIERS) {
                        throw Layer0Error(
                            "ERR_READ_ONLY_QUERY_VIOLATION",
                            "Forbidden SQL identifier '${tok.lower}' inside queryModuleOwnedForUpdate",
                        )
                    }
                    if (tok.kind != TokKind.WORD) continue
                    if (tok.lower == "update") {
                        val prev1 = tokens.getOrNull(i - 1)?.takeIf { it.kind == TokKind.WORD }?.lower
                        val prev2 = tokens.getOrNull(i - 2)?.takeIf { it.kind == TokKind.WORD }?.lower
                        val prev3 = tokens.getOrNull(i - 3)?.takeIf { it.kind == TokKind.WORD }?.lower
                        val isForUpdate = prev1 == "for" || (prev3 == "for" && prev2 == "no" && prev1 == "key")
                        if (!isForUpdate) {
                            throw Layer0Error("ERR_READ_ONLY_QUERY_VIOLATION", "Forbidden SQL keyword 'update' inside queryModuleOwnedForUpdate")
                        }
                    } else if (tok.lower in READ_ONLY_FORBIDDEN_WORDS) {
                        throw Layer0Error("ERR_READ_ONLY_QUERY_VIOLATION", "Forbidden SQL keyword '${tok.lower}' inside queryModuleOwnedForUpdate")
                    }
                }
                return normSchema
            }

            private fun extractQualifiedSchemaTarget(tokens: List<SqlTok>, startIdx: Int, dmlVerb: String): String {
                var idx = startIdx
                if (tokens.getOrNull(idx)?.let { it.kind == TokKind.WORD && it.lower == "only" } == true) {
                    idx++
                }
                val schemaTok = tokens.getOrNull(idx)
                val dotTok = tokens.getOrNull(idx + 1)
                val tableTok = tokens.getOrNull(idx + 2)
                val schemaOk = schemaTok != null && (schemaTok.kind == TokKind.WORD || schemaTok.kind == TokKind.QUOTED_IDENT)
                val tableOk = tableTok != null && (tableTok.kind == TokKind.WORD || tableTok.kind == TokKind.QUOTED_IDENT)
                if (!schemaOk || dotTok?.kind != TokKind.DOT || !tableOk) {
                    throw Layer0Error(
                        "ERR_MODULE_SCHEMA_BOUNDARY_VIOLATION",
                        "DML verb '$dmlVerb' must specify an explicit schema-qualified table target",
                    )
                }
                return "${schemaTok!!.lower}.${tableTok!!.lower}"
            }

            private fun assertModuleOwnedWriteSql(allowedSchema: String, sql: String): String {
                val normSchema = validateAllowedModuleSchema(allowedSchema)
                val tokens = stripSingleTrailingSemicolonAndValidate(tokenizePgSql(sql))
                assertNoGlobalForbiddenTokens(tokens, "ERR_MODULE_DDL_FORBIDDEN")

                val targets = mutableListOf<String>()
                for (i in tokens.indices) {
                    val tok = tokens[i]
                    if (tok.kind != TokKind.WORD) continue
                    when (tok.lower) {
                        "do" -> {
                            val next1 = tokens.getOrNull(i + 1)?.takeIf { it.kind == TokKind.WORD }?.lower
                            val next2 = tokens.getOrNull(i + 2)?.takeIf { it.kind == TokKind.WORD }?.lower
                            val isOnConflictDo = i > 0 && (next1 == "nothing" || (next1 == "update" && next2 == "set"))
                            if (!isOnConflictDo) {
                                throw Layer0Error("ERR_MODULE_DDL_FORBIDDEN", "Forbidden DDL/DCL keyword 'do' in executeModuleOwnedWrite")
                            }
                        }
                        "into" -> {
                            val prev = tokens.getOrNull(i - 1)?.takeIf { it.kind == TokKind.WORD }?.lower
                            if (prev != "insert" && prev != "merge") {
                                throw Layer0Error("ERR_MODULE_DDL_FORBIDDEN", "SELECT ... INTO is forbidden inside executeModuleOwnedWrite")
                            }
                        }
                        "insert" -> {
                            val next = tokens.getOrNull(i + 1)
                            if (next?.kind != TokKind.WORD || next.lower != "into") {
                                throw Layer0Error("ERR_MODULE_SCHEMA_BOUNDARY_VIOLATION", "INSERT must be followed by INTO schema.table")
                            }
                            targets.add(extractQualifiedSchemaTarget(tokens, i + 2, "INSERT INTO"))
                        }
                        "merge" -> {
                            val next = tokens.getOrNull(i + 1)
                            if (next?.kind != TokKind.WORD || next.lower != "into") {
                                throw Layer0Error("ERR_MODULE_SCHEMA_BOUNDARY_VIOLATION", "MERGE must be followed by INTO schema.table")
                            }
                            targets.add(extractQualifiedSchemaTarget(tokens, i + 2, "MERGE INTO"))
                        }
                        "delete" -> {
                            val next = tokens.getOrNull(i + 1)
                            if (next?.kind != TokKind.WORD || next.lower != "from") {
                                throw Layer0Error("ERR_MODULE_SCHEMA_BOUNDARY_VIOLATION", "DELETE must be followed by FROM schema.table")
                            }
                            targets.add(extractQualifiedSchemaTarget(tokens, i + 2, "DELETE FROM"))
                        }
                        "update" -> {
                            val prev1 = tokens.getOrNull(i - 1)?.takeIf { it.kind == TokKind.WORD }?.lower
                            val prev2 = tokens.getOrNull(i - 2)?.takeIf { it.kind == TokKind.WORD }?.lower
                            val prev3 = tokens.getOrNull(i - 3)?.takeIf { it.kind == TokKind.WORD }?.lower
                            val next1 = tokens.getOrNull(i + 1)?.takeIf { it.kind == TokKind.WORD }?.lower
                            val isOnConflictDoUpdate = prev1 == "do" && next1 == "set"
                            val isForUpdateLock = prev1 == "for" || (prev3 == "for" && prev2 == "no" && prev1 == "key")
                            if (!isOnConflictDoUpdate && !isForUpdateLock) {
                                targets.add(extractQualifiedSchemaTarget(tokens, i + 1, "UPDATE"))
                            }
                        }
                    }
                }
                if (targets.isEmpty()) {
                    throw Layer0Error("ERR_MODULE_WRITE_TARGET_MISSING", "executeModuleOwnedWrite requires an explicit DML target in schema '$normSchema'")
                }
                for (target in targets) {
                    if (!target.startsWith("$normSchema.")) {
                        throw Layer0Error(
                            "ERR_MODULE_SCHEMA_BOUNDARY_VIOLATION",
                            "Write target '$target' is outside allowed module schema '$normSchema'",
                        )
                    }
                }
                return normSchema
            }
        }

        private fun <T> executeUnderSandboxRole(
            sandboxRole: String,
            privilegeErrorCode: String,
            action: () -> T,
        ): T {
            val sp = conn.setSavepoint()
            try {
                conn.createStatement().use { st ->
                    st.execute("SET LOCAL ROLE $sandboxRole")
                }
                val result = action()
                val (observedRole, observedEntity) = conn.createStatement().use { st ->
                    st.executeQuery("SELECT current_user, current_setting('app.current_entity_id', true)").use { rs ->
                        rs.next()
                        rs.getString(1) to rs.getString(2)
                    }
                }
                if (observedRole != sandboxRole || observedEntity != entityId.value) {
                    throw Layer0Error(
                        "ERR_MODULE_SANDBOX_TAMPER_DETECTED",
                        "ModuleTxExecutor sandbox context mutated (role=$observedRole expected=$sandboxRole, entity=$observedEntity expected=${entityId.value})",
                    )
                }
                conn.createStatement().use { st -> st.execute("RESET ROLE") }
                conn.releaseSavepoint(sp)
                return result
            } catch (e: SQLException) {
                runCatching { conn.rollback(sp) }.onFailure { e.addSuppressed(it) }
                runCatching { conn.createStatement().use { st -> st.execute("RESET ROLE") } }.onFailure { e.addSuppressed(it) }
                when (e.sqlState) {
                    "42501", "25006" -> throw Layer0Error(
                        privilegeErrorCode,
                        "Sandbox role '$sandboxRole' denied SQL execution (sqlState=${e.sqlState}): ${e.message}",
                    )
                    "22023", "42704" -> throw Layer0Error(
                        "ERR_MODULE_SCHEMA_ROLE_UNAVAILABLE",
                        "Sandbox role '$sandboxRole' unavailable (sqlState=${e.sqlState}): ${e.message}",
                    )
                    else -> throw e
                }
            } catch (e: Throwable) {
                runCatching { conn.rollback(sp) }.onFailure { e.addSuppressed(it) }
                runCatching { conn.createStatement().use { st -> st.execute("RESET ROLE") } }.onFailure { e.addSuppressed(it) }
                throw e
            }
        }

        private val sandboxedArrays = java.util.IdentityHashMap<SqlArray, SqlArray>()

        private fun wrapSandboxedArray(delegate: SqlArray): SqlArray {
            val allowed = setOf("getArray", "getBaseTypeName", "getBaseType", "free", "toString", "hashCode", "equals")
            val proxy = Proxy.newProxyInstance(
                SqlArray::class.java.classLoader,
                arrayOf(SqlArray::class.java),
            ) { _, method, args ->
                if (method.name !in allowed) {
                    throw Layer0Error(
                        "ERR_MODULE_SANDBOX_TAMPER_DETECTED",
                        "SqlArray method '${method.name}' is forbidden inside ModuleTxExecutor sandbox",
                    )
                }
                try {
                    method.invoke(delegate, *(args ?: emptyArray()))
                } catch (e: InvocationTargetException) {
                    throw e.targetException ?: e
                }
            } as SqlArray
            sandboxedArrays[proxy] = delegate
            return proxy
        }

        private fun unwrapIfSandboxedArray(arg: Any?): Any? =
            if (arg is SqlArray) sandboxedArrays[arg] ?: arg else arg

        private fun wrapSandboxedPreparedStatement(delegate: PreparedStatement): PreparedStatement {
            val allowedExact = setOf("clearParameters", "toString", "hashCode", "equals")
            return Proxy.newProxyInstance(
                PreparedStatement::class.java.classLoader,
                arrayOf(PreparedStatement::class.java),
            ) { _, method, args ->
                val name = method.name
                val permitted = (name in allowedExact) || (name.startsWith("set") && name != "setPoolable" && name != "setEscapeProcessing")
                if (!permitted) {
                    throw Layer0Error(
                        "ERR_MODULE_SANDBOX_TAMPER_DETECTED",
                        "PreparedStatement method '$name' is forbidden inside ModuleTxExecutor binder",
                    )
                }
                val forwardedArgs = args?.map { unwrapIfSandboxedArray(it) }?.toTypedArray() ?: emptyArray()
                try {
                    method.invoke(delegate, *forwardedArgs)
                } catch (e: InvocationTargetException) {
                    throw e.targetException ?: e
                }
            } as PreparedStatement
        }

        private fun wrapSandboxedResultSet(delegate: ResultSet): ResultSet {
            val allowedExact = setOf(
                "next", "wasNull", "findColumn", "isClosed", "getRow",
                "isBeforeFirst", "isAfterLast", "isFirst", "isLast",
                "toString", "hashCode", "equals",
            )
            val forbiddenGetters = setOf("getStatement", "getCursorName")
            return Proxy.newProxyInstance(
                ResultSet::class.java.classLoader,
                arrayOf(ResultSet::class.java),
            ) { _, method, args ->
                val name = method.name
                val permitted = (name in allowedExact) || (name.startsWith("get") && name !in forbiddenGetters)
                if (!permitted) {
                    throw Layer0Error(
                        "ERR_MODULE_SANDBOX_TAMPER_DETECTED",
                        "ResultSet method '$name' is forbidden inside ModuleTxExecutor mapper",
                    )
                }
                val res = try {
                    method.invoke(delegate, *(args ?: emptyArray()))
                } catch (e: InvocationTargetException) {
                    throw e.targetException ?: e
                }
                if (res is SqlArray) wrapSandboxedArray(res) else res
            } as ResultSet
        }

        override fun <T> queryReadOnly(
            sql: String,
            binder: (PreparedStatement) -> Unit,
            mapper: (ResultSet) -> T,
        ): T {
            assertReadOnlySql(sql)
            return executeUnderSandboxRole(READ_ONLY_SANDBOX_ROLE, "ERR_READ_ONLY_QUERY_VIOLATION") {
                conn.prepareStatement(sql).use { ps ->
                    binder(wrapSandboxedPreparedStatement(ps))
                    ps.executeQuery().use { rs -> mapper(wrapSandboxedResultSet(rs)) }
                }
            }
        }

        override fun <T> queryModuleOwnedForUpdate(
            allowedSchema: String,
            sql: String,
            binder: (PreparedStatement) -> Unit,
            mapper: (ResultSet) -> T,
        ): T {
            val normSchema = assertModuleOwnedForUpdateSql(allowedSchema, sql)
            return executeUnderSandboxRole("l0_mod_writer_$normSchema", "ERR_MODULE_SCHEMA_BOUNDARY_VIOLATION") {
                conn.prepareStatement(sql).use { ps ->
                    binder(wrapSandboxedPreparedStatement(ps))
                    ps.executeQuery().use { rs -> mapper(wrapSandboxedResultSet(rs)) }
                }
            }
        }

        override fun executeModuleOwnedWrite(
            allowedSchema: String,
            sql: String,
            binder: (PreparedStatement) -> Unit,
        ): Int {
            val normSchema = assertModuleOwnedWriteSql(allowedSchema, sql)
            return executeUnderSandboxRole("l0_mod_writer_$normSchema", "ERR_MODULE_SCHEMA_BOUNDARY_VIOLATION") {
                conn.prepareStatement(sql).use { ps ->
                    binder(wrapSandboxedPreparedStatement(ps))
                    ps.executeUpdate()
                }
            }
        }

        override fun <T> queryModuleOwnedWriteReturning(
            allowedSchema: String,
            sql: String,
            binder: (PreparedStatement) -> Unit,
            mapper: (ResultSet) -> T,
        ): T {
            val normSchema = assertModuleOwnedWriteSql(allowedSchema, sql)
            return executeUnderSandboxRole("l0_mod_writer_$normSchema", "ERR_MODULE_SCHEMA_BOUNDARY_VIOLATION") {
                conn.prepareStatement(sql).use { ps ->
                    binder(wrapSandboxedPreparedStatement(ps))
                    ps.executeQuery().use { rs -> mapper(wrapSandboxedResultSet(rs)) }
                }
            }
        }

        override fun createArrayOf(typeName: String, elements: Array<out Any?>): SqlArray =
            wrapSandboxedArray(conn.createArrayOf(typeName, elements))

        override fun advisoryXactLock(namespace: String, key: String) {
            val lockKey = CanonicalJson.advisoryKeyInt64(namespace, "${entityId.value}:$key")
            conn.prepareStatement("SELECT pg_advisory_xact_lock(?)").use { ps ->
                ps.setLong(1, lockKey)
                ps.execute()
            }
        }
    }

    private fun setEntityRlsContext(conn: Connection, entityId: String) {
        conn.prepareStatement("SELECT set_config('app.current_entity_id', ?, true)").use { ps ->
            ps.setString(1, entityId)
            ps.execute()
        }
    }

    fun <T> withEntityChainTx(
        entityId: EntityId,
        chainId: String = "default",
        requestedNowUtc: Instant? = null,
        block: (WriteGateTx) -> T,
    ): T {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = lockChainHead(conn, entityId.value, chainId)
                if (head.forkHalted) {
                    throw Layer0Error("ERR_CHAIN_FORK_HALTED", "Entity chain ${entityId.value}:$chainId is fork-halted")
                }
                setEntityRlsContext(conn, entityId.value)
                val effNow = clampMonotonicNow(requestedNowUtc, dbClockNow(conn), head.lastRecordedAt)
                val tx = WriteGateTx(conn, head, effNow)
                val result = block(tx)
                persistChainHead(conn, head)
                conn.commit()
                return result
            } catch (early: EarlyCommitThrow) {
                throw early.error
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    internal data class ChainHead(
        val entityId: String,
        val chainId: String,
        var timelineEpoch: Long,
        var policyEpoch: Long,
        var lastRecordedSeq: Long,
        var lastT3Seq: Long,
        var lastRecordedAt: Instant,
        var lastEntrySha256: String,
        var keyStateSmtRootSha256: String,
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
        target.keyStateSmtRootSha256 = snap.keyStateSmtRootSha256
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
                    lastRecordedAt = CoreSealHash.truncateToMicros(rs.getTimestamp("last_recorded_at").toInstant()),
                    lastEntrySha256 = rs.getString("last_entry_sha256"),
                    keyStateSmtRootSha256 = rs.getString("key_state_smt_root_sha256"),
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
                last_recorded_at = ?, last_entry_sha256 = ?, key_state_smt_root_sha256 = ?, fork_halted = ?
            WHERE entity_id = ? AND chain_id = ?
            """.trimIndent(),
        ).use { ps ->
            ps.setLong(1, head.timelineEpoch)
            ps.setLong(2, head.policyEpoch)
            ps.setLong(3, head.lastRecordedSeq)
            ps.setLong(4, head.lastT3Seq)
            ps.setTimestamp(5, Timestamp.from(CoreSealHash.truncateToMicros(head.lastRecordedAt)))
            ps.setString(6, head.lastEntrySha256)
            ps.setString(7, head.keyStateSmtRootSha256)
            ps.setBoolean(8, head.forkHalted)
            ps.setString(9, head.entityId)
            ps.setString(10, head.chainId)
            ps.executeUpdate()
        }
    }

    private fun dbClockNow(conn: Connection): Instant {
        conn.prepareStatement("SELECT clock_timestamp()").use { ps ->
            ps.executeQuery().use { rs ->
                rs.next()
                return CoreSealHash.truncateToMicros(rs.getTimestamp(1).toInstant())
            }
        }
    }

    private fun clampMonotonicNow(requested: Instant?, dbNow: Instant, prevRecordedAt: Instant): Instant {
        val raw = requested ?: dbNow
        val trunc = CoreSealHash.truncateToMicros(raw)
        val prev = CoreSealHash.truncateToMicros(prevRecordedAt)
        return if (trunc.isBefore(prev)) prev else trunc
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

    private fun computeEventRowHashForInsert(
        eventId: UUID,
        entityId: String,
        chainId: String,
        recordedSeq: Long,
        recordedAt: Instant,
        occurredOn: LocalDate,
        governingContractSignedOn: LocalDate?,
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
        causalHopDepth: Int = 0,
        targetRef: UUID? = null,
        violationFlags: List<String> = emptyList(),
        declinedOptionsJson: String = "[]",
        outcomeWatchJson: String? = null,
        interventionTag: String = "STANDARD",
        contextProvenanceJson: String? = null,
        payloadPlain: Any?,
        envelopesPlain: Map<String, Map<String, Any?>>,
        contentSha256: String,
        actor: ActorRef,
        taint: TaintEnvelope,
        evidenceRefs: List<UUID>,
        authorityActId: UUID,
    ): String {
        val evZkHex = CanonicalJson.computeEventZkLeaf(
            entityId = entityId,
            eventId = eventId,
            recordedSeq = recordedSeq,
            occurredOn = occurredOn,
            governingContractSignedOn = governingContractSignedOn,
            attributedPeriod = attributedPeriod,
            bookId = bookId,
            recordType = recordType,
            contentSha256 = contentSha256,
        ).joinToString("") { String.format("%02x", it) }
        return CoreSealHash.computeEventRowHash(
            mapOf(
                "core_schema_version" to 5,
                "event_id" to eventId.toString(),
                "entity_id" to entityId,
                "chain_id" to chainId,
                "recorded_seq" to recordedSeq,
                "recorded_at_epoch_us" to CoreSealHash.toEpochMicros(recordedAt),
                "occurred_on" to occurredOn.toString(),
                "governing_contract_signed_on" to governingContractSignedOn?.toString(),
                "attributed_period" to attributedPeriod,
                "book_id" to bookId,
                "pack_id" to packId,
                "pack_semver" to "1.0.0",
                "payload_schema_version" to 1,
                "record_type" to recordType,
                "record_id" to recordId.toString(),
                "version_no" to versionNo,
                "status" to status,
                "authority_mode" to "NATIVE",
                "compartment_id" to compartmentId,
                "derived_wall_set" to emptyList<String>(),
                "security_fence_tags" to emptyList<String>(),
                "parent_event_id" to parentEventId?.toString(),
                "causal_root_event_id" to causalRootEventId?.toString(),
                "causal_hop_depth" to causalHopDepth,
                "target_ref" to targetRef?.toString(),
                "violation_flags" to violationFlags,
                "declined_options_json" to CoreSealHash.canonicalizeJsonText(declinedOptionsJson),
                "outcome_watch_json" to CoreSealHash.canonicalizeJsonText(outcomeWatchJson),
                "intervention_tag" to interventionTag,
                "context_provenance_json" to CoreSealHash.canonicalizeJsonText(contextProvenanceJson),
                "evidence_anchors_json" to emptyList<Any?>(),
                "payload_json" to payloadPlain,
                "text_envelopes_json" to envelopesPlain,
                "content_sha256" to contentSha256,
                "zk_leaf_sha256_hex" to evZkHex,
                "actor_ref" to actor.toCanonicalMap(),
                "taint_envelope" to taint.toCanonicalMap(),
                "evidence_refs" to evidenceRefs.map { it.toString() },
                "prior_authority_act_ids" to emptyList<String>(),
                "matched_mandate_ids" to emptyList<String>(),
                "extracted_facts_json" to emptyMap<String, Any?>(),
                "authority_act_id" to authorityActId.toString(),
            ),
        )
    }

    private fun computeLedgerLegRowHashForInsert(
        legId: UUID,
        entityId: String,
        recordedSeq: Long,
        occurredOn: LocalDate,
        attributedPeriod: String,
        eventId: UUID,
        leg: LedgerLegInput,
        authorityActId: UUID,
    ): String {
        val legZkHex = CanonicalJson.computeLegZkLeaf(
            entityId = entityId,
            legId = legId,
            eventId = eventId,
            recordedSeq = recordedSeq,
            occurredOn = occurredOn,
            attributedPeriod = attributedPeriod,
            bookId = leg.bookId,
            accountOrBinId = leg.accountOrBinId,
            unitCode = leg.amount.unitCode,
            unitScale = leg.amount.unitScale,
            txnAmount = leg.amount.amountMinor,
            functionalAmount = leg.functionalAmount,
            anchorRefIdx = leg.anchorRefIdx,
        ).joinToString("") { String.format("%02x", it) }
        return CoreSealHash.computeLedgerLegRowHash(
            mapOf(
                "core_schema_version" to 5,
                "leg_id" to legId.toString(),
                "entity_id" to entityId,
                "recorded_seq" to recordedSeq,
                "occurred_on" to occurredOn.toString(),
                "attributed_period" to attributedPeriod,
                "book_id" to leg.bookId,
                "event_id" to eventId.toString(),
                "compartment_id" to leg.compartmentId,
                "resource_class" to leg.resourceClass,
                "item_id" to leg.itemId,
                "lot_id" to leg.lotId,
                "account_or_bin_id" to leg.accountOrBinId,
                "stock_status" to leg.stockStatus,
                "unit_code" to leg.amount.unitCode,
                "unit_scale" to leg.amount.unitScale.toInt(),
                "functional_currency" to leg.functionalCurrency,
                "txn_amount" to leg.amount.amountMinor,
                "functional_amount" to leg.functionalAmount,
                "party_id" to leg.partyId,
                "order_or_project_id" to leg.orderOrProjectId,
                "org_unit_id" to leg.orgUnitId,
                "cost_center_id" to leg.costCenterId,
                "cross_entity_corr_id" to null,
                "counterparty_entity_id" to null,
                "allow_negative_bin" to leg.allowNegativeBin,
                "is_external_custody" to leg.isExternalCustody,
                "is_cash_leg" to leg.isCashLeg,
                "anchor_ref_idx" to leg.anchorRefIdx?.toInt(),
                "zk_leaf_sha256_hex" to legZkHex,
                "authority_act_id" to authorityActId.toString(),
            ),
        )
    }

    private fun computeEvidenceObjectRowHashForInsert(
        ev: EvidenceInput,
        channel: SourceChannel,
        entityId: String,
        recordedSeq: Long,
        linkedEventId: UUID,
        authorityActId: UUID,
        documentLinkUri: String,
        retentionUntilOn: LocalDate,
    ): String = CoreSealHash.computeEvidenceObjectRowHash(
        mapOf(
            "core_schema_version" to 5,
            "evidence_id" to ev.evidenceId.toString(),
            "entity_id" to entityId,
            "recorded_seq" to recordedSeq,
            "compartment_id" to ev.compartmentId,
            "linked_event_id" to linkedEventId.toString(),
            "source_channel" to channel.name,
            "plaintext_sha256" to ev.plaintextSha256,
            "ciphertext_sha256" to ev.ciphertextSha256,
            "storage_uri" to ev.storageUri,
            "object_handle_ref" to null,
            "origin_taint" to channel.originTaint.name,
            "security_fence_tags" to emptyList<String>(),
            "paper_original_retained" to true,
            "retention_class" to "STANDARD_5Y",
            "encryption_key_token_id" to ev.encryptionKeyTokenId,
            "redacted_derivative_of_evidence_id" to null,
            "bank_settled_at_utc" to null,
            "attestation_json" to null,
            "authority_act_id" to authorityActId.toString(),
            "document_link_uri" to documentLinkUri,
            "retention_until_on" to retentionUntilOn.toString(),
        ),
    )

    private fun toEpochMicros(ts: Instant): Long = CoreSealHash.toEpochMicros(ts)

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
        highRiskAcksJson: String = "{}",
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
        val effTs = CoreSealHash.truncateToMicros(effNow)
        val sigAlg = CoreSealHash.HARDENED_SIG_ALG
        val keyEpoch = 1
        val shippedExternal = false
        val actorMap = actor.toCanonicalMap()
        val entrySha = CoreSealHash.computeT3EntrySha256V2(
            actId = actId.toString(),
            coreSchemaVersion = 5,
            entityId = head.entityId,
            chainId = head.chainId,
            timelineEpoch = head.timelineEpoch,
            t3Seq = nextT3Seq,
            recordedSeq = nextRecSeq,
            actKind = actKind,
            outcome = outcome,
            uiLaneLabel = uiLaneLabel,
            committedIds = committedIds,
            stagedProposalId = stagedProposalId?.toString(),
            signatureScope = signatureScope,
            authorityBasis = authorityBasis,
            signerSawSha256 = signerSawSha256,
            highRiskAcks = CoreSealHash.canonicalizeJsonText(highRiskAcksJson),
            parentBatchActId = parentBatchActId?.toString(),
            actMetadata = CoreSealHash.canonicalizeJsonText(actMetadataJson),
            actorRef = actorMap,
            principalKeyId = actor.principalKeyId,
            modelOrigin = modelOrigin,
            modelSnapshotId = modelSnapshotId,
            promptTemplateSha256 = null,
            networkState = networkState,
            sigAlg = sigAlg,
            keyEpoch = keyEpoch,
            bundleId = bundleId.toString(),
            bundleSha256 = bundleSha256,
            actPayloadSha256 = actPayloadSha256,
            b1RowHashes = CoreSealHash.canonicalizeJsonText(b1RowHashesJson),
            prevEntrySha256 = head.lastEntrySha256,
            recordedAtEpochMicros = CoreSealHash.toEpochMicros(effTs),
            shippedExternal = shippedExternal,
        )
        val sql = """
            INSERT INTO t3.sealed_act (
                act_id, core_schema_version, entity_id, chain_id, bundle_id, bundle_sha256,
                timeline_epoch, t3_seq, recorded_seq, act_kind, outcome,
                ui_lane_label, committed_ids, staged_proposal_id,
                signature_scope, authority_basis, signer_saw_text, signer_saw_sha256, high_risk_acks_json,
                parent_batch_act_id, act_metadata_json,
                actor_ref_json, principal_key_id, model_origin, model_snapshot_id, network_state,
                sig_alg, key_epoch, act_payload_sha256, b1_row_hashes_json,
                prev_entry_sha256, entry_sha256, recorded_at_utc, shipped_external
            ) VALUES (
                ?,5,?,?,?,?,
                ?,?,?,?,?,
                ?,?,?,
                ?,?,?,?,?::jsonb,
                ?,?::jsonb,
                ?::jsonb,?,?,?,?,
                ?,?,?,?::jsonb,
                ?,?,?,?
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
            if (parentBatchActId != null) ps.setObject(19, parentBatchActId) else ps.setNull(19, java.sql.Types.OTHER)
            ps.setString(20, actMetadataJson)
            ps.setString(21, CanonicalJson.serialize(actorMap))
            ps.setString(22, actor.principalKeyId)
            ps.setString(23, modelOrigin)
            ps.setString(24, modelSnapshotId)
            ps.setString(25, networkState)
            ps.setString(26, sigAlg)
            ps.setInt(27, keyEpoch)
            ps.setString(28, actPayloadSha256)
            ps.setString(29, b1RowHashesJson)
            ps.setString(30, head.lastEntrySha256)
            ps.setString(31, entrySha)
            ps.setTimestamp(32, Timestamp.from(effTs))
            ps.setBoolean(33, shippedExternal)
            ps.executeUpdate()
        }
        head.lastT3Seq = nextT3Seq
        if (nextRecSeq != null) head.lastRecordedSeq = nextRecSeq
        head.lastRecordedAt = effTs
        head.lastEntrySha256 = entrySha
        return nextRecSeq to nextT3Seq
    }

    fun submit(bundle: SubmitBundle, preCommitHook: ((Connection, UUID) -> Unit)? = null): SubmitResult =
        submitInternal(bundle, rawPreCommitHook = preCommitHook, txPreCommitHook = null)

    fun submitWithTx(bundle: SubmitBundle, preCommitHook: ((WriteGateTx, UUID) -> Unit)? = null): SubmitResult =
        submitInternal(bundle, rawPreCommitHook = null, txPreCommitHook = preCommitHook)

    private fun submitInternal(
        bundle: SubmitBundle,
        rawPreCommitHook: ((Connection, UUID) -> Unit)?,
        txPreCommitHook: ((WriteGateTx, UUID) -> Unit)?,
    ): SubmitResult {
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
                    "governing_contract_signed_on" to bundle.governingContractSignedOn?.toString(),
                    "attributed_period" to bundle.attributedPeriod.value,
                    "book_id" to bundle.bookId,
                    "compartment_id" to bundle.compartmentId,
                    "status" to bundle.status,
                    "stage" to bundle.stageAsProposal,
                    "ui_lane_label" to bundle.uiLaneLabel,
                    "origin_surface" to bundle.originSurface.name,
                    "actor" to bundle.actor.toCanonicalMap(),
                    "actor_hw2fa" to bundle.actor.hw2faVerified,
                    "taint" to bundle.taint.toCanonicalMap(),
                    "batch_group_key" to bundle.batchGroupKey,
                    "exposure_minor" to bundle.exposureMinor,
                    "currency_code" to bundle.currencyCode,
                    "expected_version" to bundle.expectedVersion,
                    "target_ref" to bundle.targetRef?.toString(),
                    "requires_2fa" to bundle.requires2fa,
                    "is_binding_external_contract" to bundle.isBindingExternalContract,
                    "is_spot_override" to bundle.isSpotOverride,
                    "is_unwind_card" to bundle.isUnwindCard,
                    "has_c05_conflict" to bundle.hasC05Conflict,
                    "violation_flags" to bundle.violationFlags,
                    "required_high_risk_acks" to bundle.requiredHighRiskAcks,
                    "queue_outbox_export_key" to bundle.queueOutboxExportKey,
                    "queue_outbox_channel" to bundle.queueOutboxChannel,
                    "model_origin" to bundle.modelOrigin,
                    "model_snapshot_id" to bundle.modelSnapshotId,
                    "network_state" to bundle.networkState,
                    "pii_subject_tokens" to bundle.piiSubjectTokens,
                    "payload" to bundle.payload,
                    "free_text_slot_digests" to bundle.freeTextSlots.toSortedMap().mapValues { (_, text) ->
                        CanonicalJson.sha256Tagged(CanonicalJson.normalizeNfc(text))
                    },
                    "evidence" to bundle.evidence.map { ev ->
                        mapOf(
                            "evidence_id" to ev.evidenceId.toString(),
                            "compartment_id" to ev.compartmentId,
                            "source_channel" to ev.sourceChannel,
                            "claimed_taint" to ev.claimedTaint?.name,
                            "plaintext_sha256" to ev.plaintextSha256,
                            "ciphertext_sha256" to ev.ciphertextSha256,
                            "storage_uri" to ev.storageUri,
                            "document_link_uri" to ev.documentLinkUri,
                            "retention_until_on" to ev.retentionUntilOn?.toString(),
                            "encryption_key_token_id" to ev.encryptionKeyTokenId,
                            "pii_vault_refs" to ev.piiVaultRefs,
                        )
                    },
                    "legs" to bundle.legs.map {
                        mapOf(
                            "book" to it.bookId,
                            "compartment_id" to it.compartmentId,
                            "acct" to it.accountOrBinId,
                            "rc" to it.resourceClass,
                            "item_id" to it.itemId,
                            "lot_id" to it.lotId,
                            "stock_status" to it.stockStatus,
                            "amt" to it.amount.amountMinor,
                            "unit" to it.amount.unitCode,
                            "scale" to it.amount.unitScale.toInt(),
                            "functional_currency" to it.functionalCurrency,
                            "func" to it.functionalAmount,
                            "party_id" to it.partyId,
                            "order_or_project_id" to it.orderOrProjectId,
                            "org_unit_id" to it.orgUnitId,
                            "cost_center_id" to it.costCenterId,
                            "allow_negative_bin" to it.allowNegativeBin,
                            "is_external_custody" to it.isExternalCustody,
                            "is_cash_leg" to it.isCashLeg,
                            "anchor_ref_idx" to it.anchorRefIdx?.toInt(),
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
                setEntityRlsContext(conn, bundle.entityId.value)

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
                val nextSeq = head.lastRecordedSeq + 1L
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
                val payloadPlain = CoreSealHash.canonicalizeJsonText(payloadJson)
                val envelopesMap = sealedEnvelopes.mapValues { it.value.toCanonicalMap() }
                val envelopesJson = CanonicalJson.serialize(envelopesMap)
                @Suppress("UNCHECKED_CAST")
                val envelopesPlain = (CoreSealHash.canonicalizeJsonText(envelopesJson) as? Map<String, Map<String, Any?>>) ?: emptyMap()
                val contentSha = CoreSealHash.computeEventContentSha256(
                    coreSchemaVersion = 5,
                    recordType = bundle.recordType,
                    recordId = bundle.recordId.toString(),
                    versionNo = nextVersion,
                    status = bundle.status,
                    payload = payloadPlain,
                    textEnvelopes = envelopesPlain,
                )
                val legIds = bundle.legs.map { UUID.randomUUID() }
                val resolvedEvidence = parsedEvidenceChannels.map { (ev, ch) ->
                    val docLinkUri = ev.documentLinkUri?.takeIf { it.isNotBlank() } ?: ev.storageUri
                    val retUntil = ev.retentionUntilOn ?: bundle.occurredOn.plusYears(10)
                    Triple(ev, ch, docLinkUri to retUntil)
                }
                val b1Entries = mutableListOf<Map<String, Any>>()
                b1Entries.add(
                    mapOf(
                        "table" to "event",
                        "id" to eventId.toString(),
                        "sha256" to computeEventRowHashForInsert(
                            eventId = eventId,
                            entityId = bundle.entityId.value,
                            chainId = bundle.chainId,
                            recordedSeq = nextSeq,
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
                            violationFlags = bundle.violationFlags,
                            payloadPlain = payloadPlain,
                            envelopesPlain = envelopesPlain,
                            contentSha256 = contentSha,
                            actor = bundle.actor,
                            taint = bundle.taint,
                            evidenceRefs = bundle.evidence.map { it.evidenceId },
                            authorityActId = actId,
                        ),
                    ),
                )
                for (i in bundle.legs.indices) {
                    b1Entries.add(
                        mapOf(
                            "table" to "ledger_leg",
                            "id" to legIds[i].toString(),
                            "sha256" to computeLedgerLegRowHashForInsert(
                                legId = legIds[i],
                                entityId = bundle.entityId.value,
                                recordedSeq = nextSeq,
                                occurredOn = bundle.occurredOn,
                                attributedPeriod = bundle.attributedPeriod.value,
                                eventId = eventId,
                                leg = bundle.legs[i],
                                authorityActId = actId,
                            ),
                        ),
                    )
                }
                for ((ev, channel, bt06) in resolvedEvidence) {
                    b1Entries.add(
                        mapOf(
                            "table" to "evidence_object",
                            "id" to ev.evidenceId.toString(),
                            "sha256" to computeEvidenceObjectRowHashForInsert(
                                ev = ev,
                                channel = channel,
                                entityId = bundle.entityId.value,
                                recordedSeq = nextSeq,
                                linkedEventId = eventId,
                                authorityActId = actId,
                                documentLinkUri = bt06.first,
                                retentionUntilOn = bt06.second,
                            ),
                        ),
                    )
                }
                val b1HashesJson = CanonicalJson.serialize(b1Entries)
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
                    violationFlags = bundle.violationFlags,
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

                for ((ev, channel, bt06) in resolvedEvidence) {
                    val insEvObj = """
                        INSERT INTO evidence_object (
                            evidence_id, entity_id, recorded_seq, compartment_id, linked_event_id, source_channel,
                            plaintext_sha256, ciphertext_sha256, storage_uri, origin_taint,
                            encryption_key_token_id, pii_vault_refs, authority_act_id,
                            document_link_uri, retention_until_on
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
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
                        ps.setString(14, bt06.first)
                        ps.setObject(15, bt06.second)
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

                rawPreCommitHook?.invoke(conn, eventId)
                if (txPreCommitHook != null) {
                    val tx = WriteGateTx(conn, head, effNow)
                    txPreCommitHook.invoke(tx, eventId)
                }
                persistChainHead(conn, head)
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
        parentEventId: UUID? = null,
        causalRootEventId: UUID? = null,
        causalHopDepth: Int = 0,
        targetRef: UUID?,
        violationFlags: List<String> = emptyList(),
        declinedOptionsJson: String = "[]",
        outcomeWatchJson: String? = null,
        interventionTag: String = "STANDARD",
        contextProvenanceJson: String? = null,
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
        val recAtMicros = CoreSealHash.truncateToMicros(recordedAt)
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
                version_no, status, compartment_id, parent_event_id, causal_root_event_id, causal_hop_depth, target_ref,
                violation_flags, declined_options_json, outcome_watch_json, intervention_tag, context_provenance_json,
                payload_json, text_envelopes_json, content_sha256, zk_leaf_sha256,
                actor_ref, taint_envelope, evidence_refs, authority_act_id
            ) VALUES (
                ?,5,?,?,?,?,
                ?,?,?,?,?,?,?,
                ?,?,?,?,?,?,?,
                ?,?::jsonb,?::jsonb,?,?::jsonb,
                ?::jsonb,?::jsonb,?,?,
                ?::jsonb,?::jsonb,?,?
            )
        """.trimIndent()
        conn.prepareStatement(insEv).use { ps ->
            ps.setObject(1, eventId)
            ps.setString(2, entityId)
            ps.setString(3, chainId)
            ps.setLong(4, recordedSeq)
            ps.setTimestamp(5, Timestamp.from(recAtMicros))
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
            if (parentEventId != null) ps.setObject(16, parentEventId) else ps.setNull(16, java.sql.Types.OTHER)
            if (causalRootEventId != null) ps.setObject(17, causalRootEventId) else ps.setNull(17, java.sql.Types.OTHER)
            ps.setShort(18, causalHopDepth.toShort())
            if (targetRef != null) ps.setObject(19, targetRef) else ps.setNull(19, java.sql.Types.OTHER)
            ps.setArray(20, conn.createArrayOf("text", violationFlags.toTypedArray()))
            ps.setString(21, declinedOptionsJson)
            if (outcomeWatchJson != null) ps.setString(22, outcomeWatchJson) else ps.setNull(22, java.sql.Types.OTHER)
            ps.setString(23, interventionTag)
            if (contextProvenanceJson != null) ps.setString(24, contextProvenanceJson) else ps.setNull(24, java.sql.Types.OTHER)
            ps.setString(25, payloadJson)
            ps.setString(26, textEnvelopesJson)
            ps.setString(27, contentSha256)
            ps.setBytes(28, evZkLeaf)
            ps.setString(29, CanonicalJson.serialize(actor.toCanonicalMap()))
            ps.setString(30, CanonicalJson.serialize(taint.toCanonicalMap()))
            ps.setArray(31, conn.createArrayOf("uuid", evidenceRefs.toTypedArray()))
            ps.setObject(32, authorityActId)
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
        preCommitValidator: ((WriteGateTx, List<StagedProposalSnapshot>, Instant) -> Unit)? = null,
        postCommitHook: ((WriteGateTx, SignBatchResult, List<StagedProposalSnapshot>, Instant) -> Unit)? = null,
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
                setEntityRlsContext(conn, entityId.value)
                val effNow = clampMonotonicNow(nowUtc, dbClockNow(conn), head.lastRecordedAt)
                verifyActiveActor(conn, entityId.value, actor, effNow)

                val boundPrincipalKey = lookupActivePrincipalKey(conn, entityId.value, actor.seatId!!, actor.personTokenId!!)

                data class PropRow(
                    val proposalId: UUID,
                    val chainId: String,
                    val primaryPackId: String,
                    val moduleId: String?,
                    val recordType: String,
                    val recordId: UUID?,
                    val urgencyTier: String,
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
                    SELECT proposal_id, chain_id, primary_pack_id, module_id, record_type, record_id, urgency_tier,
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
                                moduleId = rs.getString("module_id"),
                                recordType = rs.getString("record_type"),
                                recordId = rs.getObject("record_id") as? UUID,
                                urgencyTier = rs.getString("urgency_tier"),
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

                val lockedSnapshots = itemDecisions.map { dec ->
                    val sp = byId.getValue(dec.proposalId)
                    StagedProposalSnapshot(
                        proposalId = sp.proposalId,
                        primaryPackId = sp.primaryPackId,
                        moduleId = sp.moduleId,
                        recordType = sp.recordType,
                        recordId = sp.recordId,
                        urgencyTier = sp.urgencyTier,
                        exposureMinor = sp.exposureMinor,
                        currencyCode = sp.currencyCode,
                        uiLaneLabel = sp.uiLaneLabel,
                        bundlePayloadJson = sp.bundlePayloadJson,
                        taintOrigin = parseTaintEnvelope(sp.taintEnvelopeJson).origin,
                    )
                }
                val batchTx = WriteGateTx(conn, head, effNow)
                preCommitValidator?.invoke(batchTx, lockedSnapshots, effNow)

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
                    @Suppress("UNCHECKED_CAST")
                    val payloadPlain = CoreSealHash.canonicalizeJsonText(payloadJson)
                    @Suppress("UNCHECKED_CAST")
                    val envelopesPlain = (CoreSealHash.canonicalizeJsonText(envelopesJson) as? Map<String, Map<String, Any?>>) ?: emptyMap()
                    val itemSeq = head.lastRecordedSeq + 1L
                    val itemContentSha = CoreSealHash.computeEventContentSha256(
                        coreSchemaVersion = 5,
                        recordType = sp.recordType,
                        recordId = recId.toString(),
                        versionNo = nextVer,
                        status = "APPROVED_COMMITTED",
                        payload = payloadPlain,
                        textEnvelopes = envelopesPlain,
                    )
                    val itemB1Entries = mutableListOf<Map<String, Any?>>()
                    itemB1Entries.add(
                        mapOf(
                            "table" to "event",
                            "id" to itemEventId.toString(),
                            "sha256" to computeEventRowHashForInsert(
                                eventId = itemEventId,
                                entityId = entityId.value,
                                chainId = sp.chainId,
                                recordedSeq = itemSeq,
                                recordedAt = effNow,
                                occurredOn = occurredOn,
                                governingContractSignedOn = null,
                                attributedPeriod = attributedPeriod.value,
                                bookId = bookId,
                                packId = sp.primaryPackId,
                                recordType = sp.recordType,
                                recordId = recId,
                                versionNo = nextVer,
                                status = "APPROVED_COMMITTED",
                                compartmentId = compartmentId,
                                payloadPlain = payloadPlain,
                                envelopesPlain = envelopesPlain,
                                contentSha256 = itemContentSha,
                                actor = actor,
                                taint = preservedTaint,
                                evidenceRefs = emptyList(),
                                authorityActId = itemActId,
                            ),
                        ),
                    )
                    for (idx in parsedLegs.indices) {
                        itemB1Entries.add(
                            mapOf(
                                "table" to "ledger_leg",
                                "id" to legIds[idx].toString(),
                                "sha256" to computeLedgerLegRowHashForInsert(
                                    legId = legIds[idx],
                                    entityId = entityId.value,
                                    recordedSeq = itemSeq,
                                    occurredOn = occurredOn,
                                    attributedPeriod = attributedPeriod.value,
                                    eventId = itemEventId,
                                    leg = parsedLegs[idx],
                                    authorityActId = itemActId,
                                ),
                            ),
                        )
                    }
                    val itemB1Hashes = CanonicalJson.serialize(itemB1Entries)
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

                val batchResult = SignBatchResult(batchActId, batchManifestSha, outcomes)
                postCommitHook?.invoke(batchTx, batchResult, lockedSnapshots, effNow)
                persistChainHead(conn, head)
                conn.commit()
                return batchResult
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
                val recId = UUID.randomUUID()
                val occOn = effNow.atZone(kstZone).toLocalDate()
                val seqPreview = head.lastRecordedSeq + 1L
                val payload = mapOf("seat_id" to seatId, "new_person_token_id" to newPersonTokenId)
                val payloadJson = CanonicalJson.serialize(payload)
                val payloadSha = CanonicalJson.sha256Tagged(payloadJson)
                val contentSha = CoreSealHash.computeEventContentSha256(
                    coreSchemaVersion = 5,
                    recordType = "sys.org_seat_handover",
                    recordId = recId.toString(),
                    versionNo = 1,
                    status = "COMMITTED",
                    payload = payload,
                    textEnvelopes = emptyMap(),
                )
                val evRowHash = computeEventRowHashForInsert(
                    eventId = eventId,
                    entityId = entityId.value,
                    chainId = chainId,
                    recordedSeq = seqPreview,
                    recordedAt = effNow,
                    occurredOn = occOn,
                    governingContractSignedOn = null,
                    attributedPeriod = attributedPeriod.value,
                    bookId = "STATUTORY",
                    packId = "sys.core",
                    recordType = "sys.org_seat_handover",
                    recordId = recId,
                    versionNo = 1,
                    status = "COMMITTED",
                    compartmentId = "GOV",
                    payloadPlain = payload,
                    envelopesPlain = emptyMap(),
                    contentSha256 = contentSha,
                    actor = actor,
                    taint = TaintEnvelope(),
                    evidenceRefs = emptyList(),
                    authorityActId = actId,
                )
                val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to eventId.toString(), "sha256" to evRowHash)))
                val (recSeq, _) = insertSealedAct(
                    conn = conn, head = head, actId = actId, bundleId = UUID.randomUUID(),
                    bundleSha256 = payloadSha, actKind = "SYS:ORG_SEAT_HANDOVER", outcome = "COMMITTED",
                    uiLaneLabel = "5D", committedIds = listOf(eventId.toString()), stagedProposalId = null,
                    signatureScope = null, authorityBasis = "SYS_HANDOVER",
                    signerSawText = null, signerSawSha256 = null, parentBatchActId = null,
                    actMetadataJson = "{}", actor = actor, modelOrigin = "NONE", modelSnapshotId = "NONE",
                    networkState = "ROOM1_ZERO_EGRESS", actPayloadSha256 = contentSha, b1RowHashesJson = b1Hashes,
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
                    ps.setTimestamp(7, Timestamp.from(CoreSealHash.truncateToMicros(effectiveFromUtc)))
                    ps.setLong(8, seq)
                    ps.executeUpdate()
                }

                insertEventAndDerived(
                    conn = conn, entityId = entityId.value, chainId = chainId, recordedSeq = seq,
                    recordedAt = effNow, occurredOn = occOn,
                    attributedPeriod = attributedPeriod.value, bookId = "STATUTORY", packId = "sys.core",
                    recordType = "sys.org_seat_handover", recordId = recId, versionNo = 1,
                    status = "COMMITTED", compartmentId = "GOV", targetRef = null,
                    payloadJson = payloadJson, textEnvelopesJson = "{}",
                    contentSha256 = contentSha, actor = actor, taint = TaintEnvelope(),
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
                val recId = UUID.randomUUID()
                val occOn = effNow.atZone(kstZone).toLocalDate()
                val seqPreview = head.lastRecordedSeq + 1L
                val payload = mapOf("seat_id" to seatId, "status" to "ABOLISHED")
                val payloadJson = CanonicalJson.serialize(payload)
                val payloadSha = CanonicalJson.sha256Tagged(payloadJson)
                val contentSha = CoreSealHash.computeEventContentSha256(
                    coreSchemaVersion = 5,
                    recordType = "sys.org_seat_abolish",
                    recordId = recId.toString(),
                    versionNo = 1,
                    status = "ABOLISHED",
                    payload = payload,
                    textEnvelopes = emptyMap(),
                )
                val evRowHash = computeEventRowHashForInsert(
                    eventId = eventId,
                    entityId = entityId.value,
                    chainId = chainId,
                    recordedSeq = seqPreview,
                    recordedAt = effNow,
                    occurredOn = occOn,
                    governingContractSignedOn = null,
                    attributedPeriod = attributedPeriod.value,
                    bookId = "STATUTORY",
                    packId = "sys.core",
                    recordType = "sys.org_seat_abolish",
                    recordId = recId,
                    versionNo = 1,
                    status = "ABOLISHED",
                    compartmentId = "GOV",
                    payloadPlain = payload,
                    envelopesPlain = emptyMap(),
                    contentSha256 = contentSha,
                    actor = actor,
                    taint = TaintEnvelope(),
                    evidenceRefs = emptyList(),
                    authorityActId = actId,
                )
                val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to eventId.toString(), "sha256" to evRowHash)))
                val (recSeq, _) = insertSealedAct(
                    conn = conn, head = head, actId = actId, bundleId = UUID.randomUUID(),
                    bundleSha256 = payloadSha, actKind = "SYS:ORG_SEAT_ABOLISH", outcome = "COMMITTED",
                    uiLaneLabel = "5D", committedIds = listOf(eventId.toString()), stagedProposalId = null,
                    signatureScope = null, authorityBasis = "SYS_ABOLISH",
                    signerSawText = null, signerSawSha256 = null, parentBatchActId = null,
                    actMetadataJson = "{}", actor = actor, modelOrigin = "NONE", modelSnapshotId = "NONE",
                    networkState = "ROOM1_ZERO_EGRESS", actPayloadSha256 = contentSha, b1RowHashesJson = b1Hashes,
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
                    recordedAt = effNow, occurredOn = occOn,
                    attributedPeriod = attributedPeriod.value, bookId = "STATUTORY", packId = "sys.core",
                    recordType = "sys.org_seat_abolish", recordId = recId, versionNo = 1,
                    status = "ABOLISHED", compartmentId = "GOV", targetRef = null,
                    payloadJson = payloadJson, textEnvelopesJson = "{}",
                    contentSha256 = contentSha, actor = actor, taint = TaintEnvelope(),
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
        legalBasis: String,
        payload: Map<String, Any?>,
        prepareVaultErasure: (Connection) -> PreparedErasure,
    ): Pair<UUID, UUID> {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = lockChainHead(conn, entityId.value, chainId)
                val effNow = clampMonotonicNow(null, dbClockNow(conn), head.lastRecordedAt)
                verifyActiveActor(conn, entityId.value, actor, effNow)
                assertPeriodProvisioned(conn, attributedPeriod)

                // Phase 1: check legal holds, delete target key/row, compute post-shred SMT root & proof.
                val prepared = prepareVaultErasure(conn)
                val actId = UUID.randomUUID()
                val evId = UUID.randomUUID()
                val occOn = effNow.atZone(kstZone).toLocalDate()
                val nextVer = lookupRecordVersion(conn, entityId.value, recordType, recordId) + 1
                val seqPreview = head.lastRecordedSeq + 1L
                val payloadJson = CanonicalJson.serialize(payload)
                val payloadSha = CanonicalJson.sha256Tagged(payloadJson)
                val contentSha = CoreSealHash.computeEventContentSha256(
                    coreSchemaVersion = 5,
                    recordType = recordType,
                    recordId = recordId.toString(),
                    versionNo = nextVer,
                    status = "REDACTED",
                    payload = payload,
                    textEnvelopes = emptyMap(),
                )
                val evRowHash = computeEventRowHashForInsert(
                    eventId = evId,
                    entityId = entityId.value,
                    chainId = chainId,
                    recordedSeq = seqPreview,
                    recordedAt = effNow,
                    occurredOn = occOn,
                    governingContractSignedOn = null,
                    attributedPeriod = attributedPeriod.value,
                    bookId = "STATUTORY",
                    packId = "sys.core",
                    recordType = recordType,
                    recordId = recordId,
                    versionNo = nextVer,
                    status = "REDACTED",
                    compartmentId = "PRIVACY",
                    targetRef = targetRef,
                    payloadPlain = payload,
                    envelopesPlain = emptyMap(),
                    contentSha256 = contentSha,
                    actor = actor,
                    taint = TaintEnvelope(),
                    evidenceRefs = emptyList(),
                    authorityActId = actId,
                )
                val b1Hashes = CanonicalJson.serialize(listOf(mapOf("table" to "event", "id" to evId.toString(), "sha256" to evRowHash)))
                val actMetaMap = linkedMapOf<String, Any?>(
                    "cert_id" to prepared.certId.toString(),
                    "target_kind" to prepared.targetKind,
                    "token_id" to prepared.tokenId,
                    "legal_basis" to legalBasis,
                    "deleted_by_actor" to actor.actorId,
                    "deleted_at_utc" to effNow.toString(),
                )
                if (prepared.smtRootSha256 != null) actMetaMap["key_state_smt_root_sha256"] = prepared.smtRootSha256
                if (prepared.targetEventId != null) actMetaMap["target_event_id"] = prepared.targetEventId.toString()
                if (prepared.targetEvidenceId != null) actMetaMap["target_evidence_id"] = prepared.targetEvidenceId.toString()
                if (prepared.subjectKind != null) actMetaMap["subject_kind"] = prepared.subjectKind
                val actMetaJson = CanonicalJson.serialize(actMetaMap)

                val (recSeq, _) = insertSealedAct(
                    conn = conn, head = head, actId = actId, bundleId = UUID.randomUUID(),
                    bundleSha256 = payloadSha, actKind = actKind, outcome = "COMMITTED",
                    uiLaneLabel = "5D", committedIds = listOf(evId.toString()), stagedProposalId = null,
                    signatureScope = null, authorityBasis = "STATUTORY_ERASURE",
                    signerSawText = null, signerSawSha256 = null, parentBatchActId = null,
                    actMetadataJson = actMetaJson, actor = actor, modelOrigin = "NONE", modelSnapshotId = "NONE",
                    networkState = "ROOM1_ZERO_EGRESS", actPayloadSha256 = contentSha, b1RowHashesJson = b1Hashes,
                    effNow = effNow, bumpRecordedSeq = true,
                )
                PiiVault.finalizeErasureCertificateInTx(
                    conn = conn,
                    entityId = entityId,
                    prepared = prepared,
                    legalBasis = legalBasis,
                    deletedByActor = actor.actorId,
                    authorityActId = actId,
                    deletedAtUtc = effNow,
                )
                if (prepared.smtRootSha256 != null) {
                    head.keyStateSmtRootSha256 = prepared.smtRootSha256
                }
                insertEventAndDerived(
                    conn = conn, entityId = entityId.value, chainId = chainId, recordedSeq = recSeq!!,
                    recordedAt = effNow, occurredOn = occOn,
                    attributedPeriod = attributedPeriod.value, bookId = "STATUTORY", packId = "sys.core",
                    recordType = recordType, recordId = recordId,
                    versionNo = nextVer,
                    status = "REDACTED", compartmentId = "PRIVACY", targetRef = targetRef,
                    payloadJson = payloadJson, textEnvelopesJson = "{}",
                    contentSha256 = contentSha, actor = actor, taint = TaintEnvelope(),
                    evidenceRefs = emptyList(), authorityActId = actId, eventId = evId,
                    legs = emptyList(), legIds = emptyList(),
                )
                persistChainHead(conn, head)
                conn.commit()
                return actId to prepared.certId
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
        legalBasis = legalBasis,
        payload = mapOf(
            "target_kind" to "FIELD_KEY",
            "target_event_id" to targetEventId.toString(),
            "slot_name" to slotName,
            "legal_basis" to legalBasis,
        ),
    ) { conn ->
        PiiVault.prepareFieldKeyShredInTx(
            conn = conn,
            entityId = entityId,
            eventId = targetEventId,
            slotName = slotName,
        )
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
        legalBasis = legalBasis,
        payload = mapOf(
            "target_kind" to "PERSON_PII",
            "pii_token_id" to piiTokenId,
            "legal_basis" to legalBasis,
        ),
    ) { conn ->
        PiiVault.preparePersonPiiErasureInTx(
            conn = conn,
            entityId = entityId,
            piiTokenId = piiTokenId,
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
        legalBasis = legalBasis,
        payload = mapOf(
            "target_kind" to "BLOB_KEY",
            "key_token_id" to keyTokenId,
            "legal_basis" to legalBasis,
        ),
    ) { conn ->
        PiiVault.prepareBlobKeyShredInTx(
            conn = conn,
            entityId = entityId,
            keyTokenId = keyTokenId,
        )
    }

    private fun sealStatutoryKeySmtInTx(
        conn: Connection,
        head: ChainHead,
        entityId: EntityId,
    ): StatutoryKeySmtSnapshot {
        val keySnap = PiiVault.computeStatutoryKeySmtSnapshot(conn, entityId)
        val keyEffNow = clampMonotonicNow(null, dbClockNow(conn), head.lastRecordedAt)
        val keyMeta = linkedMapOf<String, Any?>(
            "statutory_key_tokens_smt_root_sha256" to keySnap.statutoryKeyTokensSmtRootSha256,
            "statutory_key_manifest_smt_root_sha256" to keySnap.statutoryKeyManifestSmtRootSha256,
            "all_entity_dek_smt_root_sha256" to keySnap.allEntityDekSmtRootSha256,
            "key_state_smt_root_sha256" to keySnap.allEntityDekSmtRootSha256,
            "active_statutory_key_count" to keySnap.activeStatutoryKeyCount,
        )
        val keyMetaJson = CanonicalJson.serialize(keyMeta)
        val keyMetaSha = CanonicalJson.sha256Tagged(keyMetaJson)
        insertSealedAct(
            conn = conn, head = head, actId = UUID.randomUUID(), bundleId = UUID.randomUUID(),
            bundleSha256 = keyMetaSha, actKind = "SYS:STATUTORY_KEY_SMT_SEAL", outcome = "SEALED",
            uiLaneLabel = "DIRECT", committedIds = emptyList(), stagedProposalId = null,
            signatureScope = null, authorityBasis = "SYSTEM_NOTARY",
            signerSawText = null, signerSawSha256 = null, parentBatchActId = null,
            actMetadataJson = keyMetaJson,
            actor = ActorRef(ActorKind.SYSTEM_NOTARY, "system:notary"),
            modelOrigin = "NONE", modelSnapshotId = "NONE", networkState = "ROOM1_ZERO_EGRESS",
            actPayloadSha256 = keyMetaSha, b1RowHashesJson = "[]", effNow = keyEffNow, bumpRecordedSeq = false,
        )
        head.keyStateSmtRootSha256 = keySnap.allEntityDekSmtRootSha256
        return keySnap
    }

    fun sealStatutoryKeyState(entityId: EntityId, chainId: String = "default"): StatutoryKeySmtSnapshot {
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                val head = lockChainHead(conn, entityId.value, chainId)
                val snap = sealStatutoryKeySmtInTx(conn, head, entityId)
                persistChainHead(conn, head)
                conn.commit()
                return snap
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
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
                val prevBatchRoot = conn.prepareStatement(
                    """
                    SELECT act_metadata_json->>'merkle_root_sha256' AS prev_root
                    FROM t3.sealed_act
                    WHERE entity_id = ? AND chain_id = ? AND act_kind = 'SYS:READ_ACCESS_MERKLE_SEAL'
                    ORDER BY t3_seq DESC LIMIT 1
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, chainId)
                    ps.executeQuery().use { rs ->
                        if (rs.next()) rs.getString("prev_root") ?: CoreSealHash.GENESIS_HASH else CoreSealHash.GENESIS_HASH
                    }
                }
                val meta = linkedMapOf<String, Any?>(
                    "hour_bucket" to merkle.hourBucket,
                    "log_count" to merkle.logCount,
                    "merkle_root_sha256" to merkle.merkleRootSha256,
                    "smt_root_sha256" to merkle.smtRootSha256,
                    "exported_leaves_merkle_root_sha256" to merkle.exportedLeavesMerkleRootSha256,
                    "prev_batch_merkle_root" to prevBatchRoot,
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
                sealStatutoryKeySmtInTx(conn, head, entityId)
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
                SELECT act_id, core_schema_version, entity_id, chain_id, timeline_epoch, t3_seq, recorded_seq,
                       act_kind, outcome, ui_lane_label, committed_ids, staged_proposal_id, signature_scope,
                       authority_basis, signer_saw_text, signer_saw_sha256, high_risk_acks_json::text,
                       parent_batch_act_id, act_metadata_json::text, actor_ref_json::text, principal_key_id,
                       model_origin, model_snapshot_id, prompt_template_sha256, network_state, sig_alg,
                       key_epoch, bundle_id, bundle_sha256, act_payload_sha256, b1_row_hashes_json::text,
                       prev_entry_sha256, entry_sha256, recorded_at_utc, shipped_external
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
            var expectedPrev = CoreSealHash.GENESIS_HASH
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
                        val sigAlg = rs.getString("sig_alg")
                        val b1JsonRaw = rs.getString("b1_row_hashes_json")
                        val b1Canon = CanonicalJson.serialize(CanonicalJson.mapper.readValue(b1JsonRaw, Any::class.java))
                        @Suppress("UNCHECKED_CAST")
                        val cIds = (rs.getArray("committed_ids").array as Array<String>).toList()
                        val tsInstant = rs.getTimestamp("recorded_at_utc").toInstant()
                        val tsMicros = toEpochMicros(tsInstant)
                        val recomp = if (sigAlg == CoreSealHash.HARDENED_SIG_ALG) {
                            CoreSealHash.computeT3EntrySha256V2(
                                actId = (rs.getObject("act_id") as UUID).toString(),
                                coreSchemaVersion = rs.getInt("core_schema_version"),
                                entityId = entityId.value,
                                chainId = chainId,
                                timelineEpoch = rs.getLong("timeline_epoch"),
                                t3Seq = rs.getLong("t3_seq"),
                                recordedSeq = recSeq,
                                actKind = actKind,
                                outcome = rs.getString("outcome"),
                                uiLaneLabel = rs.getString("ui_lane_label"),
                                committedIds = cIds,
                                stagedProposalId = (rs.getObject("staged_proposal_id") as? UUID)?.toString(),
                                signatureScope = rs.getString("signature_scope"),
                                authorityBasis = rs.getString("authority_basis"),
                                signerSawSha256 = rs.getString("signer_saw_sha256"),
                                highRiskAcks = CoreSealHash.canonicalizeJsonText(rs.getString("high_risk_acks_json")),
                                parentBatchActId = (rs.getObject("parent_batch_act_id") as? UUID)?.toString(),
                                actMetadata = CoreSealHash.canonicalizeJsonText(rs.getString("act_metadata_json")),
                                actorRef = CoreSealHash.canonicalizeJsonText(rs.getString("actor_ref_json")),
                                principalKeyId = rs.getString("principal_key_id"),
                                modelOrigin = rs.getString("model_origin"),
                                modelSnapshotId = rs.getString("model_snapshot_id"),
                                promptTemplateSha256 = rs.getString("prompt_template_sha256"),
                                networkState = rs.getString("network_state"),
                                sigAlg = sigAlg,
                                keyEpoch = rs.getInt("key_epoch"),
                                bundleId = (rs.getObject("bundle_id") as UUID).toString(),
                                bundleSha256 = rs.getString("bundle_sha256"),
                                actPayloadSha256 = rs.getString("act_payload_sha256"),
                                b1RowHashes = CoreSealHash.canonicalizeJsonText(b1JsonRaw),
                                prevEntrySha256 = prev,
                                recordedAtEpochMicros = tsMicros,
                                shippedExternal = rs.getBoolean("shipped_external"),
                            )
                        } else {
                            CoreSealHash.computeLegacyT3EntrySha256(
                                coreSchemaVersion = rs.getInt("core_schema_version"),
                                entityId = entityId.value,
                                chainId = chainId,
                                timelineEpoch = rs.getLong("timeline_epoch"),
                                t3Seq = rs.getLong("t3_seq"),
                                recordedSeq = recSeq,
                                actKind = actKind,
                                outcome = rs.getString("outcome"),
                                bundleId = (rs.getObject("bundle_id") as UUID).toString(),
                                bundleSha256 = rs.getString("bundle_sha256"),
                                actPayloadSha256 = rs.getString("act_payload_sha256"),
                                b1RowHashesJson = b1Canon,
                                signerSawSha256 = rs.getString("signer_saw_sha256"),
                                prevEntrySha256 = prev,
                                recordedAtUtcIso = CoreSealHash.truncateToMicros(tsInstant).toString(),
                            )
                        }
                        if (prev != expectedPrev || recomp != storedEntry) chainBreaks++
                        expectedPrev = storedEntry

                        if (rs.getString("outcome") == "COMMITTED") {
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
